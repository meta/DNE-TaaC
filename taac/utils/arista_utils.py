# Copyright (c) Meta Platforms, Inc. and affiliates.

# pyre-strict
import base64
import json
import logging
import re
import shlex
import time
import typing as t
import zlib
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import List, Optional

from taac.constants import ARISTA_BGP_PLUS_PLUS_DAEMON_MAPPINGS
from taac.utils import log_parsing_utils


logger: logging.Logger = logging.getLogger(__name__)

ARISTA_FILE_TRANSFER_CHUNK_SIZE = 30000
ARISTA_FILE_TRANSFER_MAX_RETRIES = 3
AGENT_LOGS_PATH = "/var/log/agents"
ARCHIVED_AGENT_LOGS_PATH = "/mnt/flash/archive/current/var/log/agents"
# EOS also saves agent-log rotations in per-snapshot archive directories:
#   /mnt/flash/persistent/archive/saved_archive.<timestamp>.dir/var/log/agents/
PERSISTENT_ARCHIVE_ROOT = "/mnt/flash/persistent/archive"
_SNAPSHOT_AGENT_LOGS_DIR_RE = re.compile(
    re.escape(PERSISTENT_ARCHIVE_ROOT) + r"/saved_archive\.[^/]+\.dir/var/log/agents"
)
_ARCHIVED_LOG_ROTATION_EPOCH_RE = re.compile(r"_(\d{10})\.(?:gz|rot)$")
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
# Sentinels that bracket the real payload of a privileged-shell read.
#
# Recognising the shell's command echo by the shape of its prompt does not work,
# and the prompt-matching predicate this replaced is deliberately gone rather
# than merely unused, so nothing reaches for it again. The prompt varies by user
# and device: the netcastle bot gets
# `[root@bag011.ash6:/home/svc-netcastle_bot]$`, while that pattern required a
# trailing `#` and so matched nothing here. When the echo
# survives, every caller that searches the returned text can match the command
# instead of the file, and a read whose command embeds a search literal then
# finds its own literal. That is not hypothetical: it failed a bag011 route
# oscillation run on 2026-08-26, reporting five bogus "Memory Limit Reached"
# hits that were five echoed `grep -F -- 'Memory Limit Reached'` commands, one
# per archive swept, while the string appeared nowhere on the device.
#
# Markers remove the guessing. Whatever the prompt looks like, only the lines
# strictly between them are device output.
_OUTPUT_BEGIN_MARKER = "__TAAC_SHELL_OUTPUT_BEGIN__"
_OUTPUT_END_MARKER = "__TAAC_SHELL_OUTPUT_END__"
_LIVE_LOG_PRESENT_MARKER = "__TAAC_LIVE_LOG_PRESENT__"
_LIVE_LOG_TRUNCATED_MARKER = "__TAAC_LIVE_LOG_TRUNCATED__"
_ROTATION_READ_STATUS_MARKER = "__TAAC_ROTATION_READ_STATUS__:"
# Passes whole lines until they would exceed ``max`` bytes, then marks the cut.
_LIVE_LOG_BUDGET_AWK = (
    "{ n += length($0) + 1; if (n > max) { print marker; exit } print }"
)
# FCR returns at most 100 MiB per command, and a whole-file base64 read of a
# 157 MB Bgpcpp log overran it (R334). A live log is filtered on the device and
# read only if what remains fits well inside one FCR read.
LIVE_AGENT_LOG_MAX_BYTES = 64 * 1024 * 1024
_EOS_SHOW_LOGGING_ERRORS_COMMAND = "show logging errors"
_EOS_LOG_MNEMONIC_RE = re.compile(r"%[A-Z0-9_]+-\d+-([A-Z0-9_]+):", re.IGNORECASE)
_EOS_EXCLUDED_MNEMONIC_SUFFIXES = ("_NORMAL",)


@dataclass(frozen=True)
class EosSystemLogClassification:
    """EOS system-log entries partitioned by explicit exclusion rules."""

    issues: tuple[str, ...]
    excluded: tuple[str, ...]
    issues_with_indexes: tuple[tuple[int, str], ...] = ()


def find_pid_in_output(output: str) -> t.Optional[str]:
    """Extract the first PID from command output that may contain EOS prompt lines."""
    if not output:
        return None
    for line in output.splitlines():
        line = line.strip()
        if line and line.split()[0].isdigit():
            return line.split()[0]
    return None


async def get_daemon_pid(driver: t.Any, daemon_name: str) -> t.Optional[str]:
    """Get PID for daemon by checking all mapped process names."""
    mapping = ARISTA_BGP_PLUS_PLUS_DAEMON_MAPPINGS.get(
        daemon_name, {"processes": [daemon_name]}
    )

    for process_name in mapping["processes"]:
        pid = await find_process_pid(driver, process_name)
        if pid:
            return pid
    return None


async def find_process_pid(driver: t.Any, process_name: str) -> t.Optional[str]:
    """Find PID using EOS 'show processes' command."""
    logger.info(f"[ARISTA_UTILS] Finding PID for process: {process_name}")

    try:
        show_cmd = f"show processes | grep {process_name}"
        logger.info(f"[ARISTA_UTILS] Running EOS command: {show_cmd}")

        output = await driver.async_run_cmd_on_shell(show_cmd)
        logger.info(f"[ARISTA_UTILS] EOS command output: {repr(output)}")

        if output and output.strip():
            for i, line in enumerate(output.splitlines()):
                line_stripped = line.strip()
                logger.info(f"[ARISTA_UTILS] EOS Line {i}: {repr(line_stripped)}")

                if (
                    line_stripped
                    and process_name in line_stripped
                    and not line_stripped.startswith("#")
                    and "grep" not in line_stripped
                ):
                    parts = line_stripped.split()
                    logger.info(
                        f"[ARISTA_UTILS] EOS Split into {len(parts)} parts: {parts}"
                    )

                    if len(parts) >= 1 and parts[0].isdigit():
                        pid = parts[0]  # PID is first column in show processes
                        logger.info(
                            f"[ARISTA_UTILS] Found PID from EOS show processes: {pid}"
                        )
                        return pid

    except Exception as e:
        logger.error(
            f"[ARISTA_UTILS] EOS show processes failed for {process_name}: {e}"
        )

    logger.warning(f"[ARISTA_UTILS] No PID found for process: {process_name}")
    return None


def get_agent_log_file(daemon_name: str, pid: str) -> str:
    """Get log file path using daemon mapping."""
    mapping = ARISTA_BGP_PLUS_PLUS_DAEMON_MAPPINGS.get(daemon_name)
    if mapping and isinstance(mapping, dict):
        log_pattern = mapping.get("log_pattern", f"{daemon_name}-{{pid}}")
        log_name = log_pattern.format(pid=pid)
    else:
        log_name = f"{daemon_name}-{pid}"

    return f"/var/log/agents/{log_name}"


async def get_archived_agent_logs(
    driver: t.Any,
    daemon_name: str,
    pid: str,
    time_to_mointor: Optional[str] = None,
    *,
    start_time: Optional[int] = None,
    end_time: Optional[int] = None,
    matching_literal: Optional[str] = None,
) -> str:
    """
    Find and extract archived agent logs for a given daemon and PID.

    Searches ARCHIVED_AGENT_LOGS_PATH for archived log files (*.gz) matching
    the daemon's log file pattern.
    When a time window is provided, skips rotations that cannot overlap the
    window and filters relevant archives on the device before returning their
    combined output.

    Args:
        driver: Device driver for running commands
        daemon_name: Name of the daemon
        pid: Process ID of the daemon
        start_time: Optional beginning of the log window as a Unix timestamp
        end_time: Optional end of the log window as a Unix timestamp
        matching_literal: Optional fixed string to select on the device

    Returns:
        Combined contents of all archived log files as a string
    """
    log_file_path = get_agent_log_file(daemon_name, pid)
    log_name = log_file_path.split("/")[-1]
    combined_contents = []

    logger.info(
        f"[ARISTA_UTILS] Searching for archived logs in {ARCHIVED_AGENT_LOGS_PATH} matching {log_name}*.gz"
    )

    archive_pattern = shlex.quote(f"{log_name}*.gz")
    find_cmd = (
        f"bash find {ARCHIVED_AGENT_LOGS_PATH} -name {archive_pattern} "
        "2>/dev/null || true"
    )
    output = await driver.async_execute_show_or_configure_cmd_on_shell(find_cmd)

    if not output or not output.strip():
        logger.info(
            f"[ARISTA_UTILS] No archived logs found in {ARCHIVED_AGENT_LOGS_PATH}"
        )
        return ""

    archived_files = sorted(
        {f.strip() for f in output.strip().split("\n") if f.strip()}
    )
    logger.info(
        f"[ARISTA_UTILS] Found {len(archived_files)} archived log files in {ARCHIVED_AGENT_LOGS_PATH}"
    )

    archived_files = _select_archived_agent_logs(
        archived_files,
        start_time=start_time,
        end_time=end_time,
    )
    logger.info(
        f"[ARISTA_UTILS] Selected {len(archived_files)} archived log files for the requested time window"
    )

    for archived_file in archived_files:
        try:
            logger.info(f"[ARISTA_UTILS] Processing archived file: {archived_file}")
            read_cmd = _build_archived_log_read_cmd(
                archived_file,
                start_time=start_time,
                end_time=end_time,
                matching_literal=matching_literal,
            )
            content = await driver.async_execute_show_or_configure_cmd_on_shell(
                read_cmd
            )
            content = _extract_marked_output(content, archived_file)

            if content:
                combined_contents.append(content)
                logger.info(
                    f"[ARISTA_UTILS] Read {len(content)} filtered bytes from {archived_file}"
                )

        except Exception as e:
            error_msg = (
                f"[ARISTA_UTILS] Failed to process archived file {archived_file}: {e}"
            )
            logger.error(error_msg)
            raise ArchivedLogError(error_msg) from e

    result = "\n".join(combined_contents)
    logger.info(
        f"[ARISTA_UTILS] Combined archived logs total size: {len(result)} bytes"
    )
    return result


def agent_log_rotation_locations() -> tuple[str, ...]:
    """Where `find_agent_log_rotations` looks, for diagnostics."""
    return (
        AGENT_LOGS_PATH,
        ARCHIVED_AGENT_LOGS_PATH,
        f"{PERSISTENT_ARCHIVE_ROOT}/saved_archive.*.dir/var/log/agents",
    )


async def find_agent_log_rotations(
    driver: t.Any,
    daemon_name: str,
    pid: str,
    *,
    start_time: Optional[int] = None,
    end_time: Optional[int] = None,
) -> List[str]:
    """Find the rotations of one agent's live log for one PID.

    A rotated live log leaves `AGENT_LOGS_PATH`. Its rotation can be under a
    rotated name in `AGENT_LOGS_PATH`, in the current archive, or in a saved
    snapshot under `PERSISTENT_ARCHIVE_ROOT`, gzip-compressed or not. Unlike
    `get_archived_agent_logs`, this returns the files themselves, so a caller
    can tell "no rotation exists" apart from "no line matched".

    Only `<log name>.<suffix>` names match, so PID 1234 never selects the logs
    of PID 12345. A rotation saved in several places is returned once. With a
    window, rotations stamped with an epoch are selected as in
    `get_archived_agent_logs`; unstamped ones are kept and filtered on read.
    """
    log_name = get_agent_log_file(daemon_name, pid).rsplit("/", 1)[-1]
    roots = " ".join(
        shlex.quote(root)
        for root in (AGENT_LOGS_PATH, ARCHIVED_AGENT_LOGS_PATH, PERSISTENT_ARCHIVE_ROOT)
    )
    find_cmd = _wrap_in_privileged_shell(
        f"find {roots} -maxdepth 5 -type f -name {shlex.quote(log_name + '.*')} "
        "2>/dev/null"
    )
    output = await driver.async_execute_show_or_configure_cmd_on_shell(find_cmd)
    listed = _extract_marked_output(output, f"{log_name} rotations")
    rotations: dict[str, str] = {}
    for path in sorted(line.strip() for line in listed.splitlines()):
        directory, _, name = path.rpartition("/")
        if not name.startswith(f"{log_name}.") or not (
            directory in (AGENT_LOGS_PATH, ARCHIVED_AGENT_LOGS_PATH)
            or _SNAPSHOT_AGENT_LOGS_DIR_RE.fullmatch(directory)
        ):
            continue
        rotations.setdefault(name, path)
    stamped = [
        path
        for path in rotations.values()
        if _get_archived_log_rotation_epoch(path) is not None
    ]
    unstamped = [path for path in rotations.values() if path not in stamped]
    selected = (
        _select_archived_agent_logs(stamped, start_time=start_time, end_time=end_time)
        + unstamped
    )
    logger.info(
        f"[ARISTA_UTILS] Found {len(rotations)} rotation(s) of {log_name}; "
        f"selected {len(selected)} for the requested window: {selected}"
    )
    return selected


async def read_agent_log_rotations(
    driver: t.Any,
    rotations: t.Sequence[str],
    *,
    start_time: Optional[int] = None,
    end_time: Optional[int] = None,
    matching_literal: Optional[str] = None,
    max_bytes: int = LIVE_AGENT_LOG_MAX_BYTES,
) -> str:
    """Read rotations, filtered on the device by window and literal.

    An empty result means every rotation was read in full and nothing in it
    matched. Together the reads return at most ``max_bytes``.

    Raises:
        RotatedAgentLogUnreadableError: A rotation was gone when read, e.g.
            moved or compressed after it was found, or could not be read in
            full.
        AgentLogTooLargeError: More than ``max_bytes`` remain after filtering.
    """
    contents = []
    remaining = max_bytes
    for rotation in rotations:
        read_cmd = _build_rotation_read_cmd(
            rotation,
            start_time=start_time,
            end_time=end_time,
            matching_literal=matching_literal,
            max_bytes=remaining,
        )
        try:
            output = await driver.async_execute_show_or_configure_cmd_on_shell(read_cmd)
            reply = _extract_marked_output(output, rotation)
        except Exception as e:
            raise ArchivedLogError(
                f"[ARISTA_UTILS] Failed to read rotated log {rotation}: {e}"
            ) from e
        content = _parse_rotation_read(
            reply,
            rotation,
            start_time=start_time,
            end_time=end_time,
            matching_literal=matching_literal,
            max_bytes=max_bytes,
        )
        if content:
            contents.append(content)
            remaining -= len(content.encode("utf-8", errors="surrogateescape")) + 1
    return "\n".join(contents)


def _parse_rotation_read(
    reply: str,
    rotation: str,
    *,
    start_time: Optional[int],
    end_time: Optional[int],
    matching_literal: Optional[str],
    max_bytes: int,
) -> str:
    present, _, rest = reply.partition("\n")
    if present.strip() != _LIVE_LOG_PRESENT_MARKER:
        raise RotatedAgentLogUnreadableError(f"{rotation} is no longer present")
    content, _, status_line = rest.rpartition("\n")
    if not status_line.startswith(_ROTATION_READ_STATUS_MARKER):
        raise RotatedAgentLogUnreadableError(
            f"{rotation} could not be read in full (no read status)"
        )
    if content.rpartition("\n")[2].strip() == _LIVE_LOG_TRUNCATED_MARKER:
        window = log_parsing_utils.format_time_range(start_time, end_time)
        raise AgentLogTooLargeError(
            f"{rotation}: more than {max_bytes} bytes of rotated logs remain after "
            f"filtering on the device{window or ' (no time window)'} with literal "
            f"{matching_literal!r}; too large to read over FCR"
        )
    status = status_line.removeprefix(_ROTATION_READ_STATUS_MARKER).strip()
    if status != "0":
        raise RotatedAgentLogUnreadableError(
            f"{rotation} could not be read in full (read exit status {status or 'missing'})"
        )
    return content


def _get_archived_log_rotation_epoch(archived_file: str) -> Optional[int]:
    match = _ARCHIVED_LOG_ROTATION_EPOCH_RE.search(archived_file)
    return int(match.group(1)) if match else None


def _select_archived_agent_logs(
    archived_files: t.Iterable[str],
    *,
    start_time: Optional[int],
    end_time: Optional[int],
) -> t.List[str]:
    files = sorted(set(archived_files))
    if start_time is None or end_time is None:
        return files

    files_with_epochs = []
    files_without_epochs = []
    for archived_file in files:
        rotation_epoch = _get_archived_log_rotation_epoch(archived_file)
        if rotation_epoch is None:
            files_without_epochs.append(archived_file)
        else:
            files_with_epochs.append((rotation_epoch, archived_file))

    if files_without_epochs:
        raise ArchivedLogError(
            "Cannot determine rotation time for archived log file(s): "
            + ", ".join(files_without_epochs)
        )

    files_with_epochs.sort()
    selected = [
        archived_file
        for rotation_epoch, archived_file in files_with_epochs
        if start_time <= rotation_epoch <= end_time
    ]

    first_rotation_after_window = next(
        (
            archived_file
            for rotation_epoch, archived_file in files_with_epochs
            if rotation_epoch > end_time
        ),
        None,
    )
    if first_rotation_after_window is not None:
        selected.append(first_rotation_after_window)

    return selected


_AGENT_LOG_WINDOW_AWK = (
    "BEGIN { wraps = start > end } "
    "{ is_timestamp = length($0) >= 15 "
    "&& substr($0, 1, 1) ~ /[[:alpha:]]/ "
    "&& substr($0, 2, 4) ~ /^[[:digit:]][[:digit:]][[:digit:]][[:digit:]]$/ "
    '&& substr($0, 6, 1) == " " '
    "&& substr($0, 7, 2) ~ /^[[:digit:]][[:digit:]]$/ "
    '&& substr($0, 9, 1) == ":" '
    "&& substr($0, 10, 2) ~ /^[[:digit:]][[:digit:]]$/ "
    '&& substr($0, 12, 1) == ":" '
    "&& substr($0, 13, 2) ~ /^[[:digit:]][[:digit:]]$/; "
    "if (is_timestamp) { key = substr($0, 2, 13); "
    "keep = wraps ? (key >= start || key <= end) "
    ": (key >= start && key <= end) } "
    "if (keep) print }"
)


def _build_log_filter_pipeline(
    source: str,
    *,
    start_time: Optional[int],
    end_time: Optional[int],
    matching_literal: Optional[str],
) -> str:
    """``source`` piped through the device-side time window and literal."""
    pipeline = source
    if start_time is not None and end_time is not None:
        # Device logs are stamped in UTC, so the device-side keys must be UTC
        # too; local-time keys select the wrong window and the Python filter
        # then drops it.
        start_key = shlex.quote(time.strftime("%m%d %H:%M:%S", time.gmtime(start_time)))
        end_key = shlex.quote(time.strftime("%m%d %H:%M:%S", time.gmtime(end_time)))
        pipeline += (
            f" | awk -v start={start_key} -v end={end_key} "
            f"{shlex.quote(_AGENT_LOG_WINDOW_AWK)}"
        )
    if matching_literal is not None:
        pipeline += f" | grep -F -- {shlex.quote(matching_literal)}"
    return pipeline


def _build_archived_log_read_cmd(
    archived_file: str,
    *,
    start_time: Optional[int],
    end_time: Optional[int],
    matching_literal: Optional[str],
) -> str:
    payload = _build_log_filter_pipeline(
        f"gzip -cd -- {shlex.quote(archived_file)} 2>/dev/null",
        start_time=start_time,
        end_time=end_time,
        matching_literal=matching_literal,
    )
    if matching_literal is not None:
        payload += " || true"
    return _wrap_in_privileged_shell(payload)


def _build_rotation_read_cmd(
    rotation: str,
    *,
    start_time: Optional[int],
    end_time: Optional[int],
    matching_literal: Optional[str],
    max_bytes: int,
) -> str:
    quoted_file = shlex.quote(rotation)
    source = "gzip -cd" if rotation.endswith(".gz") else "cat"
    pipeline = _build_log_filter_pipeline(
        f"{source} -- {quoted_file} 2>/dev/null",
        start_time=start_time,
        end_time=end_time,
        matching_literal=matching_literal,
    )
    # PIPESTATUS[0] is the reader's own status: a rotation moved or truncated
    # after `test -f` must not read as an empty, matchless log.
    return _wrap_in_privileged_shell(
        f"if test -f {quoted_file}; then echo {_LIVE_LOG_PRESENT_MARKER}; "
        f"{pipeline} | LC_ALL=C awk -v max={max(max_bytes, 0)} "
        f"-v marker={_LIVE_LOG_TRUNCATED_MARKER} "
        f"{shlex.quote(_LIVE_LOG_BUDGET_AWK)}; "
        f'echo "{_ROTATION_READ_STATUS_MARKER}${{PIPESTATUS[0]}}"; fi'
    )


def _build_live_log_read_cmd(
    log_file: str,
    *,
    start_time: Optional[int],
    end_time: Optional[int],
    matching_literal: Optional[str],
    max_bytes: int,
) -> str:
    quoted_file = shlex.quote(log_file)
    pipeline = _build_log_filter_pipeline(
        f"cat -- {quoted_file}",
        start_time=start_time,
        end_time=end_time,
        matching_literal=matching_literal,
    )
    return _wrap_in_privileged_shell(
        f"if test -f {quoted_file}; then echo {_LIVE_LOG_PRESENT_MARKER}; "
        f"{pipeline} | LC_ALL=C awk -v max={max_bytes} "
        f"-v marker={_LIVE_LOG_TRUNCATED_MARKER} "
        f"{shlex.quote(_LIVE_LOG_BUDGET_AWK)}; fi"
    )


async def read_live_agent_log(
    driver: t.Any,
    log_file: str,
    *,
    start_time: Optional[int] = None,
    end_time: Optional[int] = None,
    matching_literal: Optional[str] = None,
    max_bytes: int = LIVE_AGENT_LOG_MAX_BYTES,
) -> str:
    """Read a live agent log as filtered on the device.

    The device keeps only the lines inside ``start_time``..``end_time`` (UTC)
    and, with ``matching_literal``, only the lines containing it, so a log far
    larger than one FCR read is never transferred whole.

    Raises:
        FileNotFoundError: The log no longer exists, e.g. it was rotated.
        AgentLogTooLargeError: More than ``max_bytes`` remain after filtering.
    """
    output = await driver.async_execute_show_or_configure_cmd_on_shell(
        _build_live_log_read_cmd(
            log_file,
            start_time=start_time,
            end_time=end_time,
            matching_literal=matching_literal,
            max_bytes=max_bytes,
        )
    )
    present, _, content = _extract_marked_output(output, log_file).partition("\n")
    if present.strip() != _LIVE_LOG_PRESENT_MARKER:
        raise FileNotFoundError(f"{log_file} does not exist")
    if content.rpartition("\n")[2].strip() == _LIVE_LOG_TRUNCATED_MARKER:
        window = log_parsing_utils.format_time_range(start_time, end_time)
        raise AgentLogTooLargeError(
            f"{log_file}: more than {max_bytes} bytes remain after filtering on "
            f"the device{window or ' (no time window)'} with literal "
            f"{matching_literal!r}; too large to read over FCR"
        )
    return content


def _wrap_in_privileged_shell(payload: str) -> str:
    """Bracket ``payload`` with sentinels so its output can be found exactly.

    The markers are echoed on the SAME shell line as the payload, deliberately.
    The shell echoes a line before executing it, so a separate ``echo BEGIN``
    line would put the payload's own echo AFTER the begin marker and back inside
    the extracted region, which is precisely the failure this exists to prevent.
    Emitting all three as one compound command means the single echoed line
    precedes the begin marker and lands outside.

    Args:
        payload: Shell command whose stdout is the content the caller wants.

    Returns:
        The full privileged-shell command, ready for
        ``async_execute_show_or_configure_cmd_on_shell``.
    """
    return (
        "bash sudo su\n"
        f"echo {_OUTPUT_BEGIN_MARKER}; {payload}; echo {_OUTPUT_END_MARKER}\n"
        "exit"
    )


def _extract_marked_output(content: str, source: str) -> str:
    """Return only the lines strictly between the sentinels.

    Matching is by exact line equality, not substring: the echoed command
    CONTAINS both marker names, so a substring test would select the echo as the
    begin marker and defeat the whole mechanism.

    Args:
        content: Raw text returned by the privileged shell.
        source: Archived file the content came from, for the error message.

    Returns:
        The device output with the command echo, prompts and banners removed.

    Raises:
        ArchivedLogError: Either sentinel is missing or they arrive out of
            order. Read output that cannot be delimited is not returned as-is,
            because an undelimited read is how the command echo reached the
            callers' matching in the first place; failing here is loud, whereas
            passing it through is a wrong answer that looks like a real one.
    """
    lines = [_ANSI_ESCAPE_RE.sub("", line) for line in content.splitlines()]
    begin_index: Optional[int] = None
    end_index: Optional[int] = None
    for index, line in enumerate(lines):
        stripped = line.strip()
        if begin_index is None:
            if stripped == _OUTPUT_BEGIN_MARKER:
                begin_index = index
        elif stripped == _OUTPUT_END_MARKER:
            end_index = index
            break
    if begin_index is None or end_index is None:
        raise ArchivedLogError(
            f"[ARISTA_UTILS] Could not delimit shell output for {source}: "
            f"begin marker {'found' if begin_index is not None else 'missing'}, "
            f"end marker {'found' if end_index is not None else 'missing'}"
        )
    return "\n".join(lines[begin_index + 1 : end_index]).strip("\n")


async def check_eos_system_logs(
    driver: t.Any,
    start_time: t.Optional[int] = None,
    end_time: t.Optional[int] = None,
) -> t.List[str]:
    """
    Check EOS system logs for emergency/critical/error entries.

    Args:
        driver: Device driver
        start_time: Optional start time filter (Unix timestamp)
        end_time: Optional end time filter (Unix timestamp)

    Returns:
        List of formatted log entries that match the time filter (if provided)
    """
    log_commands = [
        ("show logging emergencies", "emergency"),
        ("show logging critical", "critical"),
        (_EOS_SHOW_LOGGING_ERRORS_COMMAND, "error"),
    ]

    all_entries = []
    for cmd, log_type in log_commands:
        logger.info(f"[ARISTA_UTILS] Running system log command: {cmd}")

        output = await driver.async_run_cmd_on_shell(cmd)
        entries = parse_eos_log_output(output, log_type, start_time, end_time)
        all_entries.extend(entries)

        logger.info(f"[ARISTA_UTILS] Found {len(entries)} {log_type} entries")

    logger.info(f"[ARISTA_UTILS] Total system log entries: {len(all_entries)}")
    return all_entries


def parse_eos_log_output(
    output: str,
    log_type: str,
    start_time: t.Optional[int] = None,
    end_time: t.Optional[int] = None,
) -> t.List[str]:
    """
    Parse EOS logging command output with optional time filtering.

    Args:
        output: Raw output from EOS logging command
        log_type: Type of log (emergency, critical, error)
        start_time: Optional start time filter (Unix timestamp)
        end_time: Optional end time filter (Unix timestamp)

    Returns:
        List of formatted log entries that match the time filter (if provided)
    """
    # Parse all log entries first
    raw_entries = [
        line
        for line in output.strip().split("\n")
        if line.strip() and "#" not in line.strip()
    ]

    # Apply time filtering if specified
    if start_time and end_time:
        # Use EOS-specific time filtering logic for system logs
        filtered_entries = []
        for line in raw_entries:
            if log_parsing_utils.is_eos_system_log_line_in_time_range(
                line, start_time, end_time
            ):
                filtered_entries.append(line)
        raw_entries = filtered_entries

    # Format the entries
    return [f"[{log_type.upper()}] {line}" for line in raw_entries]


def classify_eos_system_log_entries(
    entries: t.Sequence[str],
) -> EosSystemLogClassification:
    """Exclude recovery mnemonics and classify every other entry as an issue."""
    issues_with_indexes: list[tuple[int, str]] = []
    excluded: list[str] = []
    for index, entry in enumerate(entries):
        mnemonic_match = _EOS_LOG_MNEMONIC_RE.search(entry)
        mnemonic = mnemonic_match.group(1).upper() if mnemonic_match else ""
        if any(mnemonic.endswith(suffix) for suffix in _EOS_EXCLUDED_MNEMONIC_SUFFIXES):
            excluded.append(entry)
        else:
            issues_with_indexes.append((index, entry))
    return EosSystemLogClassification(
        issues=tuple(entry for _, entry in issues_with_indexes),
        excluded=tuple(excluded),
        issues_with_indexes=tuple(issues_with_indexes),
    )


async def get_eos_error_log_classification(
    driver: t.Any,
    start_time: t.Optional[int] = None,
    end_time: t.Optional[int] = None,
) -> EosSystemLogClassification:
    """Read EOS error logs and apply the shared exclusion policy."""
    output = await driver.async_run_cmd_on_shell(_EOS_SHOW_LOGGING_ERRORS_COMMAND)
    entries = parse_eos_log_output(output, "error", start_time, end_time)
    return classify_eos_system_log_entries(entries)


# Daemon status monitoring utilities


@dataclass(frozen=True)
class DaemonStatus:
    """Immutable daemon status information."""

    is_running: bool
    pid: t.Optional[str] = None
    uptime: t.Optional[str] = None


class DaemonParsingError(Exception):
    """Raised when daemon output parsing fails."""

    pass


class ArchivedLogError(Exception):
    """Raised when archived log processing fails."""

    pass


class AgentLogTooLargeError(Exception):
    """An agent log still exceeds one FCR read after filtering on the device."""


class NexthopGroupDataTooLargeError(Exception):
    """The compressed nexthop-group table exceeds its read budget."""


class RotatedAgentLogUnreadableError(Exception):
    """A rotation found on the device could not be read in full."""


def parse_daemon_output(daemon_name: str, output: str) -> DaemonStatus:
    """
    Parse daemon command output to extract status information.

    Expected format from 'show daemon <name>':
    Process: Bgpcpp (running with PID 12765)
    Uptime: 0:33:54 (Start time: Fri Sep 26 04:40:12 2025)

    Args:
        daemon_name: Name of the daemon to parse status for
        output: Raw command output from daemon status query

    Returns:
        DaemonStatus object containing parsed information

    Raises:
        DaemonParsingError: If output format is unexpected or parsing fails
    """
    if not output or not output.strip():
        logger.warning(f"Empty daemon output for {daemon_name}")
        return DaemonStatus(is_running=False)

    try:
        lines = output.strip().split("\n")
        is_running = False
        pid = None
        uptime = None

        # Regex patterns for robust parsing - handle both "Process:" and "Agent:" prefixes
        process_pattern = re.compile(
            rf"(?:Process|Agent):\s+{re.escape(daemon_name)}\s+\(running with PID\s+(\d+)\)",
            re.IGNORECASE,
        )
        uptime_pattern = re.compile(r"Uptime:\s+([^\(]+)", re.IGNORECASE)

        for line in lines:
            line = line.strip()
            if not line:
                continue

            # Check for running process with PID
            process_match = process_pattern.search(line)
            if process_match:
                is_running = True
                pid = process_match.group(1)
                logger.debug(f"Found running daemon {daemon_name} with PID {pid}")
                continue

            # Check for uptime information
            uptime_match = uptime_pattern.search(line)
            if uptime_match:
                uptime = uptime_match.group(1).strip()
                logger.debug(f"Found uptime for {daemon_name}: {uptime}")
                continue

        return DaemonStatus(is_running=is_running, pid=pid, uptime=uptime)

    except (AttributeError, IndexError) as e:
        error_msg = f"Failed to parse daemon output for {daemon_name}: {e}"
        logger.error(error_msg)
        raise DaemonParsingError(error_msg) from e


async def get_daemon_status_comprehensive(
    driver: t.Any, daemon_name: str
) -> DaemonStatus:
    """
    Get comprehensive daemon status using multiple methods for reliability.

    This function combines 'show daemon' output parsing with direct process lookup
    using the existing find_process_pid function for enhanced accuracy.

    Args:
        driver: Device driver for running commands
        daemon_name: Name of the daemon to check

    Returns:
        DaemonStatus with the most accurate information available
    """

    daemon_cmd = f"show daemon {daemon_name}"
    logger.debug(f"Getting daemon status via: {daemon_cmd}")
    daemon_output = await driver.async_run_cmd_on_shell(daemon_cmd)

    status = parse_daemon_output(daemon_name, daemon_output)

    return status


def parse_uptime_to_seconds(uptime_str: str) -> t.Optional[int]:
    """
    Convert uptime string to seconds with robust parsing.

    Supports formats:
    - H:M:S (e.g., '1:23:45')
    - M:S (e.g., '23:45')
    - Days included (e.g., '2 days, 1:23:45')

    Args:
        uptime_str: Uptime string from daemon output

    Returns:
        Total seconds as integer, or None if parsing fails
    """
    if not uptime_str or not uptime_str.strip():
        return None

    try:
        # Clean the input string
        clean_str = uptime_str.strip()

        # Handle days format: "2 days, 1:23:45"
        days = 0
        if "day" in clean_str.lower():
            parts = clean_str.split(",")
            if len(parts) >= 2:
                # Extract days
                day_part = parts[0].strip()
                day_match = re.search(r"(\d+)\s+days?", day_part, re.IGNORECASE)
                if day_match:
                    days = int(day_match.group(1))
                clean_str = parts[1].strip()
            else:
                # Only days, no time component
                day_match = re.search(r"(\d+)\s+days?", clean_str, re.IGNORECASE)
                if day_match:
                    return int(day_match.group(1)) * 24 * 3600
                return None

        # Parse time components: H:M:S or M:S
        time_parts = clean_str.split(":")
        time_parts = [
            int(part.strip()) for part in time_parts if part.strip().isdigit()
        ]

        total_seconds = days * 24 * 3600

        if len(time_parts) == 3:  # H:M:S format
            hours, minutes, seconds = time_parts
            total_seconds += hours * 3600 + minutes * 60 + seconds
        elif len(time_parts) == 2:  # M:S format
            minutes, seconds = time_parts
            total_seconds += minutes * 60 + seconds
        elif len(time_parts) == 1:  # Just seconds
            total_seconds += time_parts[0]
        else:
            logger.warning(f"Unexpected uptime format: {uptime_str}")
            return None

        return total_seconds

    except (ValueError, AttributeError, IndexError) as e:
        logger.warning(f"Failed to parse uptime '{uptime_str}': {e}")
        return None


def parse_daemon_start_time(daemon_output: str) -> t.Optional[datetime]:
    """
    Parse daemon start time from 'show daemon' output.

    Expected format:
        Uptime: 1:22:11 (Start time: Sun Nov 23 16:27:04 2025)

    Args:
        daemon_output: Raw output from 'show daemon <name>' command

    Returns:
        datetime object of when daemon started, or None if parsing fails
    """
    if not daemon_output or not daemon_output.strip():
        logger.warning("Empty daemon output, cannot parse start time")
        return None

    try:
        for line in daemon_output.split("\n"):
            if "Start time:" in line:
                # Extract the datetime string after "Start time: "
                # Format: "Uptime: 1:22:11 (Start time: Sun Nov 23 16:27:04 2025)"
                start_time_str = line.split("Start time:")[-1].strip().rstrip(")")
                # Parse format: "Sun Nov 23 16:27:04 2025"
                return datetime.strptime(start_time_str, "%a %b %d %H:%M:%S %Y")
        logger.warning(f"No 'Start time:' found in daemon output:\n{daemon_output}")
        return None
    except (ValueError, IndexError) as e:
        logger.warning(f"Failed to parse daemon start time: {e}")
        return None


async def get_latest_files(file_set: t.Set[str], n: int = 3) -> t.List[str]:
    """
    Extract the n files with the latest timestamps from a set of filenames.

    Args:
        file_set: Set of file paths with format containing timestamp after last underscore
        n: Number of latest files to return (default: 2)

    Returns:
        List of n file paths with the latest timestamps
    """

    def extract_timestamp(filepath: str) -> int:
        # Extract timestamp from filename (after last underscore, before .gz if present)
        filename = filepath.split("/")[-1]

        # Only process files ending with .gz or no extension
        if not (filename.endswith(".gz")):
            return int(time.time())
        # Remove .gz extension if present
        timestamp_str = filename.replace(".gz", "").split("_")[-1]

        try:
            return int(timestamp_str)
        except ValueError:
            return int(time.time())

    # Sort files by timestamp in descending order and return top n
    sorted_files = sorted(file_set, key=extract_timestamp, reverse=True)
    return sorted_files[:n]


async def get_archived_logs_data(
    driver: t.Any,
    daemon_name: str,
    pid: str,
    time_stamp_str: t.Optional[str] = None,
    file_count_to_parse: int = 3,
    time_to_mointor: int = 30,
) -> t.Tuple[str, int]:
    """
    Retrieve and process archived agent logs for a specific daemon and process ID.
    This function searches for archived log files (*.gz) in the ARCHIVED_AGENT_LOGS_PATH
    directory that match the daemon's log file pattern. It processes the latest log files
    using a filtering script, reads the filtered output, analyzes the log updates, and
    returns the combined results as a string.
    Args:
        driver (Any): Device driver object used to execute shell commands asynchronously.
        daemon_name (str): Name of the daemon whose logs are to be retrieved.
        pid (str): Process ID of the daemon.
        time_stamp_str (str): Timestamp string used for analyzing log updates.
        file_count_to_parse (int, optional): Number of latest archived log files to process. Defaults to 3.
    Returns:
        Tuple[datetime.timedelta, int]:
            - The time difference between the highest and lowest timestamps in the logs.
            - The total count of log updates found.
    """
    if time_stamp_str is None:
        time_stamp_str = datetime.now().strftime("%H:%M:%S")

    # Clean up any previous filtered logs
    await driver.async_run_cmd_on_shell("rm -f /tmp/filtered_logs")
    log_file_path = get_agent_log_file(daemon_name, pid)
    log_name = log_file_path.split("/")[-1]
    logger.info(
        f"[ARISTA_UTILS] Searching for archived logs in {ARCHIVED_AGENT_LOGS_PATH} matching {log_name}*.gz"
    )
    # Find matching archived log files
    find_cmd = (
        f"bash find {ARCHIVED_AGENT_LOGS_PATH} -name '{log_name}*' 2>/dev/null || true"
    )
    output = await driver.async_execute_show_or_configure_cmd_on_shell(find_cmd)
    if not output or not output.strip():
        logger.info(
            f"[ARISTA_UTILS] No archived logs found in {ARCHIVED_AGENT_LOGS_PATH}"
        )
        return ("0:00:00", 0)
    archived_files = {f.strip() for f in output.strip().split("\n") if f.strip()}
    required_files = await get_latest_files(archived_files, file_count_to_parse)
    # Run the filtering script on the required files
    bash_command = (
        f"bash sudo su\ncd /mnt/flash\n./filtering_script.sh {' '.join(required_files)}"
    )
    await driver.async_execute_show_or_configure_cmd_on_shell(bash_command)
    # Read the filtered logs
    read_cmd = "bash cat /tmp/filtered_logs"
    content = await driver.async_execute_show_or_configure_cmd_on_shell(read_cmd)
    # Analyze the log updates
    complete_found_data = await analyze_log_updates(
        content, end_timestamp_str=time_stamp_str, time_window_minutes=time_to_mointor
    )
    lowest = complete_found_data["lowest_timestamp"]
    highest = complete_found_data["highest_timestamp"]
    # Define the format
    fmt = "%H:%M:%S.%f"
    # Convert to datetime objects
    if lowest is None or highest is None:
        return ("0:00:00", 0)
    lowest_dt = datetime.strptime(lowest, fmt)
    highest_dt = datetime.strptime(highest, fmt)
    # Calculate the difference
    time_diff = highest_dt - lowest_dt
    # Extract total count
    total_count = complete_found_data["total_count"]
    # Clean up filtered logs
    await driver.async_run_cmd_on_shell("rm -f /tmp/filtered_logs")
    return (str(time_diff), total_count)


async def analyze_log_updates(
    log_string: str,
    end_timestamp_str: str,
    time_window_minutes: int = 10,
) -> t.Dict[str, t.Any]:
    """
    Analyze log entries within a time window and calculate update statistics.

    Args:
        log_string: Multi-line log string
        start_timestamp_str: Starting timestamp in format "HH:MM:SS" (e.g., "15:15:12")
        time_window_minutes: Time window in minutes (default: 10)

    Returns:
        dict with keys:
            - lowest_timestamp: Earliest timestamp in range
            - highest_timestamp: Latest timestamp in range
            - total_count: Sum of all update counts
            - entries: List of matching entries with timestamps and counts
    """
    end_time = datetime.strptime(end_timestamp_str, "%H:%M:%S")
    start_time = end_time - timedelta(minutes=time_window_minutes)
    pattern = r"I\d{4} (\d{2}:\d{2}:\d{2}\.\d+).*Programmed HW with (\d+) updates\."

    matching_entries = []

    for line in log_string.strip().split("\n"):
        match = re.search(pattern, line)
        if match:
            timestamp_str = match.group(1)
            count = int(match.group(2))

            log_time = datetime.strptime(timestamp_str.split(".")[0], "%H:%M:%S")
            if start_time <= log_time <= end_time:
                matching_entries.append(
                    {"timestamp": timestamp_str, "count": count, "line": line.strip()}
                )

    if not matching_entries:
        return {
            "lowest_timestamp": None,
            "highest_timestamp": None,
            "total_count": 0,
            "entries": [],
        }

    unique_entries = []
    seen = set()

    for entry in matching_entries:
        entry_tuple = (entry["timestamp"], entry["count"], entry["line"])
        if entry_tuple not in seen:
            seen.add(entry_tuple)
            unique_entries.append(entry)
    timestamps = [e["timestamp"] for e in unique_entries]
    # pyrefly: ignore [no-matching-overload]
    total_count = sum(e["count"] for e in unique_entries)
    return {
        "lowest_timestamp": min(timestamps),
        "highest_timestamp": max(timestamps),
        "total_count": total_count,
        "entries": unique_entries,
    }


async def parse_ipv6_prefix(prefix_bin: bytes, num_bits: int) -> str:
    """Convert binary IPv6 prefix to readable format"""
    if len(prefix_bin) == 16:
        ipv6_int = int.from_bytes(prefix_bin, byteorder="big")
        parts = []
        for i in range(8):
            parts.append(format((ipv6_int >> (112 - i * 16)) & 0xFFFF, "x"))
        return f"{':'.join(parts)}/{num_bits}"
    return f"<binary:{prefix_bin.hex()}>/{num_bits}"


async def parse_ipv4_prefix(prefix_bin: bytes, num_bits: int) -> str:
    """Convert binary IPv4 prefix to readable format"""
    if len(prefix_bin) == 4:
        ipv4_int = int.from_bytes(prefix_bin, byteorder="big")
        parts = []
        for i in range(4):
            parts.append(str((ipv4_int >> (24 - i * 8)) & 0xFF))
        return f"{'.'.join(parts)}/{num_bits}"
    return f"<binary:{prefix_bin.hex()}>/{num_bits}"


async def parse_bgp_paths(paths_list: List[t.Any], afi: str) -> set[str]:
    """
    Parse BGP paths and group prefixes by their next hops.
    Only processes paths where peer_description contains 'EBGP'.

    Returns:
        set: Set of next hop strings for EBGP paths
    """
    best_paths = paths_list
    # Filter for EBGP paths
    ebgp_paths = [path for path in best_paths if "EBGP" in path.peer_description]

    if not ebgp_paths:
        logger.info("No EBGP paths found in the data")
        return set()

    next_hops = set()

    for path in ebgp_paths:
        next_hop = path.next_hop
        if afi == "v6":
            next_hop_str = await parse_ipv6_prefix(
                next_hop.prefix_bin, next_hop.num_bits
            )
        else:
            next_hop_str = await parse_ipv4_prefix(
                next_hop.prefix_bin, next_hop.num_bits
            )

        next_hops.add(next_hop_str)

    return set(sorted(next_hops))


def detect_daemon_restart(
    daemon_name: str,
    pre_status: DaemonStatus,
    post_status: DaemonStatus,
    test_duration_seconds: int,
    tolerance_factor: float = 0.1,
) -> t.Optional[str]:
    """
    Detect daemon restart by comparing status snapshots.

    Args:
        daemon_name: Name of the daemon being monitored
        pre_status: Daemon status before test
        post_status: Daemon status after test
        test_duration_seconds: Expected test duration
        tolerance_factor: Acceptable variance in uptime calculation (0.1 = 10%)

    Returns:
        Restart reason string if restart detected, None otherwise
    """
    # Check if daemon stopped running
    if pre_status.is_running and not post_status.is_running:
        return f"daemon stopped running (was PID {pre_status.pid})"

    # Check if daemon wasn't running before
    if not pre_status.is_running:
        if post_status.is_running:
            return f"daemon started during test (now PID {post_status.pid})"
        return None  # Still not running, no restart

    # Both statuses show daemon running - check for restart indicators
    if not post_status.is_running:
        return "daemon not running after test"

    # Compare PIDs (most reliable indicator)
    if pre_status.pid and post_status.pid and pre_status.pid != post_status.pid:
        return f"PID changed from {pre_status.pid} to {post_status.pid}"

    # Compare uptimes for restart detection
    if pre_status.uptime and post_status.uptime:
        pre_seconds = parse_uptime_to_seconds(pre_status.uptime)
        post_seconds = parse_uptime_to_seconds(post_status.uptime)

        if pre_seconds is not None and post_seconds is not None:
            expected_min_uptime = pre_seconds + int(
                test_duration_seconds * (1 - tolerance_factor)
            )

            if post_seconds < expected_min_uptime:
                return (
                    f"uptime decreased unexpectedly "
                    f"(pre: {pre_status.uptime} -> post: {post_status.uptime}, "
                    f"expected min: {expected_min_uptime}s)"
                )

    return None


def interface_name_to_short_format(interface_name: str) -> str:
    """
    Converts interface name from full format to short format.

    Example:
        'Ethernet3/1/3' -> 'et3_1_3'

    Args:
        interface_name: Full interface name (e.g., 'Ethernet3/1/3')

    Returns:
        Shortened format (e.g., 'et3_1_3')
    """
    if interface_name.startswith("Ethernet"):
        # Remove 'Ethernet' prefix and add 'et' prefix
        short_name = "et" + interface_name[len("Ethernet") :]
        # Replace '/' with '_'
        short_name = short_name.replace("/", "_")
        return short_name

    # For other interface types, just replace '/' with '_'
    return interface_name.replace("/", "_")


@dataclass(frozen=True)
class NexthopGroupSummary:
    """Nexthop group summary information from Arista device."""

    num_groups_configured: int
    num_unprogrammed_groups: int
    nexthop_group_sizes: t.Dict[int, int]
    nexthop_group_types: t.Dict[str, int]
    # None when the EOS release does not print the "programmed as drop" line.
    num_drop_groups: int | None = None


def _parse_nexthop_group_rows(
    data: t.Any,
    *,
    name_prefix: str | None = None,
) -> dict[str, tuple[int, bool, int]]:
    groups = data.get("nexthopGroups") if isinstance(data, dict) else None
    if not isinstance(groups, dict):
        raise ValueError("show nexthop-group JSON is missing nexthopGroups")

    result: dict[str, tuple[int, bool, int]] = {}
    for key, group in groups.items():
        if not isinstance(group, dict):
            raise ValueError(f"nexthop group {key!r} is not a JSON object")
        name = group.get("nexthopGroupName")
        if not isinstance(name, str):
            raise ValueError(f"nexthop group {key!r} has invalid name {name!r}")
        if name_prefix is not None and not name.startswith(name_prefix):
            continue
        if name in result:
            raise ValueError(f"duplicate nexthop group name {name!r}")
        size = group.get("size")
        programmed_tunnels = group.get("numProgrammedTunnels")
        programmed = group.get("programmed")
        if isinstance(size, bool) or not isinstance(size, int):
            raise ValueError(f"nexthop group {name!r} has invalid size {size!r}")
        if not isinstance(programmed, bool):
            raise ValueError(
                f"nexthop group {name!r} has invalid programmed state {programmed!r}"
            )
        if (
            isinstance(programmed_tunnels, bool)
            or not isinstance(programmed_tunnels, int)
            or programmed_tunnels < 0
        ):
            raise ValueError(
                f"nexthop group {name!r} has invalid numProgrammedTunnels "
                f"{programmed_tunnels!r}"
            )
        result[name] = (size, programmed, programmed_tunnels)
    return result


def parse_bgp_nexthop_group_sizes(data: t.Any) -> dict[str, int]:
    """Return all configured ``bgpgrp_*`` groups and their widths."""
    return {
        name: size
        for name, (
            size,
            _programmed,
            _programmed_tunnels,
        ) in _parse_nexthop_group_rows(data, name_prefix="bgpgrp_").items()
    }


def parse_programmed_bgp_nexthop_group_sizes(data: t.Any) -> dict[str, int]:
    """Return BGP groups whose EOS group-level ``programmed`` state is true."""
    return {
        name: size
        for name, (
            size,
            programmed,
            _programmed_tunnels,
        ) in _parse_nexthop_group_rows(data, name_prefix="bgpgrp_").items()
        if programmed
    }


def parse_nexthop_group_sizes(data: t.Any) -> dict[str, int]:
    """Return every configured EOS nexthop group and its width."""
    return {
        name: size
        for name, (
            size,
            _programmed,
            _programmed_tunnels,
        ) in _parse_nexthop_group_rows(data).items()
    }


def parse_programmed_nexthop_group_sizes(data: t.Any) -> dict[str, int]:
    """Return every EOS nexthop group whose ``programmed`` state is true."""
    return {
        name: size
        for name, (
            size,
            programmed,
            _programmed_tunnels,
        ) in _parse_nexthop_group_rows(data).items()
        if programmed
    }


NEXTHOP_GROUP_JSON_COMMAND = "show nexthop-group | json"
# FCR returns at most 100 MiB per command. A synthetic 4,369 x 140-entry table
# compresses to 21-54 MiB of base64, depending on how random its counters are.
NEXTHOP_GROUP_READ_MAX_BYTES = 64 * 1024 * 1024
_NHG_TRUNCATED_MARKER = "__TAAC_NHG_TRUNCATED__"
# Followed by the exit statuses of the CLI, gzip, base64 and awk, then `time`
# real/user/sys seconds for the CLI and for gzip.
_NHG_STATS_MARKER = "__TAAC_NHG_STATS__"
_NHG_READ_STAGES = ("CLI", "gzip", "base64", "awk")


@dataclass(frozen=True)
class _NexthopGroupReadStats:
    """Where one compressed nexthop-group read spent its time and bytes."""

    cli_wall_seconds: float
    cli_cpu_seconds: float
    gzip_wall_seconds: float
    gzip_cpu_seconds: float
    raw_bytes: int
    gzip_bytes: int
    encoded_bytes: int


def _build_nexthop_group_read_cmd(max_bytes: int) -> str:
    cli = f"/usr/bin/Cli -p 15 -c {shlex.quote(NEXTHOP_GROUP_JSON_COMMAND)}"
    return _wrap_in_privileged_shell(
        "if d=$(mktemp -d); then TIMEFORMAT='%R %U %S'; "
        f'{{ time {cli} 2>&1; echo $? > "$d/rc"; }} 2> "$d/cli" '
        '| { time gzip -1; } 2> "$d/gzip" | base64 '
        f"| LC_ALL=C awk -v max={int(max_bytes)} -v marker={_NHG_TRUNCATED_MARKER} "
        f"{shlex.quote(_LIVE_LOG_BUDGET_AWK)}; "
        'p="${PIPESTATUS[1]} ${PIPESTATUS[2]} ${PIPESTATUS[3]}"; '
        f'echo "{_NHG_STATS_MARKER} $(cat "$d/rc") $p $(tail -n 1 "$d/cli") '
        '$(tail -n 1 "$d/gzip")"; rm -rf -- "$d"; fi'
    )


def _parse_nexthop_group_read_stats(line: str) -> tuple[list[int], list[float]]:
    marker, *fields = line.split()
    statuses = fields[: len(_NHG_READ_STAGES)]
    if (
        marker != _NHG_STATS_MARKER
        or len(fields) != len(_NHG_READ_STAGES) + 6
        or not all(status.isdigit() for status in statuses)
    ):
        raise ValueError(
            f"{NEXTHOP_GROUP_JSON_COMMAND}: the device read did not finish or "
            f"reported no exit statuses (last line {line!r})"
        )
    seconds = [
        float(field.replace(",", ".")) for field in fields[len(_NHG_READ_STAGES) :]
    ]
    return [int(status) for status in statuses], seconds


def _output_head(encoded: str) -> str:
    try:
        compressed = base64.b64decode(encoded)
        return repr(zlib.decompressobj(wbits=31).decompress(compressed, 200))
    except (ValueError, zlib.error):
        return "undecodable"


def _parse_nexthop_group_json(raw: bytes) -> dict[str, t.Any]:
    try:
        data = json.loads(raw)
    except ValueError as error:
        raise ValueError(
            f"{NEXTHOP_GROUP_JSON_COMMAND}: output is not JSON ({error}); it began "
            f"{raw[:200]!r}"
        ) from error
    if not isinstance(data, dict):
        raise ValueError(f"{NEXTHOP_GROUP_JSON_COMMAND} is not a JSON object")
    if data.get("errors"):
        raise ValueError(
            f"{NEXTHOP_GROUP_JSON_COMMAND} returned error {data['errors']}"
        )
    return data


def _decode_nexthop_group_read(
    reply: str, max_bytes: int
) -> tuple[dict[str, t.Any], _NexthopGroupReadStats]:
    *payload, stats_line = reply.splitlines() or [""]
    statuses, (cli_real, cli_user, cli_sys, gz_real, gz_user, gz_sys) = (
        _parse_nexthop_group_read_stats(stats_line)
    )
    # Checked first: the cut at the budget stops every upstream stage.
    if payload and payload[-1].strip() == _NHG_TRUNCATED_MARKER:
        raise NexthopGroupDataTooLargeError(
            f"{NEXTHOP_GROUP_JSON_COMMAND}: more than {max_bytes} bytes after "
            f"gzip and base64 on the device (CLI ran {cli_real:.1f} s); not read "
            "over FCR"
        )
    encoded = "".join("".join(payload).split())
    failed = [
        f"{stage} exit {status}"
        for stage, status in zip(_NHG_READ_STAGES, statuses)
        if status
    ]
    if failed:
        raise ValueError(
            f"{NEXTHOP_GROUP_JSON_COMMAND} failed on the device "
            f"({', '.join(failed)}); output began {_output_head(encoded)}"
        )
    try:
        compressed = base64.b64decode(encoded, validate=True)
        raw = zlib.decompress(compressed, wbits=31)
    except (ValueError, zlib.error) as error:
        raise ValueError(
            f"{NEXTHOP_GROUP_JSON_COMMAND}: could not decode the device reply "
            f"({len(encoded)} base64 bytes): {error}"
        ) from error
    data = _parse_nexthop_group_json(raw)
    stats = _NexthopGroupReadStats(
        cli_wall_seconds=cli_real,
        cli_cpu_seconds=cli_user + cli_sys,
        gzip_wall_seconds=gz_real,
        gzip_cpu_seconds=gz_user + gz_sys,
        raw_bytes=len(raw),
        gzip_bytes=len(compressed),
        encoded_bytes=len(encoded),
    )
    return data, stats


async def get_compressed_nexthop_group_data(
    driver: t.Any,
    *,
    max_bytes: int = NEXTHOP_GROUP_READ_MAX_BYTES,
) -> dict[str, t.Any]:
    """Read ``show nexthop-group | json`` gzip-compressed on the device.

    The CLI output streams through ``gzip -1`` and base64 on the device; the
    host decodes and parses it, so callers get what the uncompressed read
    returns. Per-stage times and sizes are logged at INFO.

    Raises:
        NexthopGroupDataTooLargeError: The base64 reply exceeds ``max_bytes``;
            nothing is truncated.
        ValueError: The reply could not be decoded, or the CLI output is not
            a JSON object.
    """
    started = time.monotonic()
    output = await driver.async_execute_show_or_configure_cmd_on_shell(
        _build_nexthop_group_read_cmd(max_bytes)
    )
    round_trip = time.monotonic() - started
    data, stats = _decode_nexthop_group_read(
        _extract_marked_output(output, NEXTHOP_GROUP_JSON_COMMAND), max_bytes
    )
    logger.info(
        f"[ARISTA_UTILS] {NEXTHOP_GROUP_JSON_COMMAND}: {round_trip:.1f} s round "
        f"trip, {time.monotonic() - started - round_trip:.1f} s host decode; CLI "
        f"{stats.cli_wall_seconds:.1f} s wall, "
        f"{stats.cli_cpu_seconds:.1f} s CPU; gzip {stats.gzip_wall_seconds:.1f} s "
        f"wall, {stats.gzip_cpu_seconds:.1f} s CPU; {stats.raw_bytes} raw bytes, "
        f"{stats.gzip_bytes} gzip bytes, {stats.encoded_bytes} base64 bytes"
    )
    return data


async def get_bgpcpp_version(driver: t.Any) -> str:
    """
    Get BGP++ version from Arista EOS device using driver interface.

    This is a convenience wrapper around the driver's async_get_bgpcpp_version() method.

    Args:
        driver: Device driver for running commands

    Returns:
        Version string (e.g., "fb-bgpcpp:20251106 (platform010, cfebe8b)")
        or "BGP++ (version unknown)" if command fails
    """
    return await driver.async_get_bgpcpp_version()


def _assert_nhg_counters_found(
    found_configured: bool, found_unprogrammed: bool
) -> None:
    """Raise unless both counter lines were seen in the command output.

    Both counts start at 0, so a change to the EOS output wording would
    otherwise yield a well-formed summary reporting zero nexthop groups --
    indistinguishable from a healthy idle device, and passing any
    "count below threshold" assertion forever.
    """
    missing = [
        name
        for name, found in (
            ("Number of Nexthop Groups configured", found_configured),
            ("Number of unprogrammed Nexthop Groups", found_unprogrammed),
        )
        if not found
    ]
    if missing:
        raise ValueError(
            "show nexthop-group summary did not contain the expected counter "
            f"line(s): {', '.join(missing)}. Refusing to report a zero count "
            "that was never read."
        )


async def get_nexthop_group_summary(driver: t.Any) -> NexthopGroupSummary:
    """
    Get and parse nexthop group summary from Arista device.

    Example output:
        eb03.lab.ash6# show nexthop-group summary
        Number of Nexthop Groups configured: 2
        Number of unprogrammed Nexthop Groups: 0

          Nexthop Group Type   Configured
        -------------------- ------------
                          IP            2

          Nexthop Group Size   Configured
        -------------------- ------------
                         140            2

    Args:
        driver: Device driver for running commands

    Returns:
        NexthopGroupSummary with parsed information

    Raises:
        ValueError: If output format is unexpected or parsing fails
    """
    logger.info("[ARISTA_UTILS] Getting nexthop group summary")

    try:
        output = await driver.async_get_nexthop_group_summary()
        logger.debug(f"[ARISTA_UTILS] Nexthop group summary output: {repr(output)}")

        if not output or not output.strip():
            raise ValueError("Empty output from show nexthop-group summary")

        num_groups_configured = 0
        num_unprogrammed_groups = 0
        num_drop_groups: int | None = None
        # Whether the counter lines were actually present. Without this, a
        # change to the EOS output wording leaves both counts at their 0
        # initialisers and the function returns a well-formed summary reporting
        # zero groups -- which reads as a healthy device and passes any
        # "count below threshold" check forever.
        found_configured = False
        found_unprogrammed = False
        nexthop_group_sizes: t.Dict[int, int] = {}
        nexthop_group_types: t.Dict[str, int] = {}

        lines = output.strip().split("\n")
        current_section = None

        for line in lines:
            line = line.strip()
            if not line or line.startswith("-") or line.startswith("#"):
                continue

            # Parse "Number of Nexthop Groups configured: X"
            if "Number of Nexthop Groups configured:" in line:
                match = re.search(r"configured:\s*(\d+)", line)
                if match:
                    num_groups_configured = int(match.group(1))
                    found_configured = True
                    logger.debug(
                        f"[ARISTA_UTILS] Found num_groups_configured: {num_groups_configured}"
                    )
                continue

            # Parse "Number of unprogrammed Nexthop Groups: X"
            if "Number of unprogrammed Nexthop Groups:" in line:
                match = re.search(r"unprogrammed Nexthop Groups:\s*(\d+)", line)
                if match:
                    num_unprogrammed_groups = int(match.group(1))
                    found_unprogrammed = True
                    logger.debug(
                        f"[ARISTA_UTILS] Found num_unprogrammed_groups: {num_unprogrammed_groups}"
                    )
                continue

            if "Nexthop Groups programmed as drop:" in line:
                match = re.search(r"programmed as drop:\s*(\d+)", line)
                if match:
                    num_drop_groups = int(match.group(1))
                continue

            # Detect section headers
            if "Nexthop Group Type" in line and "Configured" in line:
                current_section = "types"
                logger.debug("[ARISTA_UTILS] Entering types section")
                continue

            if "Nexthop Group Size" in line and "Configured" in line:
                current_section = "sizes"
                logger.debug("[ARISTA_UTILS] Entering sizes section")
                continue

            # Parse data rows based on current section
            if current_section == "types":
                parts = line.split()
                if len(parts) == 2 and parts[1].isdigit():
                    group_type = parts[0]
                    count = int(parts[1])
                    nexthop_group_types[group_type] = count
                    logger.debug(
                        f"[ARISTA_UTILS] Found group type: {group_type} = {count}"
                    )
            elif current_section == "sizes":
                parts = line.split()
                if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                    size = int(parts[0])
                    count = int(parts[1])
                    nexthop_group_sizes[size] = count
                    logger.debug(f"[ARISTA_UTILS] Found group size: {size} = {count}")

        _assert_nhg_counters_found(found_configured, found_unprogrammed)

        logger.info(
            f"[ARISTA_UTILS] Parsed nexthop group summary: "
            f"configured={num_groups_configured}, "
            f"unprogrammed={num_unprogrammed_groups}, "
            f"types={nexthop_group_types}, "
            f"sizes={nexthop_group_sizes}"
        )

        return NexthopGroupSummary(
            num_groups_configured=num_groups_configured,
            num_unprogrammed_groups=num_unprogrammed_groups,
            nexthop_group_sizes=nexthop_group_sizes,
            nexthop_group_types=nexthop_group_types,
            num_drop_groups=num_drop_groups,
        )

    except Exception as e:
        error_msg = f"[ARISTA_UTILS] Failed to get nexthop group summary: {e}"
        logger.error(error_msg)
        raise ValueError(error_msg) from e


def generate_self_signed_tls_certs_commands(
    cert_dir: str = "/mnt/fb/certs",
    cert_names: t.Optional[t.List[str]] = None,
) -> t.List[str]:
    """
    Generate shell commands to deploy TLS certificates for BGP++ daemons.

    FibAgent, BGP++, and OpenR daemons require TLS certs at specific paths
    under /mnt/fb/certs/. This function generates commands that:
    1. Skip if valid certs already exist (e.g. from Delegator or manual copy)
    2. Generate a self-signed cert as fallback (TLS only, no authorization)

    Each output PEM file contains both cert + key so ThriftServer can use it
    for mTLS.

    Note: For proper infrasec authorization (required for BGP_SESSION_CHECK
    and Thrift API access), the device needs Meta-issued certs provisioned
    via the EBB Delegator service. Self-signed certs only provide TLS
    encryption, not authorization.
    TODO: Add a TAAC task that calls the EBB Delegator service
    (nettools.ebb.Delegator) to auto-provision proper Meta-issued certs.

    Args:
        cert_dir: Directory to store certs (default: "/mnt/fb/certs")
        cert_names: List of cert filenames to create (default:
            ["AristaFibAgent_server.pem", "Bgpcpp_server.pem",
             "fb-openr_server.pem"])

    Returns:
        List of shell commands to run on the device via
        run_commands_on_shell task.
    """
    if cert_names is None:
        cert_names = [
            "AristaFibAgent_server.pem",
            "Bgpcpp_server.pem",
            "fb-openr_server.pem",
        ]

    cmds = [f"bash mkdir -p {cert_dir}"]

    # Skip cert generation if valid certs already exist
    # (e.g. manually copied or provisioned by Delegator).
    # Check if the cert file exists and contains a private key.
    # If not, generate a self-signed cert with both key + cert.
    first_cert = f"{cert_dir}/{cert_names[0]}"
    cmds.append(
        f"bash test -f {first_cert} && grep -q 'PRIVATE KEY' {first_cert}"
        f" || openssl req -x509 -newkey rsa:2048"
        f" -keyout {first_cert} -nodes"
        f" -out {first_cert}"
        f" -days 365 -subj '/CN=localhost' 2>/dev/null"
    )

    # Copy to remaining cert names (only if they don't already exist)
    for name in cert_names[1:]:
        target = f"{cert_dir}/{name}"
        cmds.append(
            f"bash test -f {target} && grep -q 'PRIVATE KEY' {target}"
            f" || cp {first_cert} {target}"
        )

    return cmds


def generate_ipv4_secondary_addresses(
    base_network: str, peer_count: int, start_offset: int = 10
) -> List[str]:
    """
    Generate IPv4 secondary addresses for BGP peers.

    Uses proper IPv4 arithmetic via ipaddress module to handle overflow
    past .255 when peer_count exceeds ~122 (e.g., 140 eBGP peers).

    Args:
        base_network: Base network (e.g., "10.163.28")
        peer_count: Number of peers (BGP sessions)
        start_offset: Starting offset for IP addresses (default: 10)

    Returns:
        List of IPv4 addresses with /31 prefix (e.g., ["10.163.28.10/31", "10.163.28.12/31", ...])

    Example:
        >>> generate_ipv4_secondary_addresses("10.163.28", 3)
        ["10.163.28.10/31", "10.163.28.12/31", "10.163.28.14/31"]
        >>> generate_ipv4_secondary_addresses("10.163.28", 140)
        ["10.163.28.10/31", ..., "10.163.28.254/31", "10.163.29.0/31", ..., "10.163.29.32/31"]
    """
    from ipaddress import IPv4Address

    base_ip = IPv4Address(f"{base_network}.{start_offset}")
    addresses = []
    for i in range(peer_count):
        addresses.append(f"{base_ip + (i * 2)}/31")
    return addresses


def generate_ipv6_secondary_addresses(
    base_network: str, peer_count: int, start_offset: int = 0x10
) -> List[str]:
    """
    Generate IPv6 secondary addresses for BGP peers.

    Args:
        base_network: Base network (e.g., "2001:db8:1:1:8")
        peer_count: Number of peers (BGP sessions)
        start_offset: Starting offset for IPv6 addresses (default: 0x10 = 16)

    Returns:
        List of IPv6 addresses with /127 prefix

    Example:
        >>> generate_ipv6_secondary_addresses("2001:db8:1:1:8", 3)
        ["2001:db8:1:1:8::10/127", "2001:db8:1:1:8::12/127", "2001:db8:1:1:8::14/127"]
    """
    addresses = []
    for i in range(peer_count):
        # /127 networks: each peer needs 2 IPs, increment by 2
        ip_offset = start_offset + (i * 2)
        addresses.append(f"{base_network}::{ip_offset:x}/127")
    return addresses


async def configure_interface_secondary_ips(
    driver: t.Any,
    interface: str,
    ipv4_addresses: List[str] | None = None,
    ipv6_addresses: List[str] | None = None,
    clear_existing: bool = True,
    all_secondary: bool = False,
    logger_instance: t.Optional[logging.Logger] = None,
) -> None:
    """
    Configure secondary IP addresses on an Arista interface.

    Args:
        driver: Device driver instance
        interface: Interface name (e.g., "Ethernet3/1/1")
        ipv4_addresses: List of IPv4 addresses to configure (e.g., ["10.163.28.10/31", ...])
        ipv6_addresses: List of IPv6 addresses to configure (e.g., ["2001:db8:1:1:8::10/127", ...])
        clear_existing: If True, clear existing IP addresses before configuring new ones (default: True)
        all_secondary: If True, add ALL IPv4 addresses as secondary (no primary).
            Use this when appending IPs to an interface that already has a primary
            address from a previous call. (default: False)
        logger_instance: Optional logger instance

    Raises:
        ValueError: If configuration fails

    Example:
        >>> await configure_interface_secondary_ips(
        ...     driver,
        ...     "Ethernet3/1/1",
        ...     ipv4_addresses=["10.163.28.10/31", "10.163.28.12/31"],
        ...     ipv6_addresses=["2001:db8:1:1:8::10/127"],
        ... )
    """
    log = logger_instance or logger

    try:
        # Build configuration commands
        commands = [
            f"interface {interface}",
            "no switchport",  # Ensure L3 mode
        ]

        # Clear existing IP addresses if requested
        if clear_existing:
            log.info(f"[ARISTA_UTILS] Clearing existing IP addresses on {interface}")
            commands.extend(
                [
                    "no ip address",  # Remove all IPv4 addresses
                    "no ipv6 address",  # Remove all IPv6 addresses
                ]
            )

        # Add IPv4 addresses
        if ipv4_addresses:
            log.info(
                f"[ARISTA_UTILS] Configuring {len(ipv4_addresses)} IPv4 addresses on {interface}"
            )
            for idx, ipv4 in enumerate(ipv4_addresses):
                if idx == 0 and not all_secondary:
                    commands.append(f"ip address {ipv4}")
                else:
                    commands.append(f"ip address {ipv4} secondary")

        # Add IPv6 addresses
        if ipv6_addresses:
            log.info(
                f"[ARISTA_UTILS] Configuring {len(ipv6_addresses)} IPv6 addresses on {interface}"
            )
            commands.append("ipv6 enable")
            for ipv6 in ipv6_addresses:
                commands.append(f"ipv6 address {ipv6}")

        # Apply configuration
        config_block = "\n".join(commands)
        log.info(f"[ARISTA_UTILS] Applying interface configuration:\n{config_block}")

        await driver.async_run_cmd_on_shell(f"configure\n{config_block}\nend")

        log.info(
            f"[ARISTA_UTILS] Successfully configured IPs on {interface}: "
            f"{len(ipv4_addresses or [])} IPv4, {len(ipv6_addresses or [])} IPv6"
        )

    except Exception as e:
        error_msg = (
            f"[ARISTA_UTILS] Failed to configure secondary IPs on {interface}: {e}"
        )
        log.error(error_msg)
        raise ValueError(error_msg) from e


async def clear_interface_secondary_ips(
    driver: t.Any,
    interface: str,
    ipv4_addresses: t.Optional[List[str]] = None,
    ipv6_addresses: t.Optional[List[str]] = None,
    clear_existing: bool = False,
    all_secondary: bool = False,
    logger_instance: t.Optional[logging.Logger] = None,
) -> None:
    """
    Clear secondary IP addresses on an Arista interface.

    Args:
        driver: Device driver instance
        interface: Interface name (e.g., "Ethernet3/1/1")
        ipv4_addresses: List of IPv4 addresses to clear (e.g., ["10.163.28.10/31", ...])
        ipv6_addresses: List of IPv6 addresses to clear (e.g., ["2001:db8:1:1:8::10/127", ...])
        clear_existing: If True, clear all existing IP addresses (default: False)
            Primary IP address can only be cleared if no secondary IPs remain.
            Hence, clear_existing_ip4 is False by default.
            No `all_secondary` option as all IPv4 to be removed will be secondary.
            If primary is also to be removed, clear_existing_ip4 must be True.
        all_secondary: If True, all IPv4 removed
        logger_instance: Optional logger instance

    Raises:
        ValueError: If configuration fails

    Example:
        >>> await clear_interface_secondary_ips
        ...     driver,
        ...     "Ethernet3/1/1",
        ...     ipv4_addresses=["10.163.28.10/31", "10.163.28.11/31"],
        ...     ipv6_addresses=["2001:db8:1:1:8::10/127"],
        ... )
    """
    log = logger_instance or logger

    ipv4_addresses = ipv4_addresses or []
    ipv6_addresses = ipv6_addresses or []

    if not clear_existing and len(ipv4_addresses) == 0 and len(ipv6_addresses) == 0:
        log.info(f"[ARISTA_UTILS] No IPs to clear on {interface}, exiting")
        return

    try:
        # Build configuration commands
        commands = [
            f"interface {interface}",
            "no switchport",  # Ensure L3 mode
        ]

        if clear_existing:
            log.info(f"[ARISTA_UTILS] Clearing existing IP addresses on {interface}")
            commands.extend(
                [
                    "no ip address",  # Remove all IPv4 addresses
                    "no ipv6 address",  # Remove all IPv6 addresses
                ]
            )
        else:
            if len(ipv6_addresses) > 0:
                log.info(
                    f"[ARISTA_UTILS] Clearing {len(ipv6_addresses)} IPv6 addresses on {interface}"
                )
                for ipv6 in ipv6_addresses:
                    commands.append(f"no ipv6 address {ipv6}")
            if len(ipv4_addresses) > 0:
                if all_secondary:
                    # Clear specific seconday IPv4 addresses
                    log.info(
                        f"[ARISTA_UTILS] Clearing {len(ipv4_addresses)} seconday IPv4 addresses on {interface}"
                    )
                    for ipv4 in ipv4_addresses:
                        commands.append(f"no ip address {ipv4} secondary")
                else:
                    # all ips are secondary, expect the first
                    log.info(
                        f"[ARISTA_UTILS] Clearing {len(ipv4_addresses)} IPv4 addresses on {interface}"
                    )
                    for ipv4 in ipv4_addresses[1:]:
                        commands.append(f"no ip address {ipv4} secondary")
                    commands.append(f"no ip address {ipv4_addresses[0]}")

        # Apply configuration
        config_block = "\n".join(commands)
        log.info(f"[ARISTA_UTILS] Applying interface configuration:\n{config_block}")

        await driver.async_run_cmd_on_shell(f"configure\n{config_block}\nend")

        log.info(
            f"[ARISTA_UTILS] Successfully cleared IPs on {interface}: "
            f"{len(ipv4_addresses or [])} IPv4, {len(ipv6_addresses or [])} IPv6"
        )

    except Exception as e:
        error_msg = f"[ARISTA_UTILS] Failed to clear IPs on {interface}: {e}"
        log.error(error_msg)
        raise ValueError(error_msg) from e


async def save_running_config(
    driver: t.Any,
    backup_name: str | None = None,
    logger_instance: t.Optional[logging.Logger] = None,
) -> str:
    """
    Save the current running configuration to a backup file on the device.

    This is useful for test workflows where you want to restore the device
    to its original state after testing.

    Args:
        driver: Device driver instance
        backup_name: Optional backup filename (without extension)
                     If not provided, generates one with timestamp
        logger_instance: Optional logger instance

    Returns:
        The backup filename used (e.g., "flash:test_backup_20251114_162530")

    Raises:
        ValueError: If backup operation fails

    Example:
        >>> backup_file = await save_running_config(driver)
        >>> # ... perform tests ...
        >>> await restore_running_config(driver, backup_file)
        >>> await delete_backup_config(driver, backup_file)
    """
    log = logger_instance or logger

    if not backup_name:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_name = f"taac_backup_{timestamp}"

    backup_file = f"flash:{backup_name}"

    log.info(f"[ARISTA_UTILS] Saving running config to {backup_file}...")

    try:
        # Copy running-config to backup file
        copy_cmd = f"copy running-config {backup_file}"
        await driver.async_run_cmd_on_shell(copy_cmd)

        log.info(f"[ARISTA_UTILS] Successfully saved running config to {backup_file}")
        return backup_file

    except Exception as e:
        error_msg = f"[ARISTA_UTILS] Failed to save running config: {e}"
        log.error(error_msg)
        raise ValueError(error_msg) from e


async def backup_config_exists(driver: t.Any, backup_file: str) -> bool:
    """Return whether an EOS configuration backup still exists on the device."""
    backup_path = backup_file
    if backup_file.startswith("flash:"):
        backup_path = f"/mnt/flash/{backup_file.removeprefix('flash:').lstrip('/')}"

    sentinel = "__TAAC_BACKUP_EXISTS__"
    output = await driver.async_run_cmd_on_shell(
        f"bash test -f {shlex.quote(backup_path)} && echo {sentinel} || true"
    )
    # The output starts with the echoed command, which contains the sentinel too.
    return any(line.strip() == sentinel for line in (output or "").splitlines())


async def restore_running_config(
    driver: t.Any,
    backup_file: str,
    logger_instance: t.Optional[logging.Logger] = None,
) -> None:
    """
    Restore running configuration from a backup file.

    This uses 'configure replace' which atomically replaces the running
    configuration with the backup.

    Args:
        driver: Device driver instance
        backup_file: Backup filename to restore from (e.g., "flash:backup_config")
        logger_instance: Optional logger instance

    Raises:
        ValueError: If restore operation fails

    Example:
        >>> await restore_running_config(driver, "flash:my_backup")
    """
    log = logger_instance or logger

    log.info(f"[ARISTA_UTILS] Restoring running config from {backup_file}...")

    try:
        # Use configure replace for atomic restore
        restore_cmd = f"configure replace {backup_file}"
        await driver.async_run_cmd_on_shell(restore_cmd)

        log.info(
            f"[ARISTA_UTILS] Successfully restored running config from {backup_file}"
        )

    except Exception as e:
        error_msg = f"[ARISTA_UTILS] Failed to restore running config: {e}"
        log.error(error_msg)
        raise ValueError(error_msg) from e


async def delete_backup_config(
    driver: t.Any,
    backup_file: str,
    logger_instance: t.Optional[logging.Logger] = None,
) -> None:
    """
    Delete a backup configuration file from the device.

    Args:
        driver: Device driver instance
        backup_file: Backup filename to delete (e.g., "flash:backup_config")
        logger_instance: Optional logger instance

    Note:
        This logs a warning if deletion fails but does not raise an exception,
        as cleanup failures are typically not critical.

    Example:
        >>> await delete_backup_config(driver, "flash:old_backup")
    """
    log = logger_instance or logger

    log.info(f"[ARISTA_UTILS] Deleting backup file {backup_file}...")

    try:
        # Delete backup file
        delete_cmd = f"delete {backup_file}"
        await driver.async_run_cmd_on_shell(delete_cmd)

        log.info(f"[ARISTA_UTILS] Successfully deleted backup file {backup_file}")

    except Exception as e:
        # Don't raise - cleanup failures are not critical
        log.warning(f"[ARISTA_UTILS] Failed to delete backup file: {e}")
