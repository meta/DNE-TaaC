# Copyright (c) Meta Platforms, Inc. and affiliates.

# pyre-unsafe
import asyncio
import math
import re
import time
import typing as t

from taac.constants import TestDevice
from taac.health_checks.abstract_health_check import (
    AbstractDeviceHealthCheck,
)
from taac.utils import (  # oss-rewrite (force ShipIt re-export to taac.* root)
    arista_utils,
    log_parsing_utils,
)
from taac.health_check.health_check import types as hc_types


_RESOURCE_ACCOUNTANT_REJECTION_RE = re.compile(
    r"(?:"
    r"Total (?:NDP|ARP|l2|unified neighbor) entries in new switchState: "
    r"\d+ exceeds the limit: \d+"
    r"|Invalid route update - exceeding (?:DLB|route or ECMP) resource limits"
    r"|State updated rejected by resource accountant"
    r")",
    re.IGNORECASE,
)
_AGENT_LOG_TIMESTAMP_RE = re.compile(r"\b[A-Z]\d{4} \d{2}:\d{2}:\d{2}")
_EOS_LOG_MNEMONIC_RE = re.compile(
    r"%[A-Z0-9_]+-\d+-([A-Z0-9_]+):",
    re.IGNORECASE,
)
_EOS_RESOURCE_STATE_SUFFIX_RE = re.compile(r"_(?:FULL|NORMAL)$", re.IGNORECASE)
# EOS can move a rotated live agent log into an archive a little after the
# rotation, so a missing live log gets a bounded wait for its rotation.
_ROTATION_LOOKUP_ATTEMPTS = 4
_ROTATION_LOOKUP_INTERVAL_SECONDS = 20.0
_RESOURCE_ACCOUNTANT_GREP_PATTERN = (
    "Total (NDP|ARP|l2|unified neighbor) entries in new switchState: "
    "[0-9]+ exceeds the limit: [0-9]+|"
    "Invalid route update - exceeding (DLB|route or ECMP) resource limits|"
    "State updated rejected by resource accountant"
)


def _eos_log_mnemonic(entry: str) -> str | None:
    match = _EOS_LOG_MNEMONIC_RE.search(entry)
    return match.group(1).upper() if match else None


def _has_eos_resource_state(entry: str, mnemonic: str, state: str) -> bool:
    return _eos_log_mnemonic(entry) == f"{mnemonic}_{state}".upper()


def _normalize_eos_resource_mnemonic(mnemonic: str) -> str:
    return _EOS_RESOURCE_STATE_SUFFIX_RE.sub("", mnemonic).upper()


def _recovered_eos_resource_full_indexes(
    entries: t.Iterable[str],
    mnemonic: str,
) -> frozenset[int]:
    pending_full_indexes = []
    recovered_full_indexes = set()
    for index, entry in enumerate(entries):
        if _has_eos_resource_state(entry, mnemonic, "FULL"):
            pending_full_indexes.append(index)
        elif _has_eos_resource_state(entry, mnemonic, "NORMAL"):
            recovered_full_indexes.update(pending_full_indexes)
            pending_full_indexes.clear()
    return frozenset(recovered_full_indexes)


def find_resource_accountant_rejections(
    log_content: str,
    start_time: int | None = None,
    end_time: int | None = None,
    utc_offset_seconds: int = 0,
) -> list[str]:
    """Return canonical ResourceAccountant rejection lines in the time window.

    utc_offset_seconds is the device's offset (seconds east of UTC); FBOSS
    agent logs are stamped in device-local time.
    """
    current_year = time.gmtime().tm_year
    matching_lines = []
    for line in log_content.splitlines():
        if not _RESOURCE_ACCOUNTANT_REJECTION_RE.search(line):
            continue
        if start_time is not None:
            # A windowed assertion must never accept an undated continuation or
            # a historical line merely because it contains the class name.
            # NetOS journald output prepends a syslog date/host/process prefix
            # before the embedded FBOSS timestamp, so parse from that marker.
            timestamp_match = _AGENT_LOG_TIMESTAMP_RE.search(line)
            if timestamp_match is None:
                continue
            if not log_parsing_utils.is_agent_log_line_in_time_range(
                line[timestamp_match.start() :],
                start_time,
                end_time if end_time is not None else int(time.time()),
                current_year,
                utc_offset_seconds,
            ):
                continue
        matching_lines.append(line)
    return matching_lines


def summarize_resource_accountant_read(
    log_content: str,
    start_time: int | None,
    end_time: int,
    in_window_count: int,
    check_start_time: int | None,
    read_returned_time: int,
    utc_offset_seconds: int,
) -> str:
    """Describe one read of the rejection log: its bounds, coverage and drops.

    check_start_time is the bound a pre-read window end would have used; lines
    counted under after_check_start are the ones such a bound would drop.
    """
    rejections = find_resource_accountant_rejections(log_content)
    stamps = [
        match.group()
        for line in rejections
        if (match := _AGENT_LOG_TIMESTAMP_RE.search(line)) is not None
    ]
    after_window = (
        len(
            find_resource_accountant_rejections(
                log_content, end_time + 1, end_time + 86400, utc_offset_seconds
            )
        )
        if start_time is not None
        else 0
    )
    parts = [
        f"window={start_time}..{end_time}",
        f"check_start={check_start_time}",
        f"read_returned={read_returned_time}",
        f"utc_offset={utc_offset_seconds}s",
        f"lines_read={len(rejections)}",
        f"stamps={stamps[0]}..{stamps[-1]}" if stamps else "stamps=none",
        f"in_window={in_window_count}",
        f"after_window={after_window}",
        f"earlier_or_undated={len(rejections) - in_window_count - after_window}",
    ]
    if check_start_time is not None:
        dropped_by_pre_read_end = find_resource_accountant_rejections(
            log_content, check_start_time + 1, end_time, utc_offset_seconds
        )
        parts.append(f"after_check_start={len(dropped_by_pre_read_end)}")
    return "[" + ", ".join(parts) + "]"


class LogParsingHealthCheck(AbstractDeviceHealthCheck[hc_types.BaseHealthCheckIn]):
    CHECK_NAME = hc_types.CheckName.LOG_PARSING_CHECK
    OPERATING_SYSTEMS = [
        "FBOSS",
        "EOS",
    ]
    _REGEX_META_CHARACTERS = frozenset(r"\.^$*+?{}[]|()")

    async def _run(
        self,
        obj: TestDevice,
        input: hc_types.BaseHealthCheckIn,
        check_params: t.Dict[str, t.Any],
    ) -> hc_types.HealthCheckResult:
        start_time = check_params.get("start_time")
        end_time = int(check_params.get("end_time") or time.time())
        log_file_path = check_params["log_file_path"]
        if check_params.get("resource_accountant_activation"):
            # FBOSS agent logs carry the device's wall clock, not UTC, so
            # both the remote grep and the exact window need its offset.
            utc_offset_seconds = log_parsing_utils.parse_utc_offset_seconds(
                await self.driver.async_run_cmd_on_shell("date +%z")
            )
            self.logger.debug(
                f"[LOG_PARSING] {obj.name} UTC offset: {utc_offset_seconds}s"
            )
            # The driver reads Classic/NSPAWN files and native NetOS journald,
            # while bounding remote output before applying exact timestamps.
            # pyrefly: ignore [missing-attribute]
            log_content = await self.driver.async_read_log_file(
                log_file_path,
                start_time=int(start_time) if start_time is not None else None,
                end_time=end_time,
                grep_pattern=_RESOURCE_ACCOUNTANT_GREP_PATTERN,
                tail_lines=200,
                utc_offset_seconds=utc_offset_seconds,
            )
            read_returned_time = math.ceil(time.time())
            explicit_end = bool(check_params.get("end_time"))
            # Without an explicit end, the window ends when the read returns:
            # under a rejection flood the newest 200 lines can all be stamped
            # after a bound taken before the read.
            window_end = end_time if explicit_end else read_returned_time
            window_start = int(start_time) if start_time is not None else None
            matching_lines = find_resource_accountant_rejections(
                log_content, window_start, window_end, utc_offset_seconds
            )
            read_summary = summarize_resource_accountant_read(
                log_content,
                window_start,
                window_end,
                in_window_count=len(matching_lines),
                check_start_time=None if explicit_end else end_time,
                read_returned_time=read_returned_time,
                utc_offset_seconds=utc_offset_seconds,
            )
            if not matching_lines:
                self.logger.info(
                    f"[LOG_PARSING] {obj.name} ResourceAccountant read "
                    f"{read_summary}:\n{log_content}"
                )
                return hc_types.HealthCheckResult(
                    status=hc_types.HealthCheckStatus.FAIL,
                    message=(
                        "No ResourceAccountant rejection was logged in the "
                        f"requested validation window {read_summary}"
                    ),
                )
            return hc_types.HealthCheckResult(
                status=hc_types.HealthCheckStatus.PASS,
                message=(
                    f"Found {len(matching_lines)} ResourceAccountant rejection "
                    f"line(s) {read_summary}: {matching_lines[:3]}"
                ),
            )
        include_regex = check_params.get("include_regex")
        exclude_regex = check_params.get("exclude_regex")
        assert bool(include_regex) ^ bool(exclude_regex), (
            "Please provide either include_regex or exclude_regex, but not both"
        )
        read_kwargs = {
            "start_time": int(start_time) if start_time is not None else None,
            "end_time": end_time if start_time is not None else None,
        }
        if check_params.get("tail_lines") is not None:
            read_kwargs["tail_lines"] = int(check_params["tail_lines"])
        # pyrefly: ignore [missing-attribute]
        log_content = await self.driver.async_read_log_file(
            log_file_path,
            **read_kwargs,
        )
        matching_lines = [
            line
            for line in log_content.splitlines()
            # pyrefly: ignore [no-matching-overload]
            if re.search(include_regex or exclude_regex, line)
        ]
        if include_regex:
            if not matching_lines:
                return hc_types.HealthCheckResult(
                    status=hc_types.HealthCheckStatus.FAIL,
                    message=f"No lines matched the regex {include_regex}",
                )
            return hc_types.HealthCheckResult(
                status=hc_types.HealthCheckStatus.PASS,
                message=f"Found {len(matching_lines)} line(s) matching include regex {include_regex}",
            )
        if matching_lines:
            return hc_types.HealthCheckResult(
                status=hc_types.HealthCheckStatus.FAIL,
                message=f"Found {len(matching_lines)} lines matching criteria: {matching_lines}",
            )
        return hc_types.HealthCheckResult(
            status=hc_types.HealthCheckStatus.PASS,
            message=f"No lines matched exclude regex {exclude_regex}",
        )

    async def _run_arista(
        self,
        obj: TestDevice,
        input: hc_types.BaseHealthCheckIn,
        check_params: t.Dict[str, t.Any],
    ) -> hc_types.HealthCheckResult:
        """Arista EOS implementation for log parsing health check."""
        try:
            params = self._validate_arista_params(check_params)
            if params["agent_name"]:
                return await self._handle_arista_agent_logs(obj, params)
            else:
                return await self._handle_arista_system_logs(params)
        except Exception as e:
            return hc_types.HealthCheckResult(
                status=hc_types.HealthCheckStatus.ERROR,
                message=f"Failed to check EOS logs: {str(e)}",
            )

    def _validate_arista_params(
        self, check_params: t.Dict[str, t.Any]
    ) -> t.Dict[str, t.Any]:
        """Extract and validate parameters for Arista log checking."""
        include_regex = check_params.get("include_regex")
        exclude_regex = check_params.get("exclude_regex")
        raw_start_time = check_params.get("start_time")
        raw_end_time = check_params.get("end_time")
        start_time = int(raw_start_time) if raw_start_time is not None else None
        end_time = int(raw_end_time) if raw_end_time is not None else int(time.time())

        if include_regex or exclude_regex:
            assert bool(include_regex) ^ bool(exclude_regex), (
                "Please provide either include_regex or exclude_regex, but not both"
            )
        if start_time is not None and end_time < start_time:
            raise ValueError(
                f"end_time ({end_time}) must not be earlier than start_time "
                f"({start_time})"
            )
        allowed_recovered_resource_mnemonics = check_params.get(
            "allowed_recovered_resource_mnemonics", []
        )
        if not isinstance(allowed_recovered_resource_mnemonics, list) or any(
            not isinstance(mnemonic, str) or not mnemonic
            for mnemonic in allowed_recovered_resource_mnemonics
        ):
            raise ValueError(
                "allowed_recovered_resource_mnemonics must be a list of "
                "non-empty strings"
            )
        normalized_resource_mnemonics = tuple(
            _normalize_eos_resource_mnemonic(mnemonic)
            for mnemonic in allowed_recovered_resource_mnemonics
        )
        if any(not mnemonic for mnemonic in normalized_resource_mnemonics):
            raise ValueError(
                "allowed_recovered_resource_mnemonics must name an EOS resource"
            )

        return {
            "start_time": start_time,
            "end_time": end_time,
            "include_regex": include_regex,
            "exclude_regex": exclude_regex,
            "agent_name": check_params.get("agent_name"),
            "allowed_recovered_resource_mnemonics": normalized_resource_mnemonics,
        }

    async def _handle_arista_agent_logs(
        self, obj: TestDevice, params: t.Dict[str, t.Any]
    ) -> hc_types.HealthCheckResult:
        """Handle agent log checking with time filtering and regex."""
        agent_name = params["agent_name"]

        # Get daemon PID and log file
        pid = await arista_utils.get_daemon_pid(self.driver, agent_name)
        if not pid:
            return hc_types.HealthCheckResult(
                status=hc_types.HealthCheckStatus.FAIL,
                message=f"No running {agent_name} daemon found",
            )

        log_file = arista_utils.get_agent_log_file(agent_name, pid)
        self.logger.info(f"[LOG_PARSING] Getting log content from: {log_file}")
        matching_literal = self._get_matching_literal(params)
        try:
            live_content = await arista_utils.read_live_agent_log(
                self.driver,
                log_file,
                start_time=params["start_time"],
                end_time=params["end_time"],
                matching_literal=matching_literal,
            )
        except FileNotFoundError:
            self.logger.info(
                f"[LOG_PARSING] Live agent log is no longer present: {log_file}"
            )
            return await self._check_rotated_agent_log(
                agent_name, pid, log_file, params, matching_literal
            )

        archived_content = await arista_utils.get_archived_agent_logs(
            self.driver,
            agent_name,
            pid,
            start_time=params["start_time"],
            end_time=params["end_time"],
            matching_literal=matching_literal,
        )

        log_content = "\n".join(
            content for content in (live_content, archived_content) if content
        )
        log_content = self._filter_log_content_with_time_filter(log_content, params)

        return self._check_log_content(log_content, params, agent_name)

    async def _check_rotated_agent_log(
        self,
        agent_name: str,
        pid: str,
        log_file: str,
        params: t.Dict[str, t.Any],
        matching_literal: t.Optional[str],
    ) -> hc_types.HealthCheckResult:
        """Check a running agent whose live log was rotated away.

        Rotations are found before they are read and each read must prove it
        read the whole file, so an empty filtered read means no line matched.
        A rotation that is missing, or that moved before it was read, is looked
        up again; it is never treated as a clean log.
        """
        problem = "no rotation of it was found"
        for attempt in range(1, _ROTATION_LOOKUP_ATTEMPTS + 1):
            if attempt > 1:
                self.logger.info(
                    f"[LOG_PARSING] {log_file}: {problem} (attempt "
                    f"{attempt - 1}/{_ROTATION_LOOKUP_ATTEMPTS}); retrying in "
                    f"{_ROTATION_LOOKUP_INTERVAL_SECONDS:g}s"
                )
                await asyncio.sleep(_ROTATION_LOOKUP_INTERVAL_SECONDS)
            rotations = await arista_utils.find_agent_log_rotations(
                self.driver,
                agent_name,
                pid,
                start_time=params["start_time"],
                end_time=params["end_time"],
            )
            if not rotations:
                problem = "no rotation of it was found"
                continue
            self.logger.info(
                f"[LOG_PARSING] Reading {len(rotations)} rotation(s) of {log_file}"
            )
            try:
                rotated_content = await arista_utils.read_agent_log_rotations(
                    self.driver,
                    rotations,
                    start_time=params["start_time"],
                    end_time=params["end_time"],
                    matching_literal=matching_literal,
                )
            except arista_utils.RotatedAgentLogUnreadableError as error:
                problem = f"its rotation could not be read ({error})"
                continue
            log_content = self._filter_log_content_with_time_filter(
                rotated_content, params
            )
            return self._check_log_content(log_content, params, agent_name)
        waited = (_ROTATION_LOOKUP_ATTEMPTS - 1) * _ROTATION_LOOKUP_INTERVAL_SECONDS
        return hc_types.HealthCheckResult(
            status=hc_types.HealthCheckStatus.ERROR,
            message=(
                f"No live or archived {agent_name} logs found for PID {pid}: "
                f"{log_file} is gone and {problem}; searched "
                f"{', '.join(arista_utils.agent_log_rotation_locations())} "
                f"{_ROTATION_LOOKUP_ATTEMPTS} times over {waited:g}s"
            ),
        )

    def _get_matching_literal(self, params: t.Dict[str, t.Any]) -> t.Optional[str]:
        pattern = params["include_regex"] or params["exclude_regex"]
        if not isinstance(pattern, str) or any(
            character in self._REGEX_META_CHARACTERS for character in pattern
        ):
            return None
        return pattern

    async def _handle_arista_system_logs(
        self, params: t.Dict[str, t.Any]
    ) -> hc_types.HealthCheckResult:
        """Handle system log checking (emergency/critical/error)."""
        if params["include_regex"] or params["exclude_regex"]:
            return hc_types.HealthCheckResult(
                status=hc_types.HealthCheckStatus.ERROR,
                message="System logs do not support regex filtering",
            )

        system_logs = await arista_utils.check_eos_system_logs(
            self.driver, params.get("start_time"), params.get("end_time")
        )
        allowed_recovered_resource_mnemonics = params[
            "allowed_recovered_resource_mnemonics"
        ]
        recovered_full_indexes_by_mnemonic = {}
        for mnemonic in allowed_recovered_resource_mnemonics:
            recovered_full_indexes_by_mnemonic[mnemonic] = (
                _recovered_eos_resource_full_indexes(system_logs, mnemonic)
            )
        classification = arista_utils.classify_eos_system_log_entries(system_logs)
        recovery_context = list(classification.excluded)
        system_log_issues = []
        tolerated_issues = []
        indexed_issues = classification.issues_with_indexes
        if tuple(issue for _, issue in indexed_issues) != classification.issues:
            self.logger.warning(
                "Bypassing allowed recovered EOS resource tolerance because "
                "indexed issue evidence does not align with classified issues "
                "(%d indexed entries for %d issues)",
                len(indexed_issues),
                len(classification.issues),
            )
            system_log_issues.extend(classification.issues)
        else:
            for index, issue in indexed_issues:
                issue_mnemonic = _eos_log_mnemonic(issue)
                is_allowed_recovered_resource = any(
                    index in recovered_indexes
                    and issue_mnemonic == f"{mnemonic.upper()}_FULL"
                    for mnemonic, recovered_indexes in (
                        recovered_full_indexes_by_mnemonic.items()
                    )
                )
                target = (
                    tolerated_issues
                    if is_allowed_recovered_resource
                    else system_log_issues
                )
                target.append(issue)
        if tolerated_issues:
            self.logger.warning(
                "Observed allowed recovered EOS resource issues: %s",
                tolerated_issues,
            )

        if recovery_context:
            self.logger.warning(
                "Observed excluded EOS recovery logs: %s",
                recovery_context,
            )

        if system_log_issues:
            recovery_suffix = (
                f"; recovery context: {recovery_context}" if recovery_context else ""
            )
            return hc_types.HealthCheckResult(
                status=hc_types.HealthCheckStatus.FAIL,
                message=(
                    f"Found {len(system_log_issues)} system log issues: "
                    f"{system_log_issues}{recovery_suffix}"
                ),
            )

        recovery_suffix = (
            f"; observed recovery context: {recovery_context}"
            if recovery_context
            else ""
        )
        tolerated_suffix = (
            f"; allowed recovered resource issues: {tolerated_issues}"
            if tolerated_issues
            else ""
        )
        return hc_types.HealthCheckResult(
            status=hc_types.HealthCheckStatus.PASS,
            message=(
                "No emergency/critical/error issues found in EOS system logs"
                f"{recovery_suffix}{tolerated_suffix}"
            ),
        )

    def _filter_log_content_with_time_filter(
        self, content: str, params: t.Dict[str, t.Any]
    ) -> str:
        """Apply an optional time window to combined live and archived logs."""
        start_time = params["start_time"]
        end_time = params["end_time"]

        self.logger.info(
            f"[LOG_PARSING] Time filter - start: {start_time}, end: {end_time}"
        )

        if not content:
            self.logger.info("[LOG_PARSING] Combined log content is empty")
            return ""

        # Apply time filtering if specified
        if start_time is not None:
            self.logger.info("[LOG_PARSING] Applying BGP-specific time filtering")
            filtered_content = log_parsing_utils.filter_agent_logs_by_time(
                content, start_time, end_time
            )
            self.logger.info(
                f"[LOG_PARSING] Filtered from {len(content.splitlines())} to {len(filtered_content.splitlines())} lines"
            )
            return filtered_content
        else:
            self.logger.info("[LOG_PARSING] No time filtering - returning full content")
            return content

    def _check_log_content(
        self, log_content: str, params: t.Dict[str, t.Any], agent_name: str
    ) -> hc_types.HealthCheckResult:
        """Check log content with regex or error patterns using utility functions."""
        include_regex = params["include_regex"]
        exclude_regex = params["exclude_regex"]

        if include_regex or exclude_regex:
            # Use utility function for regex checking
            success, matching_lines = log_parsing_utils.check_regex_patterns(
                log_content, include_regex, exclude_regex
            )

            if not success:
                if include_regex:
                    return hc_types.HealthCheckResult(
                        status=hc_types.HealthCheckStatus.FAIL,
                        message=f"No lines matched include regex '{include_regex}'",
                    )
                else:
                    return hc_types.HealthCheckResult(
                        status=hc_types.HealthCheckStatus.FAIL,
                        message=f"Found {len(matching_lines)} lines matching exclude regex: {matching_lines[:5]}",
                    )

            # Success case for regex
            regex = include_regex or exclude_regex
            action = "matched include" if include_regex else "excluded by"
            time_info = log_parsing_utils.format_time_range(
                params.get("start_time"), params.get("end_time")
            )
            return hc_types.HealthCheckResult(
                status=hc_types.HealthCheckStatus.PASS,
                message=f"All {agent_name} logs{time_info} {action} regex '{regex}'",
            )
        else:
            # Use utility function for error pattern checking
            error_lines = log_parsing_utils.check_error_patterns(log_content)

            if error_lines:
                return hc_types.HealthCheckResult(
                    status=hc_types.HealthCheckStatus.FAIL,
                    message=f"Found {len(error_lines)} error patterns: {error_lines[:5]}",  # Limit output
                )

            time_info = log_parsing_utils.format_time_range(
                params.get("start_time"), params.get("end_time")
            )
            return hc_types.HealthCheckResult(
                status=hc_types.HealthCheckStatus.PASS,
                message=f"No error patterns found in {agent_name} logs{time_info}",
            )
