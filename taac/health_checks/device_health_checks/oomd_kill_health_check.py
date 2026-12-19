# Copyright (c) Meta Platforms, Inc. and affiliates.

# pyre-unsafe
import json
import re
import time
import typing as t
from collections import defaultdict

from taac.constants import TestDevice
from taac.health_checks.abstract_health_check import (
    AbstractDeviceHealthCheck,
)
from taac.health_checks.constants import FB_OOMD_LOG_PATH
from taac.health_check.health_check import types as hc_types


# BaseKillPlugin emits this kmsg record only after a positive kill result.
_COMPLETED_KILL: re.Pattern[str] = re.compile(
    r"oomd kill: (?:\S+ ){3}(?P<cgroup>\S+) \d+ ruleset:\[.*\] "
    r"detectorgroup:\[.*\] killer:(?!\(dry\))\S+ v2"
)
_MICROS_PER_SECOND: int = 1_000_000
_JOURNAL_COMPLETE: str = "__TAAC_OOMD_JOURNAL_COMPLETE__"


def _completed_kills(output: str, start_us: int, end_us: int) -> dict[str, set[str]]:
    observed = defaultdict(set)
    for line in output.splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict):
            continue
        message = record.get("MESSAGE")
        timestamp = record.get("__REALTIME_TIMESTAMP")
        if not isinstance(message, str) or not isinstance(timestamp, str):
            continue
        if not timestamp.isascii() or not timestamp.isdecimal():
            continue
        if not start_us <= int(timestamp) <= end_us:
            continue
        match = _COMPLETED_KILL.fullmatch(message)
        if match is not None:
            path = match["cgroup"].removeprefix("/")
            parent, _, victim = path.partition("/")
            observed[parent].add(victim or path)
    return dict(observed)


class OomdKillHealthCheck(AbstractDeviceHealthCheck[hc_types.BaseHealthCheckIn]):
    CHECK_NAME = hc_types.CheckName.OOMD_KILL_CHECK

    async def _run(
        self,
        obj: TestDevice,
        input: hc_types.BaseHealthCheckIn,
        check_params: t.Dict[str, t.Any],
    ) -> hc_types.HealthCheckResult:
        if check_params.get("require_expected_kills") is True:
            return await self._run_strict(check_params)
        start_time = check_params["start_time"]
        start_time = int(time.time() - 3600 * 24)
        end_time = int(check_params.get("end_time", time.time()))
        expected_oom_kills = check_params.get(
            "expected_oom_kills", {}
        )  # { slice_1: [process_1, ...] }
        formatted_times = [
            time.strftime("%b %e %H:%M", time.localtime(t))
            for t in range(start_time, end_time, 60)
        ]
        regex = r"\(" + r"\|".join(formatted_times) + r"\)"
        cmd = f'cat {FB_OOMD_LOG_PATH} | grep -ia "{regex}"'
        # pyrefly: ignore [missing-attribute]
        fb_oomd_log_content = await self.driver.async_run_cmd_on_shell(cmd)
        pattern = r"Trying to kill (?P<cgroup_path>/sys/fs/cgroup/[^ ]+)"
        observed_oom_kills = defaultdict(list)
        for log_entry in fb_oomd_log_content.split("\n"):
            match = re.search(pattern, log_entry)
            if match:
                cgroup_path = match.group("cgroup_path")
                parts = cgroup_path.split("/")
                process = parts[-1]
                slice = parts[-2]
                observed_oom_kills[slice].append(process)
        undetected_oom_kills = {}
        for slice in expected_oom_kills:
            undetected = [
                process
                for process in observed_oom_kills[slice]
                if process not in expected_oom_kills.get(slice, [])
            ]
            if undetected:
                undetected_oom_kills[slice] = undetected
        self.logger.debug(f"expected oom kils: {expected_oom_kills}")
        self.logger.debug(f"observed oom kils: {observed_oom_kills}")
        if undetected_oom_kills:
            return hc_types.HealthCheckResult(
                status=hc_types.HealthCheckStatus.FAIL,
                message=f"Oom kills not detected: {undetected_oom_kills}",
            )
        return hc_types.HealthCheckResult(status=hc_types.HealthCheckStatus.PASS)

    async def _run_strict(
        self, check_params: dict[str, t.Any]
    ) -> hc_types.HealthCheckResult:
        start_time = check_params.get("start_time")
        expected = check_params.get("expected_oom_kills")
        end_us = time.time_ns() // 1_000
        if (
            type(start_time) is not int
            or start_time <= 0
            or (start_time + 1) * _MICROS_PER_SECOND > end_us
            or not expected
            or any(not victims for victims in expected.values())
        ):
            return hc_types.HealthCheckResult(
                status=hc_types.HealthCheckStatus.FAIL,
                message="Strict OOMD check needs an attempt start time and expected victims",
            )

        # The runner gives us whole seconds. Exclude its partial starting second
        # so an earlier attempt's final event in that same second cannot pass.
        since = start_time + 1
        until, micros = divmod(end_us, _MICROS_PER_SECOND)
        command = (
            f"journalctl -k --no-pager -o json --since=@{since} "
            f"--until=@{until}.{micros:06d} --grep='^oomd kill: ' "
            f"&& printf '\\n{_JOURNAL_COMPLETE}\\n'"
        )
        output = await self.driver.async_run_cmd_on_shell(command)
        records, _, marker = (output or "").rstrip().rpartition("\n")
        if marker != _JOURNAL_COMPLETE:
            return hc_types.HealthCheckResult(
                status=hc_types.HealthCheckStatus.FAIL,
                message="No readable OOMD completion records for this attempt",
            )
        observed = _completed_kills(records, since * _MICROS_PER_SECOND, end_us)
        missing, unexpected = {}, {}
        for slice_name, victims in expected.items():
            actual = observed.get(slice_name, set())
            if absent := set(victims) - actual:
                missing[slice_name] = sorted(absent)
            if extra := actual - set(victims):
                unexpected[slice_name] = sorted(extra)
        if missing or unexpected:
            return hc_types.HealthCheckResult(
                status=hc_types.HealthCheckStatus.FAIL,
                message=(
                    f"OOMD kill evidence for this attempt: missing={missing}, "
                    f"unexpected={unexpected}"
                ),
            )
        return hc_types.HealthCheckResult(status=hc_types.HealthCheckStatus.PASS)
