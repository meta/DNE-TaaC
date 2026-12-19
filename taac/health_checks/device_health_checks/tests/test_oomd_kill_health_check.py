# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

import json
from unittest.mock import AsyncMock, MagicMock, patch

from later.unittest import TestCase
from taac.health_checks.device_health_checks import (
    oomd_kill_health_check,
)
from taac.health_check.health_check import types as hc_types


_TARGET: str = "system.slice/memory-pressure"
_ATTEMPT_START: int = 100


def _journal_record(
    path: str = _TARGET,
    *,
    timestamp: int = 104_000_000,
    killer: str = "kill_by_pressure",
) -> str:
    return json.dumps(
        {
            "__REALTIME_TIMESTAMP": str(timestamp),
            "MESSAGE": (
                f"oomd kill: 66.15 68.07 45.74 {path} 131072 "
                f"ruleset:[policy] detectorgroup:[rule] killer:{killer} v2"
            ),
        }
    )


class OomdKillHealthCheckTest(TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.check = oomd_kill_health_check.OomdKillHealthCheck(MagicMock())
        self.shell = AsyncMock(return_value="")
        self.check.driver = MagicMock(async_run_cmd_on_shell=self.shell)
        self.enterContext(
            patch.object(
                oomd_kill_health_check.time, "time_ns", return_value=110_123_456_000
            )
        )

    async def _run(
        self, *, strict: bool = True, start: int | None = _ATTEMPT_START
    ) -> hc_types.HealthCheckResult:
        return await self.check._run(
            MagicMock(),
            hc_types.BaseHealthCheckIn(),
            {
                "start_time": start,
                "require_expected_kills": strict,
                "expected_oom_kills": {"system.slice": ["memory-pressure"]},
            },
        )

    def _records(self, *records: str) -> None:
        self.shell.return_value = "\n".join(
            (*records, "__TAAC_OOMD_JOURNAL_COMPLETE__")
        )

    async def test_strict_passes_on_completed_matching_kill_inside_window(self) -> None:
        self._records(_journal_record())
        self.assertEqual((await self._run()).status, hc_types.HealthCheckStatus.PASS)
        await_args = self.shell.await_args
        assert await_args is not None
        command = await_args.args[0]
        self.assertIn("--since=@101", command)
        self.assertIn("--until=@110.123456", command)

    async def test_strict_requires_positive_current_attempt_evidence(self) -> None:
        self._records(
            _journal_record(timestamp=100_900_000),
            _journal_record(timestamp=111_000_000),
            _journal_record(killer="(dry)kill_by_pressure"),
            _journal_record(path="workload.slice/memory-pressure"),
            json.dumps(
                {
                    "MESSAGE": "Trying to kill /sys/fs/cgroup/system.slice/memory-pressure",
                    "__REALTIME_TIMESTAMP": "104000000",
                }
            ),
        )
        result = await self._run()
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        assert result.message is not None
        self.assertIn("missing={'system.slice': ['memory-pressure']}", result.message)

    async def test_strict_fails_on_unexpected_kill_in_examined_slice(self) -> None:
        self._records(
            _journal_record(), _journal_record(path="system.slice/unexpected.service")
        )
        result = await self._run()
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        assert result.message is not None
        self.assertIn(
            "unexpected={'system.slice': ['unexpected.service']}", result.message
        )

    async def test_strict_fails_closed_on_missing_attempt_start(self) -> None:
        self.assertEqual(
            (await self._run(start=None)).status, hc_types.HealthCheckStatus.FAIL
        )
        self.shell.assert_not_awaited()

    async def test_strict_fails_if_journal_read_did_not_complete(self) -> None:
        self.shell.return_value = _journal_record()
        result = await self._run()
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        assert result.message is not None
        self.assertIn("No readable OOMD completion records", result.message)

    async def test_legacy_keeps_unexpected_kill_only_behavior(self) -> None:
        with patch.object(oomd_kill_health_check.time, "time", return_value=110):
            self.assertEqual(
                (await self._run(strict=False)).status, hc_types.HealthCheckStatus.PASS
            )
            self.shell.return_value = (
                "Trying to kill /sys/fs/cgroup/system.slice/other.service"
            )
            self.assertEqual(
                (await self._run(strict=False)).status, hc_types.HealthCheckStatus.FAIL
            )
