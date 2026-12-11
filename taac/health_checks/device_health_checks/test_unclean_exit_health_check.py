# Copyright (c) Meta Platforms, Inc. and affiliates.

# pyre-unsafe
"""Unit tests for UncleanExitHealthCheck (internal, ODS path).

Covers the journalctl fallback ported from the OSS path: an abort that
systemd auto-restarts can leave the ODS ``unclean_exits`` counter at 0
(T295415596), while journalctl persists the ``Failed with result`` line.
"""

import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from neteng.netcastle.logger import ConsoleFileLogger
from taac.constants import TestDevice
from taac.health_checks.device_health_checks.unclean_exit_health_check import (
    UncleanExitHealthCheck,
)
from taac.health_check.health_check import types as hc_types


def _ods_data(values):
    return {"dut1": {"bgpd.unclean_exits": {1000: values}}}


class TestUncleanExitHealthCheck(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.logger = MagicMock(spec=ConsoleFileLogger)
        self.health_check = UncleanExitHealthCheck(logger=self.logger)
        self.health_check.driver = MagicMock()
        self.device = MagicMock(spec=TestDevice)
        self.device.name = "dut1"
        self.input = hc_types.BaseHealthCheckIn()
        self.check_params = {
            "start_time": 1000,
            "sleep_timer": 0,
            "services": ["bgpd"],
        }

    async def _run(self, ods_result, journal_result, ods_error=None):
        ods_mock = (
            AsyncMock(side_effect=ods_error)
            if ods_error
            else AsyncMock(return_value=ods_result)
        )
        journal_mock = AsyncMock(return_value=journal_result)
        url_mock = AsyncMock(return_value="https://example.invalid/ods")
        with (
            patch(
                "neteng.test_infra.dne.taac.health_checks.device_health_checks"
                ".unclean_exit_health_check.async_query_ods",
                ods_mock,
            ),
            patch(
                "neteng.test_infra.dne.taac.health_checks.device_health_checks"
                ".unclean_exit_health_check.async_query_journalctl_unclean_exits",
                journal_mock,
            ),
            patch(
                "neteng.test_infra.dne.taac.health_checks.device_health_checks"
                ".unclean_exit_health_check.async_generate_ods_url",
                url_mock,
            ),
        ):
            result = await self.health_check._run(
                self.device, self.input, self.check_params
            )
        return result, ods_mock, journal_mock, url_mock

    async def test_ods_zero_but_journalctl_core_dump_fails(self):
        """T295415596: ODS stays 0 across the abort; journalctl must FAIL."""
        result, _ods, journal_mock, _url = await self._run(
            _ods_data(0.0),
            {"bgpd": [("2026-10-28T06:29:11-0700", "core-dump")]},
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn("bgpd", result.message)
        self.assertIn("core-dump", result.message)
        self.assertIn("journalctl", result.message)
        journal_mock.assert_awaited_once()
        self.assertEqual(journal_mock.await_args.args[1], ["bgpd"])
        self.assertEqual(journal_mock.await_args.args[2], 1000)

    async def test_ods_zero_and_no_journalctl_events_passes(self):
        result, _ods, _journal, _url = await self._run(_ods_data(0.0), {})
        self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS)

    async def test_ods_nonzero_fails_without_journalctl(self):
        result, _ods, _journal, _url = await self._run(_ods_data(1.0), {})
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn("bgpd.unclean_exits", result.message)

    async def test_ods_and_journalctl_both_reported(self):
        result, _ods, _journal, _url = await self._run(
            _ods_data(1.0),
            {"bgpd": [("2026-10-28T06:29:11-0700", "core-dump")]},
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn("bgpd.unclean_exits", result.message)
        self.assertIn("journalctl", result.message)

    async def test_no_ods_data_and_no_journalctl_events_skips(self):
        result, _ods, _journal, url_mock = await self._run({}, {})
        self.assertEqual(result.status, hc_types.HealthCheckStatus.SKIP)
        self.assertIn("ODS query returned no data", result.message)
        url_mock.assert_awaited_once()

    async def test_no_ods_data_but_journalctl_event_fails(self):
        result, _ods, _journal, _url = await self._run(
            {},
            {"bgpd": [("2026-10-28T06:29:11-0700", "signal")]},
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn("signal", result.message)

    async def test_ods_throttling_with_journalctl_event_fails(self):
        result, _ods, _journal, _url = await self._run(
            {},
            {"bgpd": [("2026-10-28T06:29:11-0700", "timeout")]},
            ods_error=RuntimeError("throttling your requests"),
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn("timeout", result.message)

    async def test_ods_throttling_without_journalctl_event_skips(self):
        result, _ods, _journal, _url = await self._run(
            {},
            {},
            ods_error=RuntimeError("throttling your requests"),
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.SKIP)
        self.assertIn("throttled", result.message)

    async def test_non_throttling_ods_error_propagates(self):
        with self.assertRaises(RuntimeError):
            await self._run({}, {}, ods_error=RuntimeError("boom"))

    async def test_excluded_service_not_queried_in_journalctl(self):
        self.check_params["services"] = ["bgpd", "fsdb"]
        self.check_params["exclude_services"] = ["bgpd"]
        result, _ods, journal_mock, _url = await self._run(_ods_data(0.0), {})
        self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS)
        self.assertEqual(journal_mock.await_args.args[1], ["fsdb"])


if __name__ == "__main__":
    unittest.main()
