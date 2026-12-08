# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

# pyre-unsafe

"""OSS collector-backed checks must not judge a service by a stale sample.

The playbook's last step is often an intentional restart. If the collector's
newest row was polled mid-restart (``deactivating``) and the check runs before
the next poll, the check used to fail even though the service had recovered.
Both checks now wait for fresh rows polled after the check started.
"""

import asyncio
import time
import typing as t
import unittest
from unittest.mock import MagicMock

from taac.constants import TestDevice
from taac.health_checks.device_health_checks.service_restart_health_check import (
    ServiceRestartHealthCheck,
)
from taac.health_checks.device_health_checks.systemctl_active_state_health_check import (
    SystemctlActiveStateHealthCheck,
)
from taac.libs.collectors import registry
from taac.libs.collectors.systemd_state_collector import (
    SystemdStateCollector,
    SystemdStateSample,
    SystemdUnitState,
)
from taac.health_check.health_check import types as hc_types

_HOST = "dut1"
_SERVICES = ["bgpd", "fboss_sw_agent"]
_RESTARTED = "fboss_sw_agent"


def _unit(active_state: str, aet: int = 1000) -> SystemdUnitState:
    return SystemdUnitState(
        load_state="loaded",
        active_state=active_state,
        result="success",
        unit_file_state="enabled",
        active_enter_ts=aet,
        n_restarts=0,
    )


class OssCollectorFreshSamplesTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.collector = SystemdStateCollector(
            driver=MagicMock(),
            services=_SERVICES,
            host=_HOST,
            tmp_path="/dev/null",
            interval_sec=0.05,
        )
        # Stand in for a live poll thread; rows come from _poll_recovered().
        self.thread = MagicMock()
        self.thread.is_alive.return_value = True
        self.collector._thread = self.thread
        self.logger = MagicMock()
        registry.register_collector("systemd_state", self.collector)
        self.addCleanup(registry.unregister_collector, "systemd_state")

        self.device = MagicMock(spec=TestDevice)
        self.device.name = _HOST
        self.window_start = time.time() - 10
        # Healthy, then the last sample before the check lands mid-restart.
        self._append(self.window_start + 1, "active")
        self._append(time.time() - 1, "deactivating")
        self.poller: t.Optional[asyncio.Task] = None

    async def asyncTearDown(self) -> None:
        if self.poller is not None:
            self.poller.cancel()

    def _append(self, epoch: float, sw_agent_state: str, aet: int = 1000) -> None:
        self.collector.rows.append(
            SystemdStateSample(
                timestamp="ts",
                epoch=epoch,
                per_service={
                    "bgpd": _unit("active"),
                    _RESTARTED: _unit(sw_agent_state, aet),
                },
            )
        )

    def _poll_recovered(self) -> None:
        """Keep polling in the background: the restarted unit is active again."""

        async def poll() -> None:
            while True:
                await asyncio.sleep(self.collector.interval_sec)
                self._append(time.time(), "active", aet=2000)

        self.poller = asyncio.create_task(poll())

    def _systemctl_check(self) -> SystemctlActiveStateHealthCheck:
        check = SystemctlActiveStateHealthCheck(logger=self.logger)
        check.driver = MagicMock()
        return check

    async def _run_systemctl(
        self, check: SystemctlActiveStateHealthCheck, **params: t.Any
    ) -> hc_types.HealthCheckResult:
        return await check._run_oss_via_collector(
            self.device,
            _SERVICES,
            {
                "expected_restarted_services": [_RESTARTED],
                "window_start": self.window_start,
                **params,
            },
        )

    async def test_systemctl_check_passes_once_fresh_samples_show_recovery(
        self,
    ) -> None:
        self._poll_recovered()
        result = await self._run_systemctl(self._systemctl_check())
        self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS, result.message)

    async def test_service_restart_check_passes_once_fresh_samples_show_recovery(
        self,
    ) -> None:
        self._poll_recovered()
        check = ServiceRestartHealthCheck.__new__(ServiceRestartHealthCheck)
        check.logger = MagicMock()
        check.driver = MagicMock()
        result = await check._run_oss_via_collector(
            self.device,
            _SERVICES,
            [_RESTARTED],
            {"window_start": self.window_start},
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS, result.message)

    async def test_waits_for_two_rows_polled_after_check_start(self) -> None:
        self._poll_recovered()
        check_started = time.time()
        await self._run_systemctl(self._systemctl_check())
        self.assertGreaterEqual(self.collector.count_rows_after(check_started), 2)

    async def test_still_fails_when_service_never_recovers(self) -> None:
        async def poll_still_down() -> None:
            while True:
                await asyncio.sleep(self.collector.interval_sec)
                self._append(time.time(), "failed")

        self.poller = asyncio.create_task(poll_still_down())
        result = await self._run_systemctl(self._systemctl_check())
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn("expected-restart didn't recover", result.message or "")
        self.assertIn(f"{_RESTARTED}=failed", result.message or "")

    async def test_pinned_window_end_does_not_wait(self) -> None:
        self._poll_recovered()
        check = self._systemctl_check()
        result = await self._run_systemctl(check, window_end=time.time())
        # The caller fixed the window, so the stale sample is what it asked for.
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn(f"{_RESTARTED}=deactivating", result.message or "")

    async def test_zero_fresh_samples_disables_the_wait(self) -> None:
        self._poll_recovered()
        result = await self._run_systemctl(
            self._systemctl_check(), min_fresh_collector_samples=0
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn(f"{_RESTARTED}=deactivating", result.message or "")

    async def test_stopped_collector_warns_and_evaluates_existing_rows(self) -> None:
        self.thread.is_alive.return_value = False
        check = self._systemctl_check()
        started = time.monotonic()
        result = await self._run_systemctl(check)
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.logger.warning.assert_called()
        self.assertIn(
            "evaluating the samples already collected",
            self.logger.warning.call_args.args[0],
        )
