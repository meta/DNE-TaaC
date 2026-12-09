# Copyright (c) Meta Platforms, Inc. and affiliates.

# pyre-unsafe
"""Unit tests for SystemctlActiveStateHealthCheck."""

import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from neteng.netcastle.logger import ConsoleFileLogger
from taac.constants import TestDevice
from taac.driver.driver_constants import FbossOsType
from taac.health_checks.device_health_checks.systemctl_active_state_health_check import (
    SystemctlActiveStateHealthCheck,
)
from taac.health_check.health_check import types as hc_types


class TestSystemctlActiveStateHealthCheck(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.logger = MagicMock(spec=ConsoleFileLogger)
        self.health_check = SystemctlActiveStateHealthCheck(logger=self.logger)
        self.health_check.driver = AsyncMock()
        self.health_check.driver.async_get_systemctl_service_name = AsyncMock(
            side_effect=lambda service: service
        )
        self.device = MagicMock(spec=TestDevice)
        self.device.name = "rsw001.p001.f01.ash6"

    async def test_all_services_active_returns_pass(self):
        """All services active should return PASS."""
        self.health_check.driver.async_run_cmd_on_shell = AsyncMock(
            return_value="LoadState=loaded\nActiveState=active\nSubState=running\n"
        )
        input_data = hc_types.SystemctlActiveStateHealthCheckIn()
        result = await self.health_check._run(self.device, input_data, {})
        self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS)

    async def test_inactive_service_returns_fail(self):
        """An inactive service should return FAIL with the service name."""
        self.health_check.driver.async_run_cmd_on_shell = AsyncMock(
            return_value="LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
        )
        input_data = hc_types.SystemctlActiveStateHealthCheckIn(
            services=[hc_types.Service.WEDGE_AGENT],
        )
        result = await self.health_check._run(self.device, input_data, {})
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn("not active", result.message)

    async def test_services_from_check_params_are_used(self):
        self.health_check.driver.async_run_cmd_on_shell = AsyncMock(
            return_value="LoadState=loaded\nActiveState=active\n"
        )

        result = await self.health_check._run(
            self.device,
            hc_types.SystemctlActiveStateHealthCheckIn(),
            {"services": ["bgpd"]},
        )

        self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS)
        self.health_check.driver.async_run_cmd_on_shell.assert_awaited_once_with(
            "systemctl show bgpd --no-page"
        )

    async def test_native_service_name_is_resolved_by_driver(self):
        self.health_check.driver.async_get_systemctl_service_name = AsyncMock(
            return_value="netos.service.fboss_bgp"
        )
        self.health_check.driver.async_run_cmd_on_shell = AsyncMock(
            return_value="LoadState=loaded\nActiveState=active\n"
        )

        reason = await self.health_check.async_get_inactive_reason(
            self.device.name,
            "bgpd",
        )

        self.assertIsNone(reason)
        self.health_check.driver.async_run_cmd_on_shell.assert_awaited_once_with(
            "systemctl show netos.service.fboss_bgp --no-page"
        )

    def _mock_native_units(self, indices, inactive_service=None):
        self.health_check.driver.async_get_fboss_os_type = AsyncMock(
            return_value=FbossOsType.NETOS_NATIVE
        )
        self.health_check.driver.async_get_hw_agent_switch_indices = AsyncMock(
            side_effect=RuntimeError("software agent unavailable")
        )

        def command(cmd):
            if cmd.startswith("systemctl list-unit-files"):
                rows = [
                    f"netos.service.fboss_wedge_agent_brcm_{index}.service linked-runtime disabled"
                    for index in indices
                ]
                if 1 in indices:
                    rows.append(
                        "netos.service.fboss_wedge_agent_init.service linked-runtime disabled"
                    )
                rows.append(
                    "netos.service.fboss_wedge_agent_hw_test.service linked-runtime disabled"
                )
                return "\n".join(sorted(rows))
            state = (
                "inactive" if inactive_service and inactive_service in cmd else "active"
            )
            return f"LoadState=loaded\nActiveState={state}\n"

        self.health_check.driver.async_run_cmd_on_shell = AsyncMock(side_effect=command)

    async def test_default_native_services_match_discovered_npus(self):
        for indices in ([0], [0, 1]):
            with self.subTest(indices=indices):
                self._mock_native_units(indices)
                self.health_check.driver.async_get_systemctl_service_name.reset_mock()
                result = await self.health_check._run(
                    self.device, hc_types.SystemctlActiveStateHealthCheckIn(), {}
                )
                self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS)
                requested = [
                    call.args[0]
                    for call in self.health_check.driver.async_get_systemctl_service_name.await_args_list
                ]
                self.assertIn(
                    "netos.service.fboss_wedge_agent_brcm_0.service", requested
                )
                self.assertEqual(
                    "netos.service.fboss_wedge_agent_brcm_1.service" in requested,
                    1 in indices,
                )
                self.assertIn("bgpd", requested)
                self.assertIn("fboss_sw_agent", requested)
                self.health_check.driver.async_get_hw_agent_switch_indices.assert_not_awaited()

    async def test_present_native_hw1_is_not_exempt_from_health_check(self):
        self._mock_native_units([0, 1], inactive_service="fboss_wedge_agent_brcm_1")
        result = await self.health_check._run(
            self.device, hc_types.SystemctlActiveStateHealthCheckIn(), {}
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn("fboss_wedge_agent_brcm_1.service: inactive", result.message)

    async def test_installed_but_unloaded_hw1_fails_without_runtime_inventory(self):
        self._mock_native_units([0, 1])
        command = self.health_check.driver.async_run_cmd_on_shell.side_effect

        def with_unloaded_hw1(cmd):
            if "systemctl show netos.service.fboss_wedge_agent_brcm_1.service" in cmd:
                return "LoadState=not-found\nActiveState=inactive\n"
            return command(cmd)

        self.health_check.driver.async_run_cmd_on_shell.side_effect = with_unloaded_hw1
        result = await self.health_check._run(
            self.device, hc_types.SystemctlActiveStateHealthCheckIn(), {}
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn("fboss_wedge_agent_brcm_1.service", result.message)
        self.assertIn("not loaded", result.message)
        self.health_check.driver.async_get_hw_agent_switch_indices.assert_not_awaited()

    async def test_unhealthy_sw_agent_does_not_prevent_unit_health_checks(self):
        self._mock_native_units([0], inactive_service="fboss_sw_agent")
        result = await self.health_check._run(
            self.device, hc_types.SystemctlActiveStateHealthCheckIn(), {}
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn("fboss_sw_agent: inactive", result.message)
        self.health_check.driver.async_get_hw_agent_switch_indices.assert_not_awaited()

    async def test_explicit_service_selection_is_not_filtered(self):
        for input_data, params in (
            (
                hc_types.SystemctlActiveStateHealthCheckIn(
                    services=[hc_types.Service.FBOSS_HW_AGENT_1]
                ),
                {},
            ),
            (
                hc_types.SystemctlActiveStateHealthCheckIn(),
                {"services": ["fboss_hw_agent@1"]},
            ),
        ):
            with self.subTest(params=params):
                self.health_check.driver.async_get_systemctl_service_name = AsyncMock(
                    side_effect=RuntimeError("missing requested HW1")
                )
                with self.assertRaisesRegex(RuntimeError, "missing requested HW1"):
                    await self.health_check._run(self.device, input_data, params)
                self.health_check.driver.async_get_hw_agent_switch_indices.assert_not_awaited()

    async def test_explicit_native_unit_retains_legacy_skip_behavior(self):
        for load_state, file_state in (("not-found", ""), ("masked", "masked")):
            with self.subTest(load_state=load_state):
                unit = "netos.service.fboss_wedge_agent_brcm_1.service"
                self.health_check.driver.async_run_cmd_on_shell = AsyncMock(
                    return_value=(
                        f"LoadState={load_state}\nUnitFileState={file_state}\n"
                        "ActiveState=inactive\n"
                    )
                )
                result = await self.health_check._run(
                    self.device,
                    hc_types.SystemctlActiveStateHealthCheckIn(),
                    {"services": [unit]},
                )
                self.assertEqual(hc_types.HealthCheckStatus.PASS, result.status)
                self.health_check.driver.async_run_cmd_on_shell.assert_awaited_once_with(
                    f"systemctl show {unit} --no-page"
                )

    async def test_native_discovery_failure_does_not_skip_hardware_checks(self):
        self.health_check.driver.async_get_fboss_os_type = AsyncMock(
            return_value=FbossOsType.NETOS_NATIVE
        )
        self.health_check.driver.async_run_cmd_on_shell = AsyncMock(
            side_effect=RuntimeError("unit inventory unavailable")
        )
        with self.assertRaisesRegex(RuntimeError, "unit inventory unavailable"):
            await self.health_check._run(
                self.device, hc_types.SystemctlActiveStateHealthCheckIn(), {}
            )
        self.health_check.driver.async_run_cmd_on_shell.assert_awaited_once()
        self.health_check.driver.async_get_systemctl_service_name.assert_not_awaited()

    async def test_classic_and_nspawn_keep_default_services(self):
        self.health_check.driver.async_run_cmd_on_shell = AsyncMock(
            return_value="LoadState=loaded\nActiveState=active\n"
        )
        for os_type in (FbossOsType.CLASSIC, FbossOsType.NETOS_NSPAWN):
            with self.subTest(os_type=os_type):
                self.health_check.driver.async_get_fboss_os_type = AsyncMock(
                    return_value=os_type
                )
                self.health_check.driver.async_get_systemctl_service_name.reset_mock()
                result = await self.health_check._run(
                    self.device, hc_types.SystemctlActiveStateHealthCheckIn(), {}
                )
                self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS)
                self.assertIn(
                    "fboss_hw_agent@1",
                    [
                        call.args[0]
                        for call in self.health_check.driver.async_get_systemctl_service_name.await_args_list
                    ],
                )
                self.health_check.driver.async_get_hw_agent_switch_indices.assert_not_awaited()

    async def test_invalid_native_layout_cannot_pass_default_checks(self):
        self.health_check.driver.async_get_fboss_os_type = AsyncMock(
            return_value=FbossOsType.NETOS_NATIVE
        )
        for indices in ([], [1], [0, 2]):
            with self.subTest(indices=indices):
                self._mock_native_units(indices)
                with self.assertRaisesRegex(ValueError, "Cannot select default"):
                    await self.health_check._run(
                        self.device, hc_types.SystemctlActiveStateHealthCheckIn(), {}
                    )
                self.health_check.driver.async_get_systemctl_service_name.assert_not_awaited()

    async def test_malformed_or_ambiguous_unit_inventory_fails(self):
        for output in (
            "unexpected.service loaded active running",
            "netos.service.fboss_wedge_agent_brcm_0.service loaded active running\n"
            "netos.service.fboss_wedge_agent_sai_0.service loaded active running",
        ):
            with self.subTest(output=output):
                self._mock_native_units([0])
                self.health_check.driver.async_run_cmd_on_shell.return_value = output
                self.health_check.driver.async_run_cmd_on_shell.side_effect = None
                with self.assertRaisesRegex(ValueError, "Ambiguous native"):
                    await self.health_check._run(
                        self.device, hc_types.SystemctlActiveStateHealthCheckIn(), {}
                    )

    async def test_oss_default_does_not_use_native_discovery(self):
        self.health_check._run_oss = AsyncMock(
            return_value=hc_types.HealthCheckResult(
                status=hc_types.HealthCheckStatus.PASS
            )
        )
        with patch(
            "neteng.test_infra.dne.taac.health_checks.device_health_checks."
            "systemctl_active_state_health_check.TAAC_OSS",
            True,
        ):
            result = await self.health_check._run(
                self.device, hc_types.SystemctlActiveStateHealthCheckIn(), {}
            )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS)
        self.health_check.driver.async_get_fboss_os_type.assert_not_awaited()
        self.assertEqual(
            self.health_check._run_oss.await_args.args[1],
            list(hc_types.SERVICE_NAME_MAP.values()),
        )

    async def test_disabled_service_is_skipped(self):
        """A disabled service (UnitFileState=disabled) should be treated as active."""
        self.health_check.driver.async_run_cmd_on_shell = AsyncMock(
            return_value="LoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\n"
        )
        input_data = hc_types.SystemctlActiveStateHealthCheckIn(
            services=[hc_types.Service.WEDGE_AGENT],
        )
        result = await self.health_check._run(self.device, input_data, {})
        self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS)

    async def test_not_loaded_service_is_skipped(self):
        """A service that is not loaded should be treated as active (skipped)."""
        self.health_check.driver.async_run_cmd_on_shell = AsyncMock(
            return_value="LoadState=not-found\nActiveState=inactive\n"
        )
        input_data = hc_types.SystemctlActiveStateHealthCheckIn(
            services=[hc_types.Service.WEDGE_AGENT],
        )
        result = await self.health_check._run(self.device, input_data, {})
        self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS)

    async def test_mixed_services_reports_inactive_ones(self):
        """Only inactive services should appear in the failure message."""

        async def mock_cmd(cmd):
            if "wedge_agent" in cmd:
                return "LoadState=loaded\nActiveState=active\n"
            return "LoadState=loaded\nActiveState=inactive\n"

        self.health_check.driver.async_run_cmd_on_shell = AsyncMock(
            side_effect=mock_cmd
        )
        input_data = hc_types.SystemctlActiveStateHealthCheckIn(
            services=[hc_types.Service.WEDGE_AGENT, hc_types.Service.BGPD],
        )
        result = await self.health_check._run(self.device, input_data, {})
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn(self.device.name, result.message)
        self.assertIn("bgpd: inactive", result.message)
        self.assertNotIn("wedge_agent", result.message)

    def _mock_unit_and_uptime(self, unit_output: str, uptime: str) -> None:
        async def mock_cmd(cmd):
            if cmd == "cat /proc/uptime":
                return uptime
            return unit_output

        self.health_check.driver.async_run_cmd_on_shell = AsyncMock(
            side_effect=mock_cmd
        )

    async def test_min_active_seconds_stable_unit_passes(self):
        # Active since 100s after boot, uptime 200s: active for 100s.
        self._mock_unit_and_uptime(
            "LoadState=loaded\nActiveState=active\n"
            "ActiveEnterTimestampMonotonic=100000000\n",
            "200.50 1000.00\n",
        )
        result = await self.health_check._run(
            self.device,
            hc_types.SystemctlActiveStateHealthCheckIn(
                services=[hc_types.Service.QSFP_SERVICE],
            ),
            {"min_active_seconds": 30},
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS)

    async def test_min_active_seconds_recently_restarted_unit_fails(self):
        # Active since 196s after boot, uptime 200s: active for 4s.
        self._mock_unit_and_uptime(
            "LoadState=loaded\nActiveState=active\n"
            "ActiveEnterTimestampMonotonic=196000000\n",
            "200.50 1000.00\n",
        )
        result = await self.health_check._run(
            self.device,
            hc_types.SystemctlActiveStateHealthCheckIn(
                services=[hc_types.Service.QSFP_SERVICE],
            ),
            {"min_active_seconds": 30},
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn("qsfp_service: active for 4s (< 30s)", result.message)

    async def test_min_active_seconds_requires_a_valid_enter_timestamp(self):
        for timestamp_line in (
            "",
            "ActiveEnterTimestampMonotonic=0\n",
            "ActiveEnterTimestampMonotonic=\n",
            "ActiveEnterTimestampMonotonic=invalid\n",
            "ActiveEnterTimestampMonotonic=-1\n",
        ):
            with self.subTest(timestamp=timestamp_line):
                self._mock_unit_and_uptime(
                    "LoadState=loaded\nActiveState=active\n" + timestamp_line,
                    "200.50 1000.00\n",
                )
                result = await self.health_check._run(
                    self.device,
                    hc_types.SystemctlActiveStateHealthCheckIn(
                        services=[hc_types.Service.QSFP_SERVICE],
                    ),
                    {"min_active_seconds": 30},
                )
                self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
                self.assertIn("qsfp_service", result.message)
                self.assertIn("ActiveEnterTimestampMonotonic", result.message)

    async def test_min_active_seconds_activating_unit_fails(self):
        self._mock_unit_and_uptime(
            "LoadState=loaded\nActiveState=activating\n"
            "ActiveEnterTimestampMonotonic=0\n",
            "200.50 1000.00\n",
        )
        result = await self.health_check._run(
            self.device,
            hc_types.SystemctlActiveStateHealthCheckIn(
                services=[hc_types.Service.QSFP_SERVICE],
            ),
            {"min_active_seconds": 30},
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn("qsfp_service: activating", result.message)

    async def test_uptime_not_read_without_min_active_seconds(self):
        self.health_check.driver.async_run_cmd_on_shell = AsyncMock(
            return_value="LoadState=loaded\nActiveState=active\n"
        )
        await self.health_check._run(
            self.device,
            hc_types.SystemctlActiveStateHealthCheckIn(
                services=[hc_types.Service.QSFP_SERVICE],
            ),
            {},
        )
        self.health_check.driver.async_run_cmd_on_shell.assert_awaited_once_with(
            "systemctl show qsfp_service --no-page"
        )


if __name__ == "__main__":
    unittest.main()
