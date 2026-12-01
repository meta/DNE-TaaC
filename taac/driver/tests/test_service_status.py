# Copyright (c) Meta Platforms, Inc. and affiliates.

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, call, MagicMock, patch

from later.unittest import TestCase
from taac.driver.driver_constants import (
    FbossSystemctlServiceName,
    SystemctlServiceStatus,
)
from taac.driver.drivers_common import CommandExecutionError
from taac.driver.fboss_switch import (
    FbossSwitch,
    SHELL_COMMAND_SUCCESS_MARKER,
)


class ServiceStatusTest(TestCase):
    def setUp(self) -> None:
        self.logger = MagicMock()
        self.switch = FbossSwitch("dut.example.com", self.logger)
        self.switch.async_get_systemctl_service_name = AsyncMock(
            return_value="wedge_agent"
        )
        self.shell = AsyncMock(
            return_value=f"ActiveState=active\n{SHELL_COMMAND_SUCCESS_MARKER}"
        )
        self.switch.async_run_cmd_on_shell = self.shell
        self.sleep = self.enterContext(
            patch(
                "neteng.test_infra.dne.taac.driver.fboss_switch.asyncio.sleep",
                new_callable=AsyncMock,
            )
        )

    async def test_status_read_recovers_from_missing_property(self) -> None:
        self.shell.side_effect = [
            f"LoadState=loaded\n{SHELL_COMMAND_SUCCESS_MARKER}",
            f"ActiveState=active\n{SHELL_COMMAND_SUCCESS_MARKER}",
        ]

        status = await self.switch.async_get_service_status(
            FbossSystemctlServiceName.AGENT
        )

        self.assertEqual(SystemctlServiceStatus.ACTIVE, status)
        self.assertEqual(2, self.shell.await_count)
        self.sleep.assert_awaited_once_with(1)
        await_args = self.shell.await_args
        assert await_args is not None
        command = await_args.args[0]
        self.assertIn("--property=ActiveState", command)
        self.assertEqual(10, await_args.kwargs["timeout"])
        warning_args = self.logger.warning.call_args
        assert warning_args is not None
        self.assertIn("dut.example.com", warning_args.args[0])

    async def test_empty_property_exhausts_retries(self) -> None:
        self.shell.return_value = f"ActiveState=\n{SHELL_COMMAND_SUCCESS_MARKER}"

        with self.assertRaisesRegex(CommandExecutionError, "ActiveState"):
            await self.switch.async_get_service_status(FbossSystemctlServiceName.AGENT)

        self.assertEqual(3, self.shell.await_count)
        self.assertEqual([call(1), call(1)], self.sleep.await_args_list)

    async def test_failed_command_cannot_return_active(self) -> None:
        self.shell.return_value = "ActiveState=active\npermission denied"

        with self.assertRaisesRegex(CommandExecutionError, "Command failed"):
            await self.switch.async_get_service_status(FbossSystemctlServiceName.AGENT)

        self.assertEqual(3, self.shell.await_count)

    async def test_valid_nonactive_states_are_not_retried(self) -> None:
        for state, expected in (
            ("inactive", SystemctlServiceStatus.INACTIVE),
            ("failed", SystemctlServiceStatus.FAILED),
            ("activating", SystemctlServiceStatus.TRANSITIONING),
        ):
            with self.subTest(state=state):
                self.shell.reset_mock()
                self.shell.return_value = (
                    f"ActiveState={state}\n{SHELL_COMMAND_SUCCESS_MARKER}"
                )
                actual = await self.switch.async_get_service_status(
                    FbossSystemctlServiceName.AGENT
                )
                self.assertEqual(expected, actual)
                self.shell.assert_awaited_once()
                self.sleep.assert_not_awaited()

    async def test_supplied_snapshot_is_not_replaced(self) -> None:
        actual = await self.switch.async_get_service_status(
            FbossSystemctlServiceName.AGENT, {"ActiveState": "inactive"}
        )
        self.assertEqual(SystemctlServiceStatus.INACTIVE, actual)
        self.shell.assert_not_awaited()

    async def test_missing_snapshot_property_does_not_fetch_new_state(self) -> None:
        with self.assertRaises(KeyError):
            await self.switch.async_get_service_status(
                FbossSystemctlServiceName.AGENT, {}
            )
        self.shell.assert_not_awaited()

    async def test_cancellation_stops_status_retry(self) -> None:
        self.shell.return_value = SHELL_COMMAND_SUCCESS_MARKER
        self.sleep.side_effect = asyncio.CancelledError

        with self.assertRaises(asyncio.CancelledError):
            await self.switch.async_get_service_status(FbossSystemctlServiceName.AGENT)

        self.shell.assert_awaited_once()

    async def test_timeout_then_active_recovers(self) -> None:
        self.shell.side_effect = [
            TimeoutError("fwdstack timed out"),
            f"ActiveState=active\n{SHELL_COMMAND_SUCCESS_MARKER}",
        ]

        status = await self.switch.async_get_service_status(
            FbossSystemctlServiceName.AGENT
        )

        self.assertEqual(SystemctlServiceStatus.ACTIVE, status)
        self.assertEqual(2, self.shell.await_count)
        self.sleep.assert_awaited_once_with(1)

    async def test_timeout_exhaustion_preserves_transport_error(self) -> None:
        error = TimeoutError("fwdstack timed out")
        self.shell.side_effect = error

        with self.assertRaises(TimeoutError) as raised:
            await self.switch.async_get_service_status(FbossSystemctlServiceName.AGENT)

        self.assertIs(error, raised.exception)
        self.assertEqual(3, self.shell.await_count)

    async def test_property_values_preserve_equals_signs(self) -> None:
        self.shell.return_value = "Environment=KEY=value\nActiveState=active"
        counters = await self.switch.async_get_systemd_service_counters(
            FbossSystemctlServiceName.AGENT
        )
        self.assertEqual(
            {"Environment": "KEY=value", "ActiveState": "active"}, counters
        )
