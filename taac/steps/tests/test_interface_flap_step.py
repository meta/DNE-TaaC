# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe
import asyncio
import json
import time
import unittest
from unittest.mock import AsyncMock, call, MagicMock, patch

from taac.constants import (  # oss-rewrite (force ShipIt re-export to taac.* root)
    TestDevice,
    TestTopology,
)
from taac.libs.parameter_evaluator import ParameterEvaluator
from taac.steps.step_definitions import (
    create_continuous_interface_flap_step,
    create_interface_flap_step,
    InterfaceFlapStep,
)
from taac.test_as_a_config import types as taac_types
from taac.test_as_a_config.thrift_types import (
    BaseInput,
    InterfaceFlapMethod,
    Step,
    StepName,
    TestConfig,
)

BASE_PATH = "neteng.test_infra.dne.taac.steps.step_definitions"


def _make_test_interfaces(names: list[str]) -> str:
    return json.dumps(
        [
            {
                "interface_name": name,
                "display_name": f"device.test:{name}",
                "switch_name": "test_device",
                "neighbor_switch_name": "test_device",
                "neighbor_interface_name": f"neighbor_{name}",
                "neighbor_display_name": f"device.test:neighbor_{name}",
                "switch_attributes": {
                    "tags": [],
                    "device_name": "test_device",
                    "role": "TEST",
                    "operating_system": "FBOSS",
                    "hardware": "MORGAN800CC",
                    "ai_zone": "",
                },
            }
            for name in names
        ]
    )


class InterfaceFlapStepTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.device = MagicMock(spec=TestDevice)
        self.device.name = "test_device"
        attributes_mock = MagicMock()
        attributes_mock.operating_system = "FBOSS"
        attributes_mock.role = ""
        attributes_mock.device_name = "test_device"
        attributes_mock.hardware = "MORGAN800CC"
        attributes_mock.ai_zone = ""
        self.device.attributes = attributes_mock

        self.topology = MagicMock(spec=TestTopology)
        self.test_config = MagicMock(spec=TestConfig)
        self.parameter_evaluator = MagicMock(spec=ParameterEvaluator)
        self.step_mock = MagicMock(spec=Step)

        self.flap_step = InterfaceFlapStep(
            name="test_interface_flap",
            device=self.device,
            topology=self.topology,
            test_case_results=[],
            test_config=self.test_config,
            test_case_name="test_case",
            test_case_start_time=time.time(),
            parameter_evaluator=self.parameter_evaluator,
            step=self.step_mock,
        )

        self.driver_mock = AsyncMock()
        self.flap_step.driver = self.driver_mock

    def _make_params(
        self,
        interfaces: list[str],
        enable: bool,
        method: int,
        delay: int = 0,
        sequential: bool = False,
    ) -> dict:
        return {
            "interfaces": _make_test_interfaces(interfaces),
            "enable": enable,
            "interface_flap_method": method,
            "delay": delay,
            "sequential": sequential,
        }

    # ──────────────────────────────────────────────
    # STEP_NAME
    # ──────────────────────────────────────────────

    def test_step_name(self):
        self.assertEqual(InterfaceFlapStep.STEP_NAME, StepName.INTERFACE_FLAP_STEP)

    # ──────────────────────────────────────────────
    # run() — top-level orchestration
    # ──────────────────────────────────────────────

    @patch(f"{BASE_PATH}.async_get_device_driver", new_callable=AsyncMock)
    @patch("asyncio.sleep", new_callable=AsyncMock)
    async def test_run_with_delay(self, mock_sleep, mock_get_driver):
        mock_get_driver.return_value = self.driver_mock
        self.driver_mock.async_set_port_state = AsyncMock()
        self.driver_mock.async_get_all_interfaces_info = AsyncMock(
            return_value={
                "eth1/1/1": MagicMock(port_id=1),
                "eth1/2/1": MagicMock(port_id=2),
            }
        )
        params = self._make_params(
            ["eth1/1/1", "eth1/2/1"],
            enable=False,
            method=InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
            delay=10,
        )
        await self.flap_step.run(BaseInput(), params)
        mock_sleep.assert_awaited_once_with(10)

    @patch(f"{BASE_PATH}.async_get_device_driver", new_callable=AsyncMock)
    @patch("asyncio.sleep", new_callable=AsyncMock)
    async def test_run_zero_delay_skips_sleep(self, mock_sleep, mock_get_driver):
        mock_get_driver.return_value = self.driver_mock
        self.driver_mock.async_set_port_state = AsyncMock()
        self.driver_mock.async_get_all_interfaces_info = AsyncMock(
            return_value={"eth1/1/1": MagicMock(port_id=1)}
        )
        params = self._make_params(
            ["eth1/1/1"],
            enable=True,
            method=InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
            delay=0,
        )
        await self.flap_step.run(BaseInput(), params)
        mock_sleep.assert_not_awaited()

    @patch(f"{BASE_PATH}.async_get_device_driver", new_callable=AsyncMock)
    @patch("asyncio.sleep", new_callable=AsyncMock)
    async def test_run_uses_custom_device_name(self, mock_sleep, mock_get_driver):
        mock_get_driver.return_value = self.driver_mock
        self.driver_mock.async_set_port_state = AsyncMock()
        self.driver_mock.async_get_all_interfaces_info = AsyncMock(
            return_value={"eth1/1/1": MagicMock(port_id=1)}
        )
        params = self._make_params(
            ["eth1/1/1"],
            enable=True,
            method=InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
            delay=0,
        )
        params["device_name"] = "custom_device"
        await self.flap_step.run(BaseInput(), params)
        mock_get_driver.assert_awaited_once_with("custom_device")

    # ──────────────────────────────────────────────
    # async_flap_interfaces — method dispatch
    # ──────────────────────────────────────────────

    async def test_thrift_method_calls_flap_with_thrift(self):
        self.flap_step.flap_with_thrift = AsyncMock(return_value=True)
        await self.flap_step.async_flap_interfaces(
            "test_device",
            ["eth1/1/1"],
            InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
            enable=True,
            sequential=False,
        )
        self.flap_step.flap_with_thrift.assert_awaited_once_with(
            ["eth1/1/1"], True, False
        )

    async def test_thrift_fallback_to_ssh(self):
        self.flap_step.flap_with_thrift = AsyncMock(return_value=False)
        self.flap_step.flap_with_ssh = AsyncMock()
        await self.flap_step.async_flap_interfaces(
            "test_device",
            ["eth1/1/1"],
            InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
            enable=False,
            sequential=False,
        )
        self.flap_step.flap_with_thrift.assert_awaited_once()
        self.flap_step.flap_with_ssh.assert_awaited_once_with(
            ["eth1/1/1"], False, False
        )

    async def test_qsfp_util_tx_disable(self):
        self.flap_step.flap_with_shell_cmd = AsyncMock()
        await self.flap_step.async_flap_interfaces(
            "test_device",
            ["eth1/1/1"],
            InterfaceFlapMethod.FBOSS_WEDGE_QSFP_UTIL_TX,
            enable=False,
            sequential=False,
        )
        self.flap_step.flap_with_shell_cmd.assert_awaited_once_with(
            ["eth1/1/1"], "--tx_disable", False
        )

    async def test_qsfp_util_tx_enable(self):
        self.flap_step.flap_with_shell_cmd = AsyncMock()
        await self.flap_step.async_flap_interfaces(
            "test_device",
            ["eth1/1/1"],
            InterfaceFlapMethod.FBOSS_WEDGE_QSFP_UTIL_TX,
            enable=True,
            sequential=False,
        )
        self.flap_step.flap_with_shell_cmd.assert_awaited_once_with(
            ["eth1/1/1"], "--tx_enable", False
        )

    async def test_qsfp_util_power_set_low_power(self):
        self.flap_step.flap_with_shell_cmd = AsyncMock()
        await self.flap_step.async_flap_interfaces(
            "test_device",
            ["eth1/1/1"],
            InterfaceFlapMethod.FBOSS_WEDGE_QSFP_UTIL_POWER,
            enable=False,
            sequential=False,
        )
        self.flap_step.flap_with_shell_cmd.assert_awaited_once_with(
            ["eth1/1/1"], "--set_low_power", False
        )

    async def test_qsfp_util_power_clear_low_power(self):
        self.flap_step.flap_with_shell_cmd = AsyncMock()
        await self.flap_step.async_flap_interfaces(
            "test_device",
            ["eth1/1/1"],
            InterfaceFlapMethod.FBOSS_WEDGE_QSFP_UTIL_POWER,
            enable=True,
            sequential=False,
        )
        self.flap_step.flap_with_shell_cmd.assert_awaited_once_with(
            ["eth1/1/1"], "--clear_low_power", False
        )

    async def test_ssh_method_calls_flap_with_ssh(self):
        self.flap_step.flap_with_ssh = AsyncMock()
        await self.flap_step.async_flap_interfaces(
            "test_device",
            ["eth1/1/1", "eth1/2/1"],
            InterfaceFlapMethod.SSH_PORT_STATE_CHANGE,
            enable=True,
            sequential=True,
        )
        self.flap_step.flap_with_ssh.assert_awaited_once_with(
            ["eth1/1/1", "eth1/2/1"], True, True
        )

    async def test_arista_rejects_non_ssh_method(self):
        from taac.internal.driver.arista_switch import (
            AristaSwitch,
        )

        self.flap_step.driver = MagicMock(spec=AristaSwitch)
        with self.assertRaises(NotImplementedError):
            await self.flap_step.async_flap_interfaces(
                "test_device",
                ["eth1/1/1"],
                InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
                enable=True,
                sequential=False,
            )

    async def test_arista_allows_ssh_method(self):
        from taac.internal.driver.arista_switch import (
            AristaSwitch,
        )

        self.flap_step.driver = MagicMock(spec=AristaSwitch)
        self.flap_step.driver.async_enable_ports_via_ssh = AsyncMock()
        await self.flap_step.async_flap_interfaces(
            "test_device",
            ["eth1/1/1"],
            InterfaceFlapMethod.SSH_PORT_STATE_CHANGE,
            enable=True,
            sequential=False,
        )
        self.flap_step.driver.async_enable_ports_via_ssh.assert_awaited_once()

    async def test_arista_qsfp_tx_uses_eos_tx_disable(self):
        from taac.internal.driver.arista_switch import (
            AristaSwitch,
        )

        self.flap_step.driver = MagicMock(spec=AristaSwitch)
        self.flap_step.driver.async_set_transceivers_tx_disabled = AsyncMock()
        for enable, use_cmis in ((False, False), (False, True), (True, True)):
            await self.flap_step.async_flap_interfaces(
                "test_device",
                ["Ethernet5/1/1"],
                InterfaceFlapMethod.FBOSS_WEDGE_QSFP_UTIL_TX,
                enable=enable,
                sequential=False,
                eos_tx_disable_via_cmis=use_cmis,
            )
        self.assertEqual(
            [
                call(["Ethernet5/1/1"], disabled=True, use_cmis=False),
                call(["Ethernet5/1/1"], disabled=True, use_cmis=True),
                call(["Ethernet5/1/1"], disabled=False, use_cmis=True),
            ],
            self.flap_step.driver.async_set_transceivers_tx_disabled.await_args_list,
        )
        self.flap_step.driver.async_run_cmd_on_shell.assert_not_called()

    def test_factory_sets_eos_tx_disable_via_cmis_only_when_requested(self):
        default = create_interface_flap_step(enable=False, interface_flap_method=2)
        cmis = create_interface_flap_step(
            enable=False, interface_flap_method=2, eos_tx_disable_via_cmis=True
        )
        self.assertNotIn(
            "eos_tx_disable_via_cmis", json.loads(default.step_params.json_params)
        )
        self.assertTrue(
            json.loads(cmis.step_params.json_params)["eos_tx_disable_via_cmis"]
        )

    async def test_arista_qsfp_low_power_uses_eos_low_power(self):
        from taac.internal.driver.arista_switch import (
            AristaSwitch,
        )

        self.flap_step.driver = MagicMock(spec=AristaSwitch)
        self.flap_step.driver.async_set_transceivers_low_power = AsyncMock()
        for enable in (False, True):
            await self.flap_step.async_flap_interfaces(
                "test_device",
                ["Ethernet5/1/1"],
                InterfaceFlapMethod.FBOSS_WEDGE_QSFP_UTIL_POWER,
                enable=enable,
                sequential=False,
            )
        self.assertEqual(
            [
                call(["Ethernet5/1/1"], low_power=True),
                call(["Ethernet5/1/1"], low_power=False),
            ],
            self.flap_step.driver.async_set_transceivers_low_power.await_args_list,
        )
        self.flap_step.driver.async_run_cmd_on_shell.assert_not_called()

    async def test_arista_qsfp_reset_reseats_transceivers(self):
        from taac.internal.driver.arista_switch import (
            AristaSwitch,
        )

        self.flap_step.driver = MagicMock(spec=AristaSwitch)
        self.flap_step.driver.async_reseat_transceivers = AsyncMock()
        await self.flap_step.async_flap_interfaces(
            "test_device",
            ["Ethernet5/1/1", "Ethernet5/1/5"],
            InterfaceFlapMethod.FBOSS_WEDGE_QSFP_RESET,
            enable=False,
            sequential=False,
        )
        self.flap_step.driver.async_reseat_transceivers.assert_awaited_once_with(
            ["Ethernet5/1/1", "Ethernet5/1/5"]
        )
        self.flap_step.driver.async_run_cmd_on_shell.assert_not_called()

    # ──────────────────────────────────────────────
    # run_coroutines
    # ──────────────────────────────────────────────

    async def test_run_coroutines_parallel(self):
        call_order = []

        async def coro(val):
            call_order.append(val)

        await self.flap_step.run_coroutines(
            [coro(1), coro(2), coro(3)], sequential=False
        )
        self.assertEqual(sorted(call_order), [1, 2, 3])

    async def test_run_coroutines_sequential(self):
        call_order = []

        async def coro(val):
            call_order.append(val)

        await self.flap_step.run_coroutines(
            [coro(1), coro(2), coro(3)], sequential=True
        )
        self.assertEqual(call_order, [1, 2, 3])

    async def test_run_coroutines_parallel_raises_on_error(self):
        async def good_coro():
            pass

        async def bad_coro():
            raise RuntimeError("flap failed")

        with self.assertRaises(RuntimeError):
            await self.flap_step.run_coroutines(
                [good_coro(), bad_coro()], sequential=False
            )

    async def test_run_coroutines_sequential_raises_on_error(self):
        call_order = []

        async def good_coro():
            call_order.append("good")

        async def bad_coro():
            raise RuntimeError("flap failed")

        async def never_reached():
            call_order.append("never")

        with self.assertRaises(RuntimeError):
            await self.flap_step.run_coroutines(
                [good_coro(), bad_coro(), never_reached()], sequential=True
            )
        self.assertEqual(call_order, ["good"])

    # ──────────────────────────────────────────────
    # flap_with_thrift
    # ──────────────────────────────────────────────

    async def test_flap_with_thrift_success(self):
        self.driver_mock.async_get_all_interfaces_info = AsyncMock(
            return_value={
                "eth1/1/1": MagicMock(port_id=1),
                "eth1/2/1": MagicMock(port_id=2),
            }
        )
        self.driver_mock.async_set_port_state = AsyncMock()
        result = await self.flap_step.flap_with_thrift(
            ["eth1/1/1", "eth1/2/1"], enable=True, sequential=False
        )
        self.assertTrue(result)
        self.assertEqual(self.driver_mock.async_set_port_state.await_count, 2)
        self.driver_mock.async_set_port_state.assert_any_await(1, True)
        self.driver_mock.async_set_port_state.assert_any_await(2, True)

    async def test_flap_with_thrift_disable(self):
        self.driver_mock.async_get_all_interfaces_info = AsyncMock(
            return_value={"eth1/1/1": MagicMock(port_id=1)}
        )
        self.driver_mock.async_set_port_state = AsyncMock()
        result = await self.flap_step.flap_with_thrift(
            ["eth1/1/1"], enable=False, sequential=False
        )
        self.assertTrue(result)
        self.driver_mock.async_set_port_state.assert_awaited_once_with(1, False)

    async def test_flap_with_thrift_returns_false_on_failure(self):
        self.driver_mock.async_get_all_interfaces_info = AsyncMock(
            side_effect=Exception("thrift error")
        )
        result = await self.flap_step.flap_with_thrift(
            ["eth1/1/1"], enable=True, sequential=False
        )
        self.assertFalse(result)

    async def test_flap_with_thrift_sequential(self):
        self.driver_mock.async_get_all_interfaces_info = AsyncMock(
            return_value={
                "eth1/1/1": MagicMock(port_id=1),
                "eth1/2/1": MagicMock(port_id=2),
            }
        )
        self.driver_mock.async_set_port_state = AsyncMock()
        result = await self.flap_step.flap_with_thrift(
            ["eth1/1/1", "eth1/2/1"], enable=True, sequential=True
        )
        self.assertTrue(result)
        self.assertEqual(self.driver_mock.async_set_port_state.await_count, 2)

    # ──────────────────────────────────────────────
    # flap_with_ssh
    # ──────────────────────────────────────────────

    async def test_flap_with_ssh(self):
        self.driver_mock.async_enable_ports_via_ssh = AsyncMock()
        await self.flap_step.flap_with_ssh(
            ["eth1/1/1", "eth1/2/1"], enable=True, sequential=False
        )
        self.assertEqual(self.driver_mock.async_enable_ports_via_ssh.await_count, 2)
        self.driver_mock.async_enable_ports_via_ssh.assert_any_await(["eth1/1/1"], True)
        self.driver_mock.async_enable_ports_via_ssh.assert_any_await(["eth1/2/1"], True)

    async def test_flap_with_ssh_sequential(self):
        self.driver_mock.async_enable_ports_via_ssh = AsyncMock()
        await self.flap_step.flap_with_ssh(
            ["eth1/1/1", "eth1/2/1"], enable=False, sequential=True
        )
        self.assertEqual(self.driver_mock.async_enable_ports_via_ssh.await_count, 2)

    async def test_flap_with_ssh_batches_eos_interfaces(self):
        from taac.internal.driver.arista_switch import (
            AristaSwitch,
        )

        self.flap_step.driver = MagicMock(spec=AristaSwitch)
        self.flap_step.driver.async_enable_ports_via_ssh = AsyncMock()
        await self.flap_step.flap_with_ssh(
            ["Ethernet5/1/1", "Ethernet5/1/5"], enable=False, sequential=False
        )
        self.flap_step.driver.async_enable_ports_via_ssh.assert_awaited_once_with(
            ["Ethernet5/1/1", "Ethernet5/1/5"], False
        )

    async def test_flap_with_ssh_sequential_eos_is_per_interface(self):
        from taac.internal.driver.arista_switch import (
            AristaSwitch,
        )

        self.flap_step.driver = MagicMock(spec=AristaSwitch)
        self.flap_step.driver.async_enable_ports_via_ssh = AsyncMock()
        await self.flap_step.flap_with_ssh(
            ["Ethernet5/1/1", "Ethernet5/1/5"], enable=True, sequential=True
        )
        self.assertEqual(
            self.flap_step.driver.async_enable_ports_via_ssh.await_count, 2
        )

    # ──────────────────────────────────────────────
    # flap_with_shell_cmd
    # ──────────────────────────────────────────────

    async def test_shell_cmd_parallel_single_command(self):
        self.driver_mock.async_run_cmd_on_shell = AsyncMock()
        await self.flap_step.flap_with_shell_cmd(
            ["eth1/1/1", "eth1/2/1", "eth1/3/1"],
            "--tx_disable",
            sequential=False,
        )
        self.driver_mock.async_run_cmd_on_shell.assert_awaited_once_with(
            "wedge_qsfp_util --tx_disable eth1/1/1 eth1/2/1 eth1/3/1"
        )

    async def test_shell_cmd_sequential_individual_commands(self):
        self.driver_mock.async_run_cmd_on_shell = AsyncMock()
        await self.flap_step.flap_with_shell_cmd(
            ["eth1/1/1", "eth1/2/1", "eth1/3/1"],
            "--tx_enable",
            sequential=True,
        )
        self.assertEqual(self.driver_mock.async_run_cmd_on_shell.await_count, 3)
        self.driver_mock.async_run_cmd_on_shell.assert_any_await(
            "wedge_qsfp_util --tx_enable eth1/1/1"
        )
        self.driver_mock.async_run_cmd_on_shell.assert_any_await(
            "wedge_qsfp_util --tx_enable eth1/2/1"
        )
        self.driver_mock.async_run_cmd_on_shell.assert_any_await(
            "wedge_qsfp_util --tx_enable eth1/3/1"
        )

    async def test_shell_cmd_parallel_single_interface(self):
        self.driver_mock.async_run_cmd_on_shell = AsyncMock()
        await self.flap_step.flap_with_shell_cmd(
            ["eth1/1/1"], "--set_low_power", sequential=False
        )
        self.driver_mock.async_run_cmd_on_shell.assert_awaited_once_with(
            "wedge_qsfp_util --set_low_power eth1/1/1"
        )

    async def test_shell_cmd_error_propagates(self):
        self.driver_mock.async_run_cmd_on_shell = AsyncMock(
            side_effect=RuntimeError("SSH failed")
        )
        with self.assertRaises(RuntimeError):
            await self.flap_step.flap_with_shell_cmd(
                ["eth1/1/1"], "--tx_disable", sequential=False
            )


class InterfaceFlapThriftRateLimitTest(unittest.IsolatedAsyncioTestCase):
    """flap_with_thrift must stay inside the agent's per-method QPS limits.

    getAllPortInfo is capped at 4 QPS and setPortState at 8; exceeding either
    returns APP_OVERLOAD, which the step would otherwise treat as "thrift is
    unavailable" and fall back to SSH.
    """

    def setUp(self) -> None:
        device = MagicMock(spec=TestDevice)
        device.name = "test_device"
        self.step = InterfaceFlapStep(
            name="test_interface_flap",
            device=device,
            topology=MagicMock(spec=TestTopology),
            test_case_results=[],
            test_config=MagicMock(spec=TestConfig),
            test_case_name="test_case",
            test_case_start_time=time.time(),
            parameter_evaluator=MagicMock(spec=ParameterEvaluator),
            step=MagicMock(spec=Step),
        )
        self.driver = AsyncMock()
        self.driver.async_get_all_interfaces_info = AsyncMock(
            return_value={f"eth1/{i}/1": MagicMock(port_id=i) for i in range(1, 33)}
        )
        self.driver.async_set_port_state = AsyncMock()
        self.step.driver = self.driver

    @patch("asyncio.sleep", new_callable=AsyncMock)
    async def test_port_id_lookup_is_cached_across_flaps(self, _sleep) -> None:
        names = ["eth1/1/1", "eth1/2/1"]
        for _ in range(5):
            self.assertTrue(await self.step.flap_with_thrift(names, True, False))
        self.driver.async_get_all_interfaces_info.assert_awaited_once()

    @patch("asyncio.sleep", new_callable=AsyncMock)
    async def test_set_port_state_is_batched(self, _sleep) -> None:
        names = [f"eth1/{i}/1" for i in range(1, 33)]
        self.assertTrue(await self.step.flap_with_thrift(names, False, False))
        self.assertEqual(self.driver.async_set_port_state.await_count, 32)
        # 32 ports in batches of 4 => 7 inter-batch pauses.
        self.assertEqual(_sleep.await_count, 7)

    @patch("asyncio.sleep", new_callable=AsyncMock)
    async def test_lookup_retries_past_app_overload(self, _sleep) -> None:
        self.driver.async_get_all_interfaces_info = AsyncMock(
            side_effect=[
                Exception("(APP_OVERLOAD) App Overloaded ... ThriftMethodRateLimit"),
                {"eth1/1/1": MagicMock(port_id=1)},
            ]
        )
        self.assertTrue(await self.step.flap_with_thrift(["eth1/1/1"], True, False))
        self.assertEqual(self.driver.async_get_all_interfaces_info.await_count, 2)

    @patch("asyncio.sleep", new_callable=AsyncMock)
    async def test_non_overload_error_is_not_retried(self, _sleep) -> None:
        self.driver.async_get_all_interfaces_info = AsyncMock(
            side_effect=Exception("some other failure")
        )
        self.assertFalse(await self.step.flap_with_thrift(["eth1/1/1"], True, False))
        self.driver.async_get_all_interfaces_info.assert_awaited_once()


class _FakeClock:
    """Monotonic clock that only moves when the step sleeps."""

    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.now += seconds


class ContinuousInterfaceFlapTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        device = MagicMock(spec=TestDevice)
        device.name = "test_device"
        self.flap_step = InterfaceFlapStep(
            name="test_continuous_flap",
            device=device,
            topology=MagicMock(spec=TestTopology),
            test_case_results=[],
            test_config=MagicMock(spec=TestConfig),
            test_case_name="test_case",
            test_case_start_time=time.time(),
            parameter_evaluator=MagicMock(spec=ParameterEvaluator),
            step=MagicMock(spec=Step),
        )
        self.driver = AsyncMock()
        self.flap = AsyncMock()
        self.flap_step.async_flap_interfaces = self.flap
        self.clock = _FakeClock()
        for target, replacement in (
            (
                f"{BASE_PATH}.async_get_device_driver",
                AsyncMock(return_value=self.driver),
            ),
            (f"{BASE_PATH}.time.monotonic", self.clock.monotonic),
            (f"{BASE_PATH}.asyncio.sleep", self.clock.sleep),
        ):
            patcher = patch(target, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)
        everpaste = patch(
            f"{BASE_PATH}.async_everpaste_str",
            new_callable=AsyncMock,
            return_value="https://everpaste/csv",
        )
        self.everpaste = everpaste.start()
        self.addCleanup(everpaste.stop)

    def _params(self, duration_s: int) -> dict:
        step_params = create_continuous_interface_flap_step(
            interface_flap_method=InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
            duration_s=duration_s,
        ).step_params
        assert step_params is not None and step_params.json_params is not None
        params = json.loads(step_params.json_params)
        params["interfaces"] = _make_test_interfaces(["eth1/1/1", "eth1/2/1"])
        return params

    async def test_times_each_link_up_after_enable(self) -> None:
        self.driver.async_get_interfaces_status.side_effect = [
            {"eth1/1/1": False, "eth1/2/1": False},
            {"eth1/1/1": True, "eth1/2/1": False},
            {"eth1/2/1": True},
        ]
        # One iteration: 30s down + 1s poll + 10s up hold overruns 35s.
        await self.flap_step.run(taac_types.BaseInput(), self._params(duration_s=35))
        self.assertEqual(
            [c.args[3] for c in self.flap.await_args_list],
            [False, True],
        )
        csv_text = self.everpaste.await_args_list[-1].args[0]
        self.assertIn("1,eth1/1/1,0.0", csv_text)
        self.assertIn("1,eth1/2/1,1.0", csv_text)

    async def test_fails_when_a_link_is_not_up_in_time(self) -> None:
        self.driver.async_get_interfaces_status.return_value = {
            "eth1/1/1": False,
            "eth1/2/1": False,
        }
        with self.assertRaisesRegex(RuntimeError, "not UP 300s after being enabled"):
            await self.flap_step.run(
                taac_types.BaseInput(), self._params(duration_s=3600)
            )

    async def test_reenables_and_fails_when_a_link_stays_up(self) -> None:
        self.driver.async_get_interfaces_status.return_value = {
            "eth1/1/1": True,
            "eth1/2/1": False,
        }
        with self.assertRaisesRegex(RuntimeError, "stayed UP after being disabled"):
            await self.flap_step.run(
                taac_types.BaseInput(), self._params(duration_s=3600)
            )
        self.assertEqual(
            [c.args[3] for c in self.flap.await_args_list],
            [False, True],
        )

    async def test_keeps_flapping_until_the_duration_runs_out(self) -> None:
        def status(interfaces, skip_logging=False):
            # Down while disabled, UP on the first poll after the enable.
            enabled = self.flap.await_args_list[-1].args[3]
            return {name: enabled for name in interfaces}

        self.driver.async_get_interfaces_status.side_effect = status
        # Each iteration takes 40s (30s down + 10s up hold), so 100s runs three.
        await self.flap_step.run(taac_types.BaseInput(), self._params(duration_s=100))
        self.assertEqual(self.flap.await_count, 6)
        self.assertIn("3,eth1/2/1,0.0", self.everpaste.await_args_list[-1].args[0])

    async def test_stamps_each_thrift_batch_when_it_is_applied(self) -> None:
        names = [f"eth1/{i}/1" for i in range(1, 11)]
        self.flap_step.driver = self.driver
        self.driver.async_get_all_interfaces_info.return_value = {
            name: MagicMock(port_id=i) for i, name in enumerate(names)
        }
        issued_at: dict[str, float] = {}
        self.flap_step._enable_issue_times = issued_at
        await self.flap_step.flap_with_thrift(names, enable=True, sequential=False)
        # Batches of four, 0.5s apart.
        self.assertEqual(
            [issued_at[name] for name in names],
            [0.0] * 4 + [0.5] * 4 + [1.0] * 2,
        )

    async def test_reenables_links_when_stopped_while_they_are_down(self) -> None:
        async def cancel_during_down_hold(seconds: float) -> None:
            raise asyncio.CancelledError

        with patch(f"{BASE_PATH}.asyncio.sleep", cancel_during_down_hold):
            with self.assertRaises(asyncio.CancelledError):
                await self.flap_step.run(
                    taac_types.BaseInput(), self._params(duration_s=3600)
                )
        self.assertEqual(
            [c.args[3] for c in self.flap.await_args_list],
            [False, True],
        )
