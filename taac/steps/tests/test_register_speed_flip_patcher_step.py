# Copyright (c) Meta Platforms, Inc. and affiliates.
import time
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from neteng.test_infra.dne.taac.constants import TestDevice, TestTopology
from taac.driver.driver_constants import FbossSystemctlServiceName
from taac.libs.parameter_evaluator import ParameterEvaluator
from taac.steps.step_definitions import (
    RegisterSpeedFlipPatcherStep,
)
from taac.test_as_a_config.types import ApplyPatcherMethod, BaseInput, Step, StepName

BASE_PATH = "neteng.test_infra.dne.taac.steps.step_definitions"
HARDWARE = "WEDGE800BACT"
PROFILE = "PROFILE_800G_8_PAM4_RS544X2N_OPTICAL"


class RegisterSpeedFlipPatcherStepTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        device = MagicMock(spec=TestDevice)
        device.name = "rsw"
        attributes = MagicMock()
        attributes.operating_system = "FBOSS"
        attributes.role = ""
        attributes.device_name = "rsw"
        attributes.hardware = HARDWARE
        attributes.ai_zone = ""
        device.attributes = attributes

        self.step = RegisterSpeedFlipPatcherStep(
            name="test_register_speed_flip_patcher",
            device=device,
            topology=MagicMock(spec=TestTopology),
            test_case_results=[],
            test_config=MagicMock(),
            test_case_name="test_case",
            test_case_start_time=time.time(),
            parameter_evaluator=MagicMock(spec=ParameterEvaluator),
            step=MagicMock(spec=Step),
        )
        self.driver = AsyncMock()
        self.calls: list[str] = []
        for name in (
            "async_change_speed_patcher",
            "async_coop_unregister_patchers",
            "async_create_cold_boot_file",
            "async_restart_service",
            "async_apply_patchers",
        ):
            setattr(self.driver, name, AsyncMock(side_effect=self._recorder(name)))

        for target, kwargs in (
            ("async_get_device_driver", {"new": AsyncMock(return_value=self.driver)}),
            (
                "_PLATFORM_SPEED_PROFILE_MAPPING",
                {"new": {HARDWARE: {800000: PROFILE}}},
            ),
        ):
            patcher = patch(f"{BASE_PATH}.{target}", **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _recorder(self, name: str):
        def record(*args, **kwargs) -> None:
            self.calls.append(name)

        return record

    def _params(self, register: bool, coldboot: bool) -> dict:
        return {
            "register_patcher": register,
            "port_state_change": False,
            "patcher_name": "spd_017_target",
            "endpoints": {"rsw": ["eth1/9/1"]},
            "speed_in_gbps": 800,
            "target_port_cage_count": 1,
            "coldboot": coldboot,
        }

    def test_step_name(self) -> None:
        self.assertEqual(
            RegisterSpeedFlipPatcherStep.STEP_NAME,
            StepName.REGISTER_SPEED_FLIP_PATCHER,
        )

    @patch(f"{BASE_PATH}.oss_config_patcher_enabled", return_value=False)
    async def test_register_coldboot_restarts_agent_with_cold_boot_file(
        self, _oss: MagicMock
    ) -> None:
        await self.step.run(BaseInput(), self._params(register=True, coldboot=True))

        self.driver.async_change_speed_patcher.assert_awaited_once_with(
            ["eth1/9/1"],
            desired_speed="EIGHTHUNDREDG",
            profile_id=PROFILE,
            patcher_name="spd_017_target",
        )
        self.driver.async_restart_service.assert_awaited_once_with(
            FbossSystemctlServiceName.AGENT
        )
        self.driver.async_apply_patchers.assert_not_awaited()
        # Cold boot file must exist before the agent restart reads it.
        self.assertEqual(
            self.calls,
            [
                "async_change_speed_patcher",
                "async_create_cold_boot_file",
                "async_restart_service",
            ],
        )

    @patch(f"{BASE_PATH}.oss_config_patcher_enabled", return_value=False)
    async def test_unregister_coldboot_restarts_agent_with_cold_boot_file(
        self, _oss: MagicMock
    ) -> None:
        await self.step.run(BaseInput(), self._params(register=False, coldboot=True))

        self.driver.async_coop_unregister_patchers.assert_awaited_once_with(
            "spd_017_target"
        )
        self.assertEqual(
            self.calls,
            [
                "async_coop_unregister_patchers",
                "async_create_cold_boot_file",
                "async_restart_service",
            ],
        )

    @patch(f"{BASE_PATH}.oss_config_patcher_enabled", return_value=True)
    async def test_register_coldboot_oss_applies_patchers_with_coldboot(
        self, _oss: MagicMock
    ) -> None:
        await self.step.run(BaseInput(), self._params(register=True, coldboot=True))

        self.driver.async_apply_patchers.assert_awaited_once_with(coldboot=True)
        self.driver.async_create_cold_boot_file.assert_not_awaited()
        self.driver.async_restart_service.assert_not_awaited()

    async def test_register_without_coldboot_keeps_warmboot_apply(self) -> None:
        await self.step.run(BaseInput(), self._params(register=True, coldboot=False))

        self.driver.async_apply_patchers.assert_awaited_once_with(
            ApplyPatcherMethod.AGENT_WARMBOOT
        )
        self.driver.async_create_cold_boot_file.assert_not_awaited()
        self.driver.async_restart_service.assert_not_awaited()
