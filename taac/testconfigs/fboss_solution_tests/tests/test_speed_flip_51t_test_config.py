# Copyright (c) Meta Platforms, Inc. and affiliates.

import json
import typing as t
import unittest

from ixia.ixia import types as ixia_types
from taac.playbooks import playbook_definitions
from taac.testconfigs.fboss_solution_tests import (
    speed_flip_test_configs,
)
from taac.health_check.health_check import types as hc_types
from taac.test_as_a_config import types as taac_types


_DUT = "ssw003.s001.m001.qzr1"
_PEER = "fsw003.p002.m001.qzr1"
_DUT_IXIA_PORT = "eth1/62/1"
_PEER_IXIA_PORT = "eth1/63/1"
_TRAFFIC_ITEM = "SPEED_FLIP_51T_IPV6_TRAFFIC"
_ENDPOINTS = {
    _DUT: ["eth1/10/1", "eth1/10/5"],
    _PEER: ["eth1/3/1", "eth1/3/5"],
}
_REDUCED_TRANSITION_PLAYBOOK_NAMES = [
    "SPEED_FLIP_51T_SPD_010_2X100G_TO_2X200G_REDUCED",
    "SPEED_FLIP_51T_SPD_011_2X100G_TO_2X400G_REDUCED",
    "SPEED_FLIP_51T_SPD_012_2X200G_TO_2X400G_REDUCED",
    "SPEED_FLIP_51T_SPD_013_2X100G_TO_200G_400G_REDUCED",
    "SPEED_FLIP_51T_SPD_014_2X100G_TO_400G_200G_REDUCED",
    "SPEED_FLIP_51T_SPD_015_2X200G_TO_200G_400G_REDUCED",
    "SPEED_FLIP_51T_SPD_016_2X200G_TO_400G_200G_REDUCED",
    "SPEED_FLIP_51T_SPD_017_2X400G_TO_800G_REDUCED",
    "SPEED_FLIP_51T_SPD_018_2X200G_TO_800G_REDUCED",
    "SPEED_FLIP_51T_SPD_019_2X100G_TO_800G_REDUCED",
    "SPEED_FLIP_51T_SPD_020_200G_400G_TO_800G_REDUCED",
    "SPEED_FLIP_51T_SPD_021_400G_200G_TO_800G_REDUCED",
]

_REDUCED_TRANSITION_PLAYBOOK_NAMES = [
    "SPEED_FLIP_51T_SPD_010_2X100G_TO_2X200G_REDUCED",
    "SPEED_FLIP_51T_SPD_011_2X100G_TO_2X400G_REDUCED",
    "SPEED_FLIP_51T_SPD_012_2X200G_TO_2X400G_REDUCED",
    "SPEED_FLIP_51T_SPD_013_2X100G_TO_200G_400G_REDUCED",
    "SPEED_FLIP_51T_SPD_014_2X100G_TO_400G_200G_REDUCED",
    "SPEED_FLIP_51T_SPD_015_2X200G_TO_200G_400G_REDUCED",
    "SPEED_FLIP_51T_SPD_016_2X200G_TO_400G_200G_REDUCED",
    "SPEED_FLIP_51T_SPD_017_2X400G_TO_800G_REDUCED",
    "SPEED_FLIP_51T_SPD_018_2X200G_TO_800G_REDUCED",
    "SPEED_FLIP_51T_SPD_019_2X100G_TO_800G_REDUCED",
    "SPEED_FLIP_51T_SPD_020_200G_400G_TO_800G_REDUCED",
    "SPEED_FLIP_51T_SPD_021_400G_200G_TO_800G_REDUCED",
]

# Reduced cases (SPDF_010-016) that wait once for BGP convergence after the
# last flip cycle.
_BGP_WAIT_REDUCED_PLAYBOOK_NAMES = _REDUCED_TRANSITION_PLAYBOOK_NAMES[:7]

# SPDF_037/039/040: 200G -> 100G -> 200G with a cold boot / microserver reboot
# / BMC reboot after each speed change.
_DISRUPTIVE_FLIP_PLAYBOOK_NAMES = [
    "SPEED_FLIP_51T_SPD_037_100G_TO_200G_COLDBOOT",
    "SPEED_FLIP_51T_SPD_039_100G_TO_200G_MICROSERVER_REBOOT",
    "SPEED_FLIP_51T_SPD_040_100G_TO_200G_BMC_REBOOT",
]

# Cases whose trigger takes the IXIA-facing port down (agent crash, cold boot,
# reboot), so they skip the IXIA port fault postcheck.
_NO_IXIA_PORT_STATS_PLAYBOOK_NAMES = _DISRUPTIVE_FLIP_PLAYBOOK_NAMES + [
    "SPEED_FLIP_51T_SPD_004_100G_TO_200G_AGENT_CRASH",
    "SPEED_FLIP_51T_SPD_005_200G_TO_400G_AGENT_CRASH",
    "SPEED_FLIP_51T_SPD_006_100G_TO_400G_AGENT_CRASH",
]

_UTP_PLAYBOOK_NAMES = _DISRUPTIVE_FLIP_PLAYBOOK_NAMES + [
    "SPEED_FLIP_51T_SPD_001_100G_TO_200G_WARMBOOT",
    "SPEED_FLIP_51T_SPD_002_200G_TO_400G_WARMBOOT",
    "SPEED_FLIP_51T_SPD_003_100G_TO_400G_WARMBOOT",
    "SPEED_FLIP_51T_SPD_004_100G_TO_200G_AGENT_CRASH",
    "SPEED_FLIP_51T_SPD_005_200G_TO_400G_AGENT_CRASH",
    "SPEED_FLIP_51T_SPD_006_100G_TO_400G_AGENT_CRASH",
    "SPEED_FLIP_51T_SPD_007_100G_TO_200G_COOP_CRASH_WARMBOOT",
    "SPEED_FLIP_51T_SPD_008_200G_TO_400G_COOP_CRASH_WARMBOOT",
    "SPEED_FLIP_51T_SPD_009_100G_TO_400G_COOP_CRASH_WARMBOOT",
]


def _health_check_params(speed: int) -> dict[str, object]:
    return {
        hostname: {
            "interfaces": [
                {"interface_name": interface, "expected_speed": speed}
                for interface in interfaces
            ]
        }
        for hostname, interfaces in _ENDPOINTS.items()
    }


def _step_params(step: taac_types.Step) -> dict[str, object]:
    params = step.step_params
    if params is None or params.json_params is None:
        return {}
    return json.loads(params.json_params)


def _task_params(task: taac_types.Task) -> dict[str, object]:
    params = task.params
    if params is None or params.json_params is None:
        return {}
    return json.loads(params.json_params)


class ReusableSpeedFlipPlaybookTest(unittest.TestCase):
    def test_builds_bidirectional_sequence_with_scoped_oper_checks(self) -> None:
        factory = getattr(
            playbook_definitions,
            "create_bidirectional_speed_flip_playbook",
            None,
        )
        self.assertIsNotNone(factory)
        if factory is None:
            return

        target_trigger = taac_types.Stage(description="target trigger")
        baseline_trigger = taac_types.Stage(description="baseline trigger")
        playbook = factory(
            name="SPEED_FLIP_TEST",
            endpoints=_ENDPOINTS,
            target_speed_in_gbps=100,
            baseline_health_check_params=_health_check_params(200),
            target_health_check_params=_health_check_params(100),
            patcher_name="change_speed_test_100",
            target_port_cage_count=1,
            target_trigger_stages=[target_trigger],
            baseline_trigger_stages=[baseline_trigger],
            iteration=3,
        )

        self.assertEqual(playbook.name, "SPEED_FLIP_TEST")
        self.assertEqual(playbook.iteration, 3)
        self.assertEqual(len(playbook.stages), 6)
        self.assertEqual(playbook.stages[2], target_trigger)
        self.assertEqual(playbook.stages[5], baseline_trigger)

        register_params = _step_params(playbook.stages[0].steps[0])
        self.assertTrue(register_params["register_patcher"])
        self.assertEqual(register_params["speed_in_gbps"], 100)
        self.assertEqual(register_params["target_port_cage_count"], 1)
        self.assertEqual(register_params["endpoints"], _ENDPOINTS)

        target_oper_steps = playbook.stages[1].steps[:-1]
        self.assertEqual(len(target_oper_steps), 2)
        self.assertEqual(target_oper_steps[0].device_regexes, [_DUT])
        self.assertEqual(target_oper_steps[1].device_regexes, [_PEER])
        self.assertEqual(
            _step_params(target_oper_steps[0])["interfaces"],
            _ENDPOINTS[_DUT],
        )
        self.assertEqual(
            _step_params(target_oper_steps[1])["interfaces"],
            _ENDPOINTS[_PEER],
        )

        unregister_params = _step_params(playbook.stages[3].steps[0])
        self.assertFalse(unregister_params["register_patcher"])
        self.assertEqual(unregister_params["patcher_name"], "change_speed_test_100")

        cleanup_steps = list(playbook.cleanup_steps or [])
        self.assertEqual(len(cleanup_steps), 1)
        self.assertFalse(_step_params(cleanup_steps[0])["register_patcher"])

    def test_test_config_wrapper_preserves_cleanup_steps(self) -> None:
        factory = getattr(
            playbook_definitions,
            "create_bidirectional_speed_flip_playbook",
            None,
        )
        self.assertIsNotNone(factory)
        if factory is None:
            return

        playbook = factory(
            name="SPEED_FLIP_TEST",
            endpoints=_ENDPOINTS,
            target_speed_in_gbps=100,
            baseline_health_check_params=_health_check_params(200),
            target_health_check_params=_health_check_params(100),
            patcher_name="change_speed_test_100",
            target_port_cage_count=1,
        )
        wrapped = playbook_definitions.create_speed_flip_test_config_playbook(
            built_playbook=playbook,
            snapshot_checks=[],
        )

        self.assertEqual(wrapped.cleanup_steps, playbook.cleanup_steps)

    def test_builds_stateful_transition_and_unwinds_patchers_lifo(self) -> None:
        factory = getattr(
            playbook_definitions,
            "create_stateful_bidirectional_speed_flip_playbook",
            None,
        )
        patcher_spec = getattr(playbook_definitions, "SpeedFlipPatcherSpec", None)
        self.assertIsNotNone(factory)
        self.assertIsNotNone(patcher_spec)
        if factory is None or patcher_spec is None:
            return

        initial = patcher_spec(
            name="initial_100",
            endpoints=_ENDPOINTS,
            speed_in_gbps=100,
        )
        target_200 = patcher_spec(
            name="target_200",
            endpoints={_DUT: ["eth1/10/1"], _PEER: ["eth1/3/1"]},
            speed_in_gbps=200,
        )
        target_400 = patcher_spec(
            name="target_400",
            endpoints={_DUT: ["eth1/10/5"], _PEER: ["eth1/3/5"]},
            speed_in_gbps=400,
        )

        playbook = factory(
            name="STATEFUL_SPEED_FLIP",
            initial_patchers=[initial],
            target_patchers=[target_200, target_400],
            initial_health_check_params=_health_check_params(100),
            target_health_check_params={
                _DUT: {
                    "interfaces": [
                        {"interface_name": "eth1/10/1", "expected_speed": 200},
                        {"interface_name": "eth1/10/5", "expected_speed": 400},
                    ]
                },
                _PEER: {
                    "interfaces": [
                        {"interface_name": "eth1/3/1", "expected_speed": 200},
                        {"interface_name": "eth1/3/5", "expected_speed": 400},
                    ]
                },
            },
            target_port_cage_count=1,
            iteration=1,
        )

        patcher_operations = [
            (
                t.cast(str, params["patcher_name"]),
                t.cast(bool, params["register_patcher"]),
            )
            for stage in playbook.stages
            for step in stage.steps
            if "register_patcher" in (params := _step_params(step))
        ]
        self.assertEqual(
            patcher_operations,
            [
                ("initial_100", True),
                ("target_200", True),
                ("target_400", True),
                ("target_400", False),
                ("target_200", False),
                ("initial_100", False),
            ],
        )
        self.assertEqual(playbook.iteration, 1)
        self.assertEqual(
            [
                t.cast(str, _step_params(step)["patcher_name"])
                for step in playbook.cleanup_steps or []
                if "patcher_name" in _step_params(step)
            ],
            ["target_400", "target_200", "initial_100"],
        )


class SpeedFlip51TTestConfigTest(unittest.TestCase):
    def setUp(self) -> None:
        self.test_config = (
            speed_flip_test_configs.SPEED_FLIP_51T_SINGLE_CAGE_TWO_PORT_TEST_CONFIG
        )

    def test_exposes_independent_supported_cases_for_the_ko3_pair(self) -> None:
        test_config = getattr(
            speed_flip_test_configs,
            "SPEED_FLIP_51T_SINGLE_CAGE_TWO_PORT_TEST_CONFIG",
            None,
        )
        self.assertIsNotNone(test_config)
        if test_config is None:
            return

        self.assertEqual(
            test_config.name,
            "SPEED_FLIP_51T_SINGLE_CAGE_TWO_PORT_TEST_CONFIG",
        )
        self.assertEqual(
            [endpoint.name for endpoint in test_config.endpoints],
            [_DUT, _PEER],
        )
        self.assertEqual(
            [playbook.name for playbook in test_config.playbooks],
            [
                "SPEED_FLIP_51T_SPD_001_100G_TO_200G_WARMBOOT",
                "SPEED_FLIP_51T_SPD_002_200G_TO_400G_WARMBOOT",
                "SPEED_FLIP_51T_SPD_004_100G_TO_200G_AGENT_CRASH",
                "SPEED_FLIP_51T_SPD_005_200G_TO_400G_AGENT_CRASH",
                "SPEED_FLIP_51T_SPD_007_100G_TO_200G_COOP_CRASH_WARMBOOT",
                "SPEED_FLIP_51T_SPD_008_200G_TO_400G_COOP_CRASH_WARMBOOT",
                "SPEED_FLIP_51T_SPD_003_100G_TO_400G_WARMBOOT",
                "SPEED_FLIP_51T_SPD_006_100G_TO_400G_AGENT_CRASH",
                "SPEED_FLIP_51T_SPD_009_100G_TO_400G_COOP_CRASH_WARMBOOT",
            ]
            + _REDUCED_TRANSITION_PLAYBOOK_NAMES
            + _DISRUPTIVE_FLIP_PLAYBOOK_NAMES,
        )

        # Inside ONE test case, SPDF_001/002 repeat their 4-stage flip cycle 3x,
        # SPDF_004/005 their 6-stage (flip + agent crash) cycle 3x and
        # SPDF_007/008 their 6-stage (flip + Coop crash) cycle 3x.
        self.assertEqual(
            [playbook.iteration for playbook in test_config.playbooks[:6]],
            [1] * 6,
        )
        self.assertEqual(
            [len(playbook.stages) for playbook in test_config.playbooks[:6]],
            [12, 12, 18, 18, 18, 18],
        )
        for playbook in test_config.playbooks[:6]:
            self.assertEqual(len(playbook.cleanup_steps or []), 1)
            register_params = _step_params(playbook.stages[0].steps[0])
            self.assertEqual(register_params["endpoints"], _ENDPOINTS)
            self.assertEqual(register_params["target_port_cage_count"], 1)

        for playbook in test_config.playbooks:
            for stage in playbook.stages:
                for step in stage.steps:
                    params = _step_params(step)
                    if "register_patcher" in params:
                        self.assertEqual(params["target_port_cage_count"], 1)

    def test_spd_003_flips_100g_to_400g_and_back(self) -> None:
        playbook = {p.name: p for p in self.test_config.playbooks}[
            "SPEED_FLIP_51T_SPD_003_100G_TO_400G_WARMBOOT"
        ]
        operations = [
            (params["speed_in_gbps"], params["register_patcher"])
            for stage in playbook.stages
            for step in stage.steps
            if "register_patcher" in (params := _step_params(step))
        ]
        self.assertEqual(
            operations, [(100, True), (400, True), (400, False), (100, False)] * 3
        )
        self.assertEqual(playbook.iteration, 1)

    def test_bgp_convergence_is_awaited_once_after_the_last_cycle(
        self,
    ) -> None:
        playbooks_by_name = {p.name: p for p in self.test_config.playbooks}
        for name in (
            [
                "SPEED_FLIP_51T_SPD_003_100G_TO_400G_WARMBOOT",
                "SPEED_FLIP_51T_SPD_006_100G_TO_400G_AGENT_CRASH",
                "SPEED_FLIP_51T_SPD_009_100G_TO_400G_COOP_CRASH_WARMBOOT",
            ]
            + _BGP_WAIT_REDUCED_PLAYBOOK_NAMES
            + _DISRUPTIVE_FLIP_PLAYBOOK_NAMES
        ):
            playbook = playbooks_by_name[name]
            # Last stage (after the last cycle): wait for bgpd on both devices.
            last_steps = playbook.stages[-1].steps
            self.assertEqual(len(last_steps), 1, name)
            self.assertEqual(
                last_steps[0].name, taac_types.StepName.RUN_TASK_STEP, name
            )
            task_json = last_steps[0].input_json or ""
            self.assertIn("wait_for_bgp_convergence", task_json, name)
            self.assertIn(_DUT, task_json, name)
            self.assertIn(_PEER, task_json, name)
            # The wait runs once, not per cycle.
            wait_stages = [
                stage
                for stage in playbook.stages
                if "wait_for_bgp_convergence" in str(stage)
            ]
            self.assertEqual(len(wait_stages), 1, name)

    def _patcher_ops_and_crash_count(
        self, name: str
    ) -> tuple[list[tuple[int, bool]], int]:
        playbook = {p.name: p for p in self.test_config.playbooks}[name]
        steps = [step for stage in playbook.stages for step in stage.steps]
        operations = [
            (
                t.cast(int, params["speed_in_gbps"]),
                t.cast(bool, params["register_patcher"]),
            )
            for step in steps
            if "register_patcher" in (params := _step_params(step))
        ]
        crash_step = taac_types.StepName.SERVICE_INTERRUPTION_STEP
        crashes = sum(step.name == crash_step for step in steps)
        return operations, crashes

    def test_spd_004_005_flip_and_crash_the_agent_each_cycle(self) -> None:
        for name, speed in (
            ("SPEED_FLIP_51T_SPD_004_100G_TO_200G_AGENT_CRASH", 100),
            ("SPEED_FLIP_51T_SPD_005_200G_TO_400G_AGENT_CRASH", 400),
        ):
            operations, crashes = self._patcher_ops_and_crash_count(name)
            self.assertEqual(operations, [(speed, True), (speed, False)] * 3)
            # Agent crash after each flip and each revert.
            self.assertEqual(crashes, 2 * 3)

    def test_spd_006_flips_100g_to_400g_with_agent_crashes(self) -> None:
        operations, crashes = self._patcher_ops_and_crash_count(
            "SPEED_FLIP_51T_SPD_006_100G_TO_400G_AGENT_CRASH"
        )
        self.assertEqual(
            operations, [(100, True), (400, True), (400, False), (100, False)] * 3
        )
        # Each cycle: agent crash at 400G and again back at 100G.
        self.assertEqual(crashes, 2 * 3)

    def test_spd_007_008_flip_crash_coop_and_warmboot_each_cycle(self) -> None:
        for name, speed in (
            ("SPEED_FLIP_51T_SPD_007_100G_TO_200G_COOP_CRASH_WARMBOOT", 100),
            ("SPEED_FLIP_51T_SPD_008_200G_TO_400G_COOP_CRASH_WARMBOOT", 400),
        ):
            operations, interruptions = self._patcher_ops_and_crash_count(name)
            self.assertEqual(operations, [(speed, True), (speed, False)] * 3)
            # Coop crash + agent warmboot after each flip and each revert.
            self.assertEqual(interruptions, 2 * 2 * 3)

    def test_spd_009_flips_100g_to_400g_with_coop_crash_warmboots(self) -> None:
        operations, interruptions = self._patcher_ops_and_crash_count(
            "SPEED_FLIP_51T_SPD_009_100G_TO_400G_COOP_CRASH_WARMBOOT"
        )
        self.assertEqual(
            operations, [(100, True), (400, True), (400, False), (100, False)] * 3
        )
        # Coop crash + agent warmboot at 400G and again back at 100G.
        self.assertEqual(interruptions, 2 * 2 * 3)

    def test_spd_037_flips_100g_and_cold_boots_the_agent_each_change(self) -> None:
        playbook = {p.name: p for p in self.test_config.playbooks}[
            "SPEED_FLIP_51T_SPD_037_100G_TO_200G_COLDBOOT"
        ]
        steps = [step for stage in playbook.stages for step in stage.steps]
        operations, interruptions = self._patcher_ops_and_crash_count(playbook.name)
        # Three cycles (_SPEED_FLIP_51T_COLDBOOT_CYCLES): flip to 100G, revert.
        self.assertEqual(operations, [(100, True), (100, False)] * 3)
        # Agent cold boot after each flip and each revert.
        self.assertEqual(interruptions, 2 * 3)
        cold_boots = [
            step
            for step in steps
            if step.name == taac_types.StepName.SERVICE_INTERRUPTION_STEP
        ]
        for step in cold_boots:
            self.assertIn("cold_boot", str(step))

    def test_spd_039_040_flip_100g_and_reboot_and_undrain_each_change(
        self,
    ) -> None:
        playbooks_by_name = {p.name: p for p in self.test_config.playbooks}
        for name, trigger in (
            (
                "SPEED_FLIP_51T_SPD_039_100G_TO_200G_MICROSERVER_REBOOT",
                taac_types.SystemRebootTrigger.BMC_MICROSERVER_ONLY_RESET,
            ),
            (
                "SPEED_FLIP_51T_SPD_040_100G_TO_200G_BMC_REBOOT",
                taac_types.SystemRebootTrigger.BMC_POWER_RESET,
            ),
        ):
            steps = [
                step for stage in playbooks_by_name[name].stages for step in stage.steps
            ]
            operations, _ = self._patcher_ops_and_crash_count(name)
            # One cycle (_SPEED_FLIP_51T_REBOOT_CYCLES): flip to 100G, revert.
            self.assertEqual(operations, [(100, True), (100, False)], name)
            reboots = [
                step
                for step in steps
                if step.name == taac_types.StepName.SYSTEM_REBOOT_STEP
            ]
            # One reboot after the flip and one after the revert.
            self.assertEqual(len(reboots), 2, name)
            for step in reboots:
                self.assertEqual(
                    json.loads(step.input_json or "{}")["trigger"], int(trigger), name
                )
            # Each reboot leaves the device drained, so each is undrained.
            undrains = [
                step
                for step in steps
                if step.name == taac_types.StepName.DRAIN_UNDRAIN_STEP
            ]
            self.assertEqual(len(undrains), 2, name)
            # Undrain on-box: the NDS path is rejected by the drainer service.
            for step in undrains:
                self.assertEqual(
                    json.loads(step.input_json or "{}")["drain_handler"],
                    int(taac_types.DrainHandler.LOCAL_DRAINER),
                    name,
                )
            # The agent must be up before the on-box undrain (it needs
            # /dev/shm/fboss), so every reboot is followed by agent
            # convergence and then the undrain.
            step_names = [step.name for step in steps]
            for index, step_name in enumerate(step_names):
                if step_name == taac_types.StepName.SYSTEM_REBOOT_STEP:
                    self.assertEqual(
                        step_names[index + 1 : index + 3],
                        [
                            taac_types.StepName.SERVICE_CONVERGENCE_STEP,
                            taac_types.StepName.DRAIN_UNDRAIN_STEP,
                        ],
                        name,
                    )
                    self.assertEqual(
                        json.loads(steps[index + 1].input_json or "{}")["timeout"],
                        900,
                        name,
                    )

    def test_disruptive_cases_skip_ixia_port_fault_postcheck(self) -> None:
        # An agent crash, cold boot or reboot takes the IXIA-facing port down,
        # so IXIA always records faults; traffic is still judged by packet loss.
        playbooks_by_name = {p.name: p for p in self.test_config.playbooks}
        for name in _NO_IXIA_PORT_STATS_PLAYBOOK_NAMES:
            postcheck_names = {
                check.name for check in playbooks_by_name[name].postchecks or []
            }
            self.assertNotIn(
                hc_types.CheckName.IXIA_PORT_STATS_CHECK, postcheck_names, name
            )
            self.assertIn(
                hc_types.CheckName.IXIA_PACKET_LOSS_CHECK, postcheck_names, name
            )
        # Non-disruptive flips keep the IXIA port fault check.
        for name in [
            "SPEED_FLIP_51T_SPD_001_100G_TO_200G_WARMBOOT",
            "SPEED_FLIP_51T_SPD_003_100G_TO_400G_WARMBOOT",
        ]:
            self.assertIn(
                hc_types.CheckName.IXIA_PORT_STATS_CHECK,
                {check.name for check in playbooks_by_name[name].postchecks or []},
                name,
            )

    def test_utp_cases_check_traffic_loss_once_after_the_last_cycle(self) -> None:
        playbooks_by_name = {p.name: p for p in self.test_config.playbooks}
        for name in _UTP_PLAYBOOK_NAMES:
            playbook = playbooks_by_name[name]
            precheck_names = {check.name for check in playbook.prechecks or []}
            postcheck_names = {check.name for check in playbook.postchecks or []}
            # Traffic is only started up front; flips never judge traffic.
            self.assertEqual(playbook.traffic_items_to_start, [_TRAFFIC_ITEM])
            self.assertNotIn(hc_types.CheckName.IXIA_PACKET_LOSS_CHECK, precheck_names)
            self.assertIn(hc_types.CheckName.PORT_STATE_CHECK, precheck_names)
            # Loss is judged once, by the postchecks after the last cycle.
            self.assertIn(hc_types.CheckName.IXIA_PACKET_LOSS_CHECK, postcheck_names)
            for stage in playbook.stages:
                for step in stage.steps:
                    self.assertNotIn("IXIA_PACKET_LOSS_CHECK", str(step))

    def test_reduced_transition_cases_use_one_iteration(self) -> None:
        playbooks_by_name = {
            playbook.name: playbook for playbook in self.test_config.playbooks
        }

        for name in _REDUCED_TRANSITION_PLAYBOOK_NAMES:
            self.assertEqual(playbooks_by_name[name].iteration, 1)

    def test_reduced_cases_wait_for_the_native_state_before_postchecks(self) -> None:
        playbooks_by_name = {
            playbook.name: playbook for playbook in self.test_config.playbooks
        }

        for name in _REDUCED_TRANSITION_PLAYBOOK_NAMES:
            stages = playbooks_by_name[name].stages
            # Cases with the BGP wait end with it; the native-state check is
            # the stage right before it.
            last_stage = (
                stages[-2] if name in _BGP_WAIT_REDUCED_PLAYBOOK_NAMES else stages[-1]
            )
            self.assertEqual(
                [step.name for step in last_stage.steps],
                [
                    taac_types.StepName.VERIFY_PORT_OPERATIONAL_STATE,
                    taac_types.StepName.VERIFY_PORT_OPERATIONAL_STATE,
                    taac_types.StepName.VALIDATION_STEP,
                ],
            )

    def test_reduced_cases_encode_every_requested_speed_transition(self) -> None:
        playbooks_by_name = {
            playbook.name: playbook for playbook in self.test_config.playbooks
        }

        def speed_operations(name: str) -> list[tuple[int, bool]]:
            return [
                (
                    t.cast(int, params["speed_in_gbps"]),
                    t.cast(bool, params["register_patcher"]),
                )
                for stage in playbooks_by_name[name].stages
                for step in stage.steps
                if "register_patcher" in (params := _step_params(step))
            ]

        expected_operations = [
            [(100, True), (200, True), (200, False), (100, False)],
            [(100, True), (400, True), (400, False), (100, False)],
            [(200, True), (400, True), (400, False), (200, False)],
            [
                (100, True),
                (200, True),
                (400, True),
                (400, False),
                (200, False),
                (100, False),
            ],
            [
                (100, True),
                (200, True),
                (400, True),
                (400, False),
                (200, False),
                (100, False),
            ],
            [
                (200, True),
                (200, True),
                (400, True),
                (400, False),
                (200, False),
                (200, False),
            ],
            [
                (200, True),
                (400, True),
                (200, True),
                (200, False),
                (400, False),
                (200, False),
            ],
        ]
        for name, expected in zip(
            _REDUCED_TRANSITION_PLAYBOOK_NAMES[:7], expected_operations
        ):
            # SPDF_010-016 repeat the flip cycle 3 times in one test case.
            self.assertEqual(speed_operations(name), expected * 3)

    def test_spd_017_through_021_cover_subsumable_up_and_down_sequentially(
        self,
    ) -> None:
        playbooks_by_name = {
            playbook.name: playbook for playbook in self.test_config.playbooks
        }

        for name in _REDUCED_TRANSITION_PLAYBOOK_NAMES[7:]:
            playbook = playbooks_by_name[name]
            flap_operations = [
                (
                    t.cast(bool, params["enable"]),
                    t.cast(str, params["device_name"]),
                    tuple(t.cast(list[str], params["interfaces"])),
                )
                for stage in playbook.stages
                for step in stage.steps
                if step.name == taac_types.StepName.INTERFACE_FLAP_STEP
                for params in [_step_params(step)]
            ]
            self.assertIn((True, _DUT, ("eth1/10/5",)), flap_operations)
            self.assertIn((True, _PEER, ("eth1/3/5",)), flap_operations)
            self.assertIn((False, _DUT, ("eth1/10/5",)), flap_operations)
            self.assertIn((False, _PEER, ("eth1/3/5",)), flap_operations)

            speed_operations = [
                (
                    t.cast(int, params["speed_in_gbps"]),
                    t.cast(bool, params["register_patcher"]),
                )
                for stage in playbook.stages
                for step in stage.steps
                if "register_patcher" in (params := _step_params(step))
            ]
            self.assertEqual(sum(speed == 800 for speed, _ in speed_operations), 4)

    def test_800g_cleanup_unregisters_each_patcher_once(self) -> None:
        playbooks_by_name = {
            playbook.name: playbook for playbook in self.test_config.playbooks
        }

        for name in _REDUCED_TRANSITION_PLAYBOOK_NAMES[7:]:
            cleanup_patcher_names = [
                t.cast(str, params["patcher_name"])
                for step in playbooks_by_name[name].cleanup_steps or []
                if "patcher_name" in (params := _step_params(step))
            ]
            self.assertEqual(
                cleanup_patcher_names,
                list(dict.fromkeys(cleanup_patcher_names)),
            )

    def test_100g_to_mixed_cases_transition_through_2x200g(self) -> None:
        playbooks_by_name = {
            playbook.name: playbook for playbook in self.test_config.playbooks
        }

        for name in _REDUCED_TRANSITION_PLAYBOOK_NAMES[3:5]:
            registered_200g = [
                params
                for stage in playbooks_by_name[name].stages
                for step in stage.steps
                if (params := _step_params(step)).get("register_patcher") is True
                and params.get("speed_in_gbps") == 200
            ]
            # Once per flip cycle (3 cycles).
            self.assertEqual(len(registered_200g), 3)
            for params in registered_200g:
                self.assertEqual(params["endpoints"], _ENDPOINTS)

    def test_replaces_the_old_bundled_ko3_config(self) -> None:
        names = [
            config.name for config in speed_flip_test_configs.SPEED_FLIP_TEST_CONFIGS
        ]

        self.assertIn("SPEED_FLIP_51T_SINGLE_CAGE_TWO_PORT_TEST_CONFIG", names)
        self.assertNotIn("SPEED_FLIP_51T_KO3_SSW_FSW_TEST_PORTS_UP", names)

    def test_spd_002_flips_200g_to_400g_and_back(self) -> None:
        playbook = {p.name: p for p in self.test_config.playbooks}[
            "SPEED_FLIP_51T_SPD_002_200G_TO_400G_WARMBOOT"
        ]
        register_params = _step_params(playbook.stages[0].steps[0])
        self.assertTrue(register_params["register_patcher"])
        self.assertEqual(register_params["speed_in_gbps"], 400)
        self.assertEqual(
            register_params["patcher_name"],
            "change_speed_test_400_speed_flip_51t_spd_002_200g_to_400g_warmboot",
        )
        self.assertRegex(str(playbook.stages[1]), r"expected_speed\W+400")

        unregister_params = _step_params(playbook.stages[2].steps[0])
        self.assertFalse(unregister_params["register_patcher"])
        self.assertEqual(
            unregister_params["patcher_name"], register_params["patcher_name"]
        )
        self.assertRegex(str(playbook.stages[3]), r"expected_speed\W+200")

    def test_configures_two_ixia_endpoints_and_custom_imix_traffic(self) -> None:
        endpoint_ixia_ports = {
            endpoint.name: list(endpoint.ixia_ports or [])
            for endpoint in self.test_config.endpoints
        }
        self.assertEqual(
            endpoint_ixia_ports,
            {
                _DUT: [_DUT_IXIA_PORT],
                _PEER: [_PEER_IXIA_PORT],
            },
        )

        port_configs = list(self.test_config.basic_port_configs or [])
        self.assertEqual(
            [port_config.endpoint for port_config in port_configs],
            [f"{_DUT}:{_DUT_IXIA_PORT}", f"{_PEER}:{_PEER_IXIA_PORT}"],
        )
        for port_config in port_configs:
            device_groups = list(port_config.device_group_configs or [])
            self.assertEqual(len(device_groups), 1)
            self.assertEqual(device_groups[0].multiplier, 1)
            self.assertIsNotNone(device_groups[0].v6_bgp_config)

        traffic_items = list(self.test_config.basic_traffic_item_configs or [])
        self.assertEqual(len(traffic_items), 1)
        traffic_item = traffic_items[0]
        self.assertEqual(traffic_item.name, _TRAFFIC_ITEM)
        self.assertEqual(
            traffic_item.line_rate_type,
            ixia_types.RateType.PERCENT_LINE_RATE,
        )
        self.assertEqual(traffic_item.line_rate, 50)
        self.assertTrue(traffic_item.bidirectional)
        self.assertEqual(traffic_item.traffic_type, ixia_types.TrafficType.IPV6)
        self.assertEqual(
            traffic_item.src_dest_mesh,
            ixia_types.SrcDestMeshType.ONE_TO_ONE,
        )
        self.assertIsNotNone(traffic_item.frame_size_settings)
        self.assertEqual(
            traffic_item.frame_size_settings.type,
            ixia_types.FrameSizeType.CUSTOM_IMIX,
        )
        self.assertEqual(
            [endpoint.name for endpoint in traffic_item.src_endpoints],
            [f"{_DUT}:{_DUT_IXIA_PORT}"],
        )
        self.assertEqual(
            [endpoint.name for endpoint in traffic_item.dest_endpoints],
            [f"{_PEER}:{_PEER_IXIA_PORT}"],
        )

    def test_every_playbook_runs_traffic_and_recovery_checks(self) -> None:
        expected_prechecks = {
            hc_types.CheckName.DRAIN_STATE_CHECK,
            hc_types.CheckName.SYSTEMCTL_ACTIVE_STATE_CHECK,
            hc_types.CheckName.BGP_SESSION_ESTABLISH_CHECK,
            hc_types.CheckName.LLDP_CHECK,
            hc_types.CheckName.PORT_STATE_CHECK,
            hc_types.CheckName.IXIA_PACKET_LOSS_CHECK,
            hc_types.CheckName.IXIA_PORT_STATS_CHECK,
        }
        expected_postchecks = {
            hc_types.CheckName.BGP_SESSION_ESTABLISH_CHECK,
            hc_types.CheckName.LLDP_CHECK,
            hc_types.CheckName.PORT_STATE_CHECK,
            hc_types.CheckName.IXIA_PACKET_LOSS_CHECK,
            hc_types.CheckName.IXIA_PORT_STATS_CHECK,
        }
        expected_snapshots = {
            hc_types.CheckName.PORT_SPEED_SNAPSHOT_CHECK,
            hc_types.CheckName.CORE_DUMPS_CHECK,
        }

        for playbook in self.test_config.playbooks:
            expected = (
                expected_prechecks - {hc_types.CheckName.IXIA_PACKET_LOSS_CHECK}
                if playbook.name
                in _UTP_PLAYBOOK_NAMES + _BGP_WAIT_REDUCED_PLAYBOOK_NAMES
                else expected_prechecks
            )
            self.assertEqual(playbook.traffic_items_to_start, [_TRAFFIC_ITEM])
            self.assertNotIn(
                hc_types.CheckName.IXIA_TRAFFIC_RATE_CHECK,
                {check.name for check in playbook.prechecks or []},
            )
            self.assertNotIn(
                hc_types.CheckName.IXIA_TRAFFIC_RATE_CHECK,
                {check.name for check in playbook.postchecks or []},
            )
            self.assertTrue(
                expected.issubset({check.name for check in playbook.prechecks or []})
            )
            expected_post = (
                expected_postchecks - {hc_types.CheckName.IXIA_PORT_STATS_CHECK}
                if playbook.name in _NO_IXIA_PORT_STATS_PLAYBOOK_NAMES
                else expected_postchecks
            )
            self.assertTrue(
                expected_post.issubset(
                    {check.name for check in playbook.postchecks or []}
                )
            )
            self.assertTrue(
                expected_snapshots.issubset(
                    {check.name for check in playbook.snapshot_checks or []}
                )
            )
            self.assertNotIn(
                hc_types.CheckName.BGP_PEER_ROUTE_CHECK,
                {check.name for check in playbook.snapshot_checks or []},
            )

    def test_bgp_checks_are_scoped_to_the_two_ixia_peers(self) -> None:
        # IXIA peers plus the cage-link peers seen from each end.
        expected_peers = [
            "2401:db00:e50d:11:9::11",
            "2401:db00:e50d:11:8::11",
            "2401:db00:e719:2:1000::d",
            "2401:db00:e719:2:1000::2d",
            "2401:db00:e719:2:1000::c",
            "2401:db00:e719:2:1000::2c",
        ]

        for playbook in self.test_config.playbooks:
            bgp_checks = [
                check
                for check in list(playbook.prechecks or [])
                + list(playbook.postchecks or [])
                if check.name == hc_types.CheckName.BGP_SESSION_ESTABLISH_CHECK
            ]
            self.assertEqual(len(bgp_checks), 2)
            for check in bgp_checks:
                self.assertIsNotNone(check.check_params)
                params = t.cast(taac_types.Params, check.check_params)
                self.assertIsNotNone(params.json_params)
                self.assertEqual(
                    json.loads(t.cast(str, params.json_params))[
                        "ignore_all_prefixes_except"
                    ],
                    expected_peers,
                )

    def test_configures_and_cleans_device_side_bgp_peers(self) -> None:
        setup_tasks = list(self.test_config.setup_tasks or [])
        self.assertEqual(
            [task.task_name for task in setup_tasks],
            [
                "configure_parallel_bgp_peers",
                "configure_parallel_bgp_peers",
                "coop_apply_patchers",
                "wait_for_agent_convergence",
                "wait_for_bgp_convergence",
            ],
        )
        peer_task_params = [_task_params(task) for task in setup_tasks[:2]]
        self.assertEqual(
            [params["hostname"] for params in peer_task_params],
            [_DUT, _PEER],
        )
        self.assertEqual(
            [
                next(iter(json.loads(t.cast(str, params["config_json"]))))
                for params in peer_task_params
            ],
            [_DUT_IXIA_PORT, _PEER_IXIA_PORT],
        )
        peer_configs = [
            next(iter(json.loads(t.cast(str, params["config_json"])).values()))[0]
            for params in peer_task_params
        ]
        self.assertEqual(
            [config["peer_group_name"] for config in peer_configs],
            ["PEERGROUP_SSW_FSW_V6", "PEERGROUP_FSW_RSW_V6"],
        )
        self.assertEqual(
            [config["remote_as_4_byte"] for config in peer_configs],
            [7001, 7001],
        )

        teardown_tasks = list(self.test_config.teardown_tasks or [])
        self.assertEqual(
            [task.task_name for task in teardown_tasks],
            ["coop_unregister_patchers"],
        )
        cleanup_params = _task_params(teardown_tasks[0])
        self.assertEqual(cleanup_params["hostnames"], [_DUT, _PEER])
        self.assertEqual(
            cleanup_params["config_names"],
            ["agent", "bgpcpp", "bgpcpp_softdrain"],
        )
        self.assertEqual(cleanup_params.get("regex"), "^speed_flip_51t_")


class SubsumeChurnRestoreTest(unittest.TestCase):
    def setUp(self) -> None:
        circuits = [
            speed_flip_test_configs.Circuit(
                "dut", f"eth1/{cage}/{sub}", "peer", f"eth1/{cage}/{sub}"
            )
            for cage in (1, 2, 3)
            for sub in (1, 5)
        ]
        self.playbook = speed_flip_test_configs.build_speed_flip_subsume_churn_playbook(
            "churn_playbook", circuits
        )

    def test_the_last_stage_removes_patcher_1_and_brings_f_up(self) -> None:
        unregister, admin, validation = self.playbook.stages[-1].steps
        params = json.loads(unregister.step_params.json_params)
        self.assertEqual("churn_patcher_1", params["patcher_name"])
        self.assertFalse(params["register_patcher"])
        admin_params = json.loads(admin.step_params.json_params)
        self.assertEqual(["eth1/3/5"], admin_params["interfaces"])
        self.assertTrue(admin_params["is_enable"])
        check = json.loads(validation.input_json)["point_in_time_checks"][0]
        speeds = json.loads(check["check_params"]["json_params"])
        expected = [
            i["expected_speed"] for d in speeds.values() for i in d["interfaces"]
        ]
        self.assertEqual([400] * 12, expected)

    def test_zero_churn_iterations_is_rejected(self) -> None:
        circuits = [
            speed_flip_test_configs.Circuit(
                "dut", f"eth1/{cage}/{sub}", "peer", f"eth1/{cage}/{sub}"
            )
            for cage in (1, 2, 3)
            for sub in (1, 5)
        ]
        with self.assertRaisesRegex(ValueError, "churn_iterations >= 1"):
            speed_flip_test_configs.build_speed_flip_subsume_churn_playbook(
                "churn_playbook", circuits, churn_iterations=0
            )

    def test_no_patcher_stays_registered_at_the_end(self) -> None:
        registered = set()
        for stage in self.playbook.stages:
            for step in stage.steps:
                if step.name != taac_types.StepName.REGISTER_SPEED_FLIP_PATCHER:
                    continue
                params = json.loads(step.step_params.json_params)
                if params["register_patcher"]:
                    registered.add(params["patcher_name"])
                else:
                    registered.discard(params["patcher_name"])
        self.assertEqual(set(), registered)
