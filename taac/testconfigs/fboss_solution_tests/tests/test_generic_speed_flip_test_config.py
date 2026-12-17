# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

import json
import typing as t
import unittest

from taac.testconfigs.fboss_solution_tests.generic_speed_flip_test_config import (
    build_generic_speed_flip_test_config,
    is_port_speed_validation,
    SpeedFlipBed,
)
from taac.utils.json_thrift_utils import json_to_thrift
from taac.health_check.health_check import types as hc_types
from taac.test_as_a_config import types as taac_types


_CASE_SUFFIXES = [
    "SPD_001_100G_TO_200G_WARMBOOT",
    "SPD_002_200G_TO_400G_WARMBOOT",
    "SPD_003_100G_TO_400G_WARMBOOT",
    "SPD_004_100G_TO_200G_AGENT_CRASH",
    "SPD_005_200G_TO_400G_AGENT_CRASH",
    "SPD_006_100G_TO_400G_AGENT_CRASH",
    "SPD_007_100G_TO_200G_COOP_CRASH_WARMBOOT",
    "SPD_008_200G_TO_400G_COOP_CRASH_WARMBOOT",
    "SPD_009_100G_TO_400G_COOP_CRASH_WARMBOOT",
    "SPD_010_2X100G_TO_2X200G_REDUCED",
    "SPD_011_2X100G_TO_2X400G_REDUCED",
    "SPD_012_2X200G_TO_2X400G_REDUCED",
    "SPD_013_2X100G_TO_200G_400G_REDUCED",
    "SPD_014_2X100G_TO_400G_200G_REDUCED",
    "SPD_015_2X200G_TO_200G_400G_REDUCED",
    "SPD_016_2X200G_TO_400G_200G_REDUCED",
    "SPD_037_100G_TO_200G_COLDBOOT",
    "SPD_039_100G_TO_200G_MICROSERVER_REBOOT",
    "SPD_040_100G_TO_200G_BMC_REBOOT",
]

_IXIA_AND_BGP_CHECKS = {
    hc_types.CheckName.IXIA_PACKET_LOSS_CHECK,
    hc_types.CheckName.IXIA_PORT_STATS_CHECK,
    hc_types.CheckName.BGP_SESSION_ESTABLISH_CHECK,
}

_ALL_PORTS = {
    "dut.test": ["eth1/10/1", "eth1/10/5"],
    "peer.test": ["eth1/3/5", "eth1/4/1"],
}


def _bed(**overrides: t.Any) -> SpeedFlipBed:
    # Peer cabled on different subports than the DUT, to prove speeds follow
    # the link, not the subport number.
    kwargs: dict[str, t.Any] = {
        "name": "TEST_BED",
        "dut": "dut.test",
        "peer": "peer.test",
        "dut_ports": ("eth1/10/1", "eth1/10/5"),
        "peer_ports": ("eth1/3/5", "eth1/4/1"),
        "baseline_speed_gbps": 200,
    }
    kwargs.update(overrides)
    return SpeedFlipBed(**kwargs)


# An 800G-capable bed: both links are the /1 and /5 of one cage, plus three
# cages for SPDF_041 (links A-F).
_CHURN_DUT = tuple(f"eth1/{c}/{s}" for c in (10, 11, 12) for s in (1, 5))
_CHURN_PEER = tuple(f"eth1/{c}/{s}" for c in (3, 4, 5) for s in (1, 5))


def _bed_800(**overrides: t.Any) -> SpeedFlipBed:
    kwargs: dict[str, t.Any] = {
        "dut_ports": ("eth1/10/1", "eth1/10/5"),
        "peer_ports": ("eth1/3/1", "eth1/3/5"),
        "baseline_speed_gbps": 400,
        "supported_speeds_gbps": frozenset({100, 200, 400, 800}),
        "churn_dut_ports": _CHURN_DUT,
        "churn_peer_ports": _CHURN_PEER,
    }
    kwargs.update(overrides)
    return _bed(**kwargs)


def _default_speeds(bed: SpeedFlipBed) -> dict[str, int]:
    """Every bed port at the bed's default speed."""
    return {
        f"{host}:{port}": bed.baseline_speed_gbps
        for endpoints in (bed.endpoints, bed.churn_endpoints)
        for host, ports in endpoints.items()
        for port in ports
    }


def _json(params: t.Any) -> dict[str, t.Any]:
    if params is None or params.json_params is None:
        return {}
    return json.loads(params.json_params)


def _registrations(playbook: taac_types.Playbook) -> list[dict[str, t.Any]]:
    """Params of every speed-patcher registration, in stage order."""
    return [
        params
        for stage in playbook.stages
        for step in stage.steps
        if (params := _json(step.step_params)).get("register_patcher") is True
    ]


def _find_expected_speeds(node: t.Any, found: list[dict[str, int]]) -> None:
    if isinstance(node, dict):
        if (
            isinstance(node.get("json_params"), str)
            and "expected_speed" in (node["json_params"])
        ):
            params = json.loads(node["json_params"])
            found.append(
                {
                    f"{host}:{intf['interface_name']}": intf["expected_speed"]
                    for host, device in params.items()
                    for intf in device["interfaces"]
                }
            )
        for value in node.values():
            _find_expected_speeds(value, found)
    elif isinstance(node, list):
        for value in node:
            _find_expected_speeds(value, found)


def _speed_validations(playbook: taac_types.Playbook) -> list[dict[str, int]]:
    """Expected per-port speeds of every speed validation, in stage order."""
    found: list[dict[str, int]] = []
    for stage in playbook.stages:
        for step in stage.steps:
            if step.input_json:
                _find_expected_speeds(json.loads(step.input_json), found)
    return found


def _uniform(speed: int) -> dict[str, int]:
    return {
        f"{host}:{port}": speed for host, ports in _ALL_PORTS.items() for port in ports
    }


def _playbook(config: taac_types.TestConfig, suffix: str) -> taac_types.Playbook:
    for playbook in config.playbooks:
        if playbook.name.endswith(suffix):
            return playbook
    raise AssertionError(f"No playbook ending in {suffix}")


class GenericSpeedFlipTestConfigTest(unittest.TestCase):
    def test_19_cases_in_order_with_bed_name(self) -> None:
        for baseline in (200, 400):
            with self.subTest(baseline=baseline):
                config = build_generic_speed_flip_test_config(
                    _bed(baseline_speed_gbps=baseline)
                )
                self.assertEqual(config.name, "TEST_BED_SPEED_FLIP_TEST_CONFIG")
                self.assertEqual(
                    [playbook.name for playbook in config.playbooks],
                    [f"SPEED_FLIP_TEST_BED_{s}" for s in _CASE_SUFFIXES],
                )

    def test_no_ixia_traffic_or_bgp_checks(self) -> None:
        config = build_generic_speed_flip_test_config(_bed())
        self.assertEqual(
            [(e.name, e.dut, e.ixia_needed) for e in config.endpoints],
            [("dut.test", True, False), ("peer.test", False, False)],
        )
        self.assertFalse(config.basic_port_configs)
        self.assertFalse(config.basic_traffic_item_configs)
        for playbook in config.playbooks:
            with self.subTest(playbook=playbook.name):
                self.assertFalse(playbook.traffic_items_to_start)
                checks = list(playbook.prechecks or []) + list(
                    playbook.postchecks or []
                )
                self.assertEqual(
                    {check.name for check in checks} & _IXIA_AND_BGP_CHECKS, set()
                )
                postchecks = {check.name for check in playbook.postchecks or []}
                self.assertIn(hc_types.CheckName.LLDP_CHECK, postchecks)
                self.assertIn(hc_types.CheckName.PORT_STATE_CHECK, postchecks)

    def test_systemctl_and_port_state_checks_cover_the_bed(self) -> None:
        bed_ports = [
            {"switch_name": host, "interface_name": port}
            for host, ports in _ALL_PORTS.items()
            for port in ports
        ]
        for bed, services in [
            (
                _bed(),
                [
                    "fboss_sw_agent",
                    "fboss_hw_agent@0",
                    "bgpd",
                    "fsdb",
                    "qsfp_service",
                    "openr",
                ],
            ),
            (_bed(systemctl_services=("wedge_agent", "bgpd")), ["wedge_agent", "bgpd"]),
        ]:
            with self.subTest(services=services):
                config = build_generic_speed_flip_test_config(bed)
                for playbook in config.playbooks:
                    checks = list(playbook.prechecks or []) + list(
                        playbook.postchecks or []
                    )
                    by_name: dict[t.Any, list[dict[str, t.Any]]] = {}
                    for check in checks:
                        by_name.setdefault(check.name, []).append(
                            _json(check.check_params)
                        )
                    # Never the check's default list: it includes
                    # fboss_hw_agent@1, which single-ASIC switches lack.
                    systemctl = by_name[hc_types.CheckName.SYSTEMCTL_ACTIVE_STATE_CHECK]
                    self.assertEqual(len(systemctl), 2)
                    for params in systemctl:
                        self.assertEqual(params["services"], services)
                    # Pre- AND postchecks wait out restarts (the previous
                    # case's cleanup warmboots the agents) and catch crash
                    # loops.
                    for params in systemctl:
                        self.assertEqual(params["min_active_seconds"], 30)
                        self.assertEqual(params["retry_count"], 12)
                    self.assertEqual(playbook.prechecks, playbook.postchecks)
                    port_state = by_name[hc_types.CheckName.PORT_STATE_CHECK]
                    self.assertEqual(len(port_state), 2)
                    for params in port_state:
                        self.assertEqual(params["additional_interfaces"], bed_ports)

    def test_200g_default_bed_flips_target_only(self) -> None:
        # Default speed = case starting speed: one patcher per cycle, and the
        # links return to 200G when it is removed.
        playbook = _playbook(
            build_generic_speed_flip_test_config(_bed(baseline_speed_gbps=200)),
            "SPD_002_200G_TO_400G_WARMBOOT",
        )
        registrations = _registrations(playbook)
        self.assertEqual([r["speed_in_gbps"] for r in registrations], [400] * 3)
        self.assertEqual(registrations[0]["endpoints"], _ALL_PORTS)
        self.assertEqual(registrations[0]["target_port_cage_count"], 1)
        self.assertEqual(
            _speed_validations(playbook)[:2], [_uniform(400), _uniform(200)]
        )

    def test_400g_default_bed_starts_from_200g_and_returns_to_400g(self) -> None:
        playbook = _playbook(
            build_generic_speed_flip_test_config(_bed(baseline_speed_gbps=400)),
            "SPD_001_100G_TO_200G_WARMBOOT",
        )
        # Each cycle: 2x200G patcher, then 100G patcher.
        self.assertEqual(
            [r["speed_in_gbps"] for r in _registrations(playbook)],
            [200, 100] * 3,
        )
        # Each cycle validates 200G -> 100G -> 200G -> back at 400G default.
        self.assertEqual(
            _speed_validations(playbook),
            [_uniform(200), _uniform(100), _uniform(200), _uniform(400)] * 3,
        )

    def test_flip_cycle_counts(self) -> None:
        config = build_generic_speed_flip_test_config(_bed())
        for suffix, cycles in [
            ("SPD_001_100G_TO_200G_WARMBOOT", 3),
            ("SPD_005_200G_TO_400G_AGENT_CRASH", 3),
            ("SPD_037_100G_TO_200G_COLDBOOT", 3),
            ("SPD_039_100G_TO_200G_MICROSERVER_REBOOT", 1),
            ("SPD_040_100G_TO_200G_BMC_REBOOT", 1),
        ]:
            with self.subTest(case=suffix):
                playbook = _playbook(config, suffix)
                self.assertEqual(len(_registrations(playbook)), cycles)
                self.assertEqual(playbook.iteration, 1)

    def test_mixed_speed_case_sets_speed_per_link(self) -> None:
        config = build_generic_speed_flip_test_config(_bed())
        playbook = _playbook(config, "SPD_013_2X100G_TO_200G_400G_REDUCED")
        self.assertEqual(
            [(r["speed_in_gbps"], r["endpoints"]) for r in _registrations(playbook)][
                :3
            ],
            [
                (100, _ALL_PORTS),  # Initial state: both links 100G.
                (200, _ALL_PORTS),  # Via 2x200G...
                # ...then link 1 to 400G, on BOTH of its ends.
                (400, {"dut.test": ["eth1/10/5"], "peer.test": ["eth1/4/1"]}),
            ],
        )

    def test_unsupported_speed_cases_are_left_out(self) -> None:
        config = build_generic_speed_flip_test_config(
            _bed(supported_speeds_gbps=frozenset({100, 200}))
        )
        self.assertEqual(
            [p.name.removeprefix("SPEED_FLIP_TEST_BED_") for p in config.playbooks],
            [
                "SPD_001_100G_TO_200G_WARMBOOT",
                "SPD_004_100G_TO_200G_AGENT_CRASH",
                "SPD_007_100G_TO_200G_COOP_CRASH_WARMBOOT",
                "SPD_010_2X100G_TO_2X200G_REDUCED",
                "SPD_037_100G_TO_200G_COLDBOOT",
                "SPD_039_100G_TO_200G_MICROSERVER_REBOOT",
                "SPD_040_100G_TO_200G_BMC_REBOOT",
            ],
        )

    def test_reboot_undrain_is_optional(self) -> None:
        for undrain in (True, False):
            with self.subTest(undrain=undrain):
                playbook = _playbook(
                    build_generic_speed_flip_test_config(
                        _bed(undrain_after_reboot=undrain)
                    ),
                    "SPD_040_100G_TO_200G_BMC_REBOOT",
                )
                step_names = [
                    step.name for stage in playbook.stages for step in stage.steps
                ]
                self.assertEqual(
                    taac_types.StepName.DRAIN_UNDRAIN_STEP in step_names, undrain
                )

    def test_setup_and_teardown_only_touch_this_beds_patchers(self) -> None:
        bed = _bed()
        config = build_generic_speed_flip_test_config(bed)
        self.assertEqual(bed.patcher_prefix, "change_speed_test_test_bed_")
        unregister_tasks = [
            task
            for task in list(config.setup_tasks or [])
            + list(config.teardown_tasks or [])
            if task.task_name == "coop_unregister_patchers"
        ]
        self.assertEqual(len(unregister_tasks), 2)
        for task in unregister_tasks:
            self.assertEqual(
                _json(task.params),
                {
                    "hostnames": ["dut.test", "peer.test"],
                    "config_names": ["agent"],
                    "regex": "^change_speed_test_test_bed_",
                },
            )
        for playbook in config.playbooks:
            for registration in _registrations(playbook):
                self.assertTrue(
                    registration["patcher_name"].startswith(bed.patcher_prefix)
                )

    def test_invalid_beds_are_rejected(self) -> None:
        for overrides in [
            {"name": "lower_case"},
            {"peer": "dut.test"},
            {"dut_ports": ("eth1/1/1", "eth1/1/1")},
            {"baseline_speed_gbps": 800},
            {
                "supported_speeds_gbps": frozenset({100, 400}),
                "baseline_speed_gbps": 400,
            },
        ]:
            with self.subTest(overrides=overrides):
                with self.assertRaises(ValueError):
                    _bed(**overrides)

    def test_speed_validations_run_on_both_switches(self) -> None:
        # Unscoped steps only run on the DUT, so every port-speed validation
        # (flip validations and the ones inside crash / reboot triggers) must
        # name both switches.
        for baseline in (200, 400):
            config = build_generic_speed_flip_test_config(
                _bed(baseline_speed_gbps=baseline)
            )
            for playbook in config.playbooks:
                with self.subTest(baseline=baseline, playbook=playbook.name):
                    speed_steps = [
                        step
                        for stage in playbook.stages
                        for step in stage.steps
                        if is_port_speed_validation(step)
                    ]
                    self.assertTrue(speed_steps)
                    for step in speed_steps:
                        self.assertEqual(
                            list(step.device_regexes or []),
                            [r"^dut\.test$", r"^peer\.test$"],
                        )

    def test_testbed_isolation_is_bypassed(self) -> None:
        config = build_generic_speed_flip_test_config(_bed())
        self.assertIn("testbed_isolation:bypass", list(config.tags or []))

    def test_coop_name_order_gives_every_expected_speed(self) -> None:
        # Replays every case the way the switches see it: registered speed
        # patchers are applied in lexical name order (Coop
        # rollout_manager: "the rest apply lexically"), on top of the bed's
        # default speed, and the result must match every speed validation.
        for bed in (
            _bed(baseline_speed_gbps=200),
            _bed(baseline_speed_gbps=400),
            _bed_800(),
        ):
            config = build_generic_speed_flip_test_config(bed)
            for playbook in config.playbooks:
                with self.subTest(bed=bed, playbook=playbook.name):
                    registered: dict[str, dict[str, t.Any]] = {}
                    validations = 0
                    for stage in playbook.stages:
                        for step in stage.steps:
                            params = _json(step.step_params)
                            if params.get("register_patcher") is True:
                                registered[params["patcher_name"]] = params
                            elif params.get("register_patcher") is False:
                                registered.pop(params["patcher_name"], None)
                            if not is_port_speed_validation(step):
                                continue
                            actual = _default_speeds(bed)
                            for name in sorted(registered):
                                patcher = registered[name]
                                for host, ports in patcher["endpoints"].items():
                                    for port in ports:
                                        actual[f"{host}:{port}"] = patcher[
                                            "speed_in_gbps"
                                        ]
                            expected: list[dict[str, int]] = []
                            _find_expected_speeds(
                                json.loads(step.input_json or "{}"), expected
                            )
                            for speeds in expected:
                                validations += 1
                                self.assertEqual(
                                    {port: actual[port] for port in speeds}, speeds
                                )
                    self.assertGreater(validations, 0)
                    # Every case ends with no speed patcher left.
                    self.assertEqual(registered, {})


# Test plan (gsheet 239rfz53) per case: the two link states it flips between
# (link 0, link 1), the event after every apply AND delete, and the cycles we
# run. SPDF_002's plan text says "100G to 200G" (a copy of SPDF_001); its
# name and its agent-crash / coop-crash siblings SPDF_005/008 are 200G<->400G.
_WARMBOOT = "warmboot"
_AGENT_CRASH = "agent_crash"
_COOP_CRASH_WARMBOOT = "coop_crash_warmboot"
_COLDBOOT = "coldboot"
_MICROSERVER_REBOOT = "microserver_reboot"
_BMC_REBOOT = "bmc_reboot"
_X2_100 = (100, 100)
_X2_200 = (200, 200)
_X2_400 = (400, 400)
_TEST_PLAN: dict[str, tuple[tuple[int, int], tuple[int, int], str, int]] = {
    "SPD_001": (_X2_200, _X2_100, _WARMBOOT, 3),
    "SPD_002": (_X2_200, _X2_400, _WARMBOOT, 3),
    "SPD_003": (_X2_100, _X2_400, _WARMBOOT, 3),
    "SPD_004": (_X2_200, _X2_100, _AGENT_CRASH, 3),
    "SPD_005": (_X2_200, _X2_400, _AGENT_CRASH, 3),
    "SPD_006": (_X2_100, _X2_400, _AGENT_CRASH, 3),
    "SPD_007": (_X2_200, _X2_100, _COOP_CRASH_WARMBOOT, 3),
    "SPD_008": (_X2_200, _X2_400, _COOP_CRASH_WARMBOOT, 3),
    "SPD_009": (_X2_100, _X2_400, _COOP_CRASH_WARMBOOT, 3),
    "SPD_010": (_X2_100, _X2_200, _WARMBOOT, 3),
    "SPD_011": (_X2_100, _X2_400, _WARMBOOT, 3),
    "SPD_012": (_X2_200, _X2_400, _WARMBOOT, 3),
    "SPD_013": (_X2_100, (200, 400), _WARMBOOT, 3),
    "SPD_014": (_X2_100, (400, 200), _WARMBOOT, 3),
    "SPD_015": (_X2_200, (200, 400), _WARMBOOT, 3),
    "SPD_016": (_X2_200, (400, 200), _WARMBOOT, 3),
    "SPD_037": (_X2_200, _X2_100, _COLDBOOT, 3),
    "SPD_039": (_X2_200, _X2_100, _MICROSERVER_REBOOT, 1),
    "SPD_040": (_X2_200, _X2_100, _BMC_REBOOT, 1),
}


def _trigger_kind(step: taac_types.Step) -> str | None:
    if step.name == taac_types.StepName.SYSTEM_REBOOT_STEP:
        reboot = json_to_thrift(step.input_json or "", taac_types.SystemRebootInput)
        return {
            taac_types.SystemRebootTrigger.BMC_MICROSERVER_ONLY_RESET: (
                _MICROSERVER_REBOOT
            ),
            taac_types.SystemRebootTrigger.BMC_POWER_RESET: _BMC_REBOOT,
        }[reboot.trigger]
    if step.name != taac_types.StepName.SERVICE_INTERRUPTION_STEP:
        return None
    event = json_to_thrift(step.input_json or "", taac_types.ServiceInterruptionInput)
    crash = taac_types.ServiceInterruptionTrigger.CRASH
    restart = taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART
    if event.name == taac_types.Service.COOP and event.trigger == crash:
        return "coop_crash"
    if event.name == taac_types.Service.AGENT and event.trigger == crash:
        return _AGENT_CRASH
    if event.name == taac_types.Service.AGENT and event.trigger == restart:
        return _COLDBOOT if event.create_cold_boot_file else "agent_restart"
    return None


def _case_events(playbook: taac_types.Playbook) -> list[tuple[str, t.Any]]:
    """("state", DUT link speeds) at each speed validation, ("flip", None) per
    patcher change, and ("event", kind) per crash / restart / reboot."""
    events: list[tuple[str, t.Any]] = []
    for stage in playbook.stages:
        for step in stage.steps:
            if step.name == taac_types.StepName.REGISTER_SPEED_FLIP_PATCHER:
                events.append(("flip", _json(step.step_params)))
            elif is_port_speed_validation(step):
                found: list[dict[str, int]] = []
                _find_expected_speeds(json.loads(step.input_json or "{}"), found)
                speeds = found[0]
                events.append(
                    (
                        "state",
                        (speeds["dut.test:eth1/10/1"], speeds["dut.test:eth1/10/5"]),
                    )
                )
            elif kind := _trigger_kind(step):
                events.append(("event", kind))
    return events


def _event_after_each_state(events: list[tuple[str, t.Any]]) -> list[tuple]:
    """(state, events until the next flip) for each settled state."""
    result: list[tuple] = []
    state = None
    triggered: list[str] = []
    for kind, value in events:
        if kind == "flip":
            if state is not None:
                result.append((state, tuple(triggered)))
            state, triggered = None, []
        elif kind == "state" and state is None:
            state = value
        elif kind == "event":
            triggered.append(value)
    if state is not None:
        result.append((state, tuple(triggered)))
    return result


class GenericSpeedFlipTestPlanTest(unittest.TestCase):
    def test_every_case_matches_the_test_plan(self) -> None:
        expected_events = {
            _WARMBOOT: (),
            _AGENT_CRASH: (_AGENT_CRASH,),
            _COOP_CRASH_WARMBOOT: ("coop_crash", "agent_restart"),
            _COLDBOOT: (_COLDBOOT,),
            _MICROSERVER_REBOOT: (_MICROSERVER_REBOOT,),
            _BMC_REBOOT: (_BMC_REBOOT,),
        }
        for baseline in (200, 400):
            config = build_generic_speed_flip_test_config(
                _bed(baseline_speed_gbps=baseline)
            )
            self.assertEqual(len(config.playbooks), len(_TEST_PLAN))
            for playbook in config.playbooks:
                utp_id = playbook.name.removeprefix("SPEED_FLIP_TEST_BED_")[:7]
                state_a, state_b, event, cycles = _TEST_PLAN[utp_id]
                with self.subTest(baseline=baseline, case=utp_id):
                    self._check_case(
                        playbook,
                        baseline,
                        state_a,
                        state_b,
                        expected_events[event],
                        cycles,
                    )

    def _check_case(
        self,
        playbook: taac_types.Playbook,
        baseline: int,
        state_a: tuple[int, int],
        state_b: tuple[int, int],
        want: tuple[str, ...],
        cycles: int,
    ) -> None:
        stages = list(playbook.stages)
        # The cycles are identical copies of one cycle.
        self.assertEqual(len(stages) % cycles, 0)
        per_cycle = len(stages) // cycles
        cycle = stages[:per_cycle]
        self.assertEqual(stages, cycle * cycles)

        events = _case_events(taac_types.Playbook(name="cycle", stages=cycle))
        # Every speed change warmboots the agent ("followed by warmboot";
        # crash / reboot cases add their event on top of it).
        for kind, params in events:
            if kind == "flip":
                self.assertIn(
                    params.get("apply_patcher_method", "AGENT_WARMBOOT"),
                    ("AGENT_WARMBOOT", 1),
                )
        # A cycle starts at the bed default speed (no patcher applied).
        settled = [((baseline, baseline), ())] + _event_after_each_state(events)
        states = [state for state, _ in settled]
        windows = [
            i
            for i in range(len(states) - 2)
            if states[i : i + 3] == [state_a, state_b, state_a]
        ]
        # Both directions, exactly once per cycle: A -> B, then B -> A.
        self.assertEqual(len(windows), 1, states)
        b, back_at_a = windows[0] + 1, windows[0] + 2
        # The plan's event follows the apply (at B) AND the delete (back at A).
        self.assertEqual(settled[b][1], want, settled)
        self.assertEqual(settled[back_at_a][1], want, settled)
        # Nothing else in the cycle crashes or reboots.
        others = [ev for i, (_, ev) in enumerate(settled) if i not in (b, back_at_a)]
        self.assertTrue(all(ev == () for ev in others), settled)
        # The cycle ends back at the bed default speed.
        self.assertEqual(states[-1], (baseline, baseline), states)


def _oper_checks(stage: taac_types.Stage) -> dict[tuple[str, bool], list[str]]:
    """{(device regex, expected up): interfaces} of a stage's oper checks."""
    checks: dict[tuple[str, bool], list[str]] = {}
    for step in stage.steps:
        if step.name == taac_types.StepName.VERIFY_PORT_OPERATIONAL_STATE:
            params = _json(step.step_params)
            key = (list(step.device_regexes or [])[0], params["operational_state"])
            checks.setdefault(key, []).extend(params["interfaces"])
    return checks


def _removable_ports(stage: taac_types.Stage) -> dict[str, list[str]]:
    """{device regex: interfaces} of a stage's oper checks that accept a port
    removed from the agent config (a subsumed port)."""
    ports: dict[str, list[str]] = {}
    for step in stage.steps:
        if step.name == taac_types.StepName.VERIFY_PORT_OPERATIONAL_STATE:
            params = _json(step.step_params)
            if params.get("allow_removed"):
                device = list(step.device_regexes or [])[0]
                ports.setdefault(device, []).extend(params["interfaces"])
    return ports


def _admin_changes(playbook: taac_types.Playbook) -> list[tuple[bool, str, list]]:
    """(enable, device, interfaces) of every admin up/down step, in order."""
    return [
        (params["enable"], params["device_name"], params["interfaces"])
        for stage in playbook.stages
        for step in stage.steps
        if step.name == taac_types.StepName.INTERFACE_FLAP_STEP
        and (params := _json(step.step_params))
    ]


class GenericSpeedFlip800GTest(unittest.TestCase):
    def test_800g_cases_only_on_800g_beds(self) -> None:
        names = [
            p.name.removeprefix("SPEED_FLIP_TEST_BED_")
            for p in build_generic_speed_flip_test_config(_bed_800()).playbooks
        ]
        self.assertEqual(
            names,
            _CASE_SUFFIXES[:16]
            + [
                "SPD_017_2X400G_TO_800G_REDUCED",
                "SPD_018_2X200G_TO_800G_REDUCED",
                "SPD_019_2X100G_TO_800G_REDUCED",
                "SPD_020_200G_400G_TO_800G_REDUCED",
                "SPD_021_400G_200G_TO_800G_REDUCED",
            ]
            + _CASE_SUFFIXES[16:]
            + ["SPD_041_400G_TO_800G_SUBSUME_CHURN"],
        )
        # No 800G support: the original 19 cases only.
        config = build_generic_speed_flip_test_config(
            _bed_800(
                supported_speeds_gbps=frozenset({100, 200, 400}),
                churn_dut_ports=(),
                churn_peer_ports=(),
            )
        )
        self.assertEqual(len(config.playbooks), 19)

    def test_subsume_case_flips_link_0_with_link_1_up_then_down(self) -> None:
        playbook = _playbook(
            build_generic_speed_flip_test_config(_bed_800()),
            "SPD_020_200G_400G_TO_800G_REDUCED",
        )
        link0 = {"dut.test": ["eth1/10/1"], "peer.test": ["eth1/3/1"]}
        link1 = {"dut.test": ["eth1/10/5"], "peer.test": ["eth1/3/5"]}
        # Per cycle and per link 1 state: start state (link 0 200G, link 1
        # 400G), then link 0 alone to 800G. 2 link 1 states x 3 cycles.
        self.assertEqual(
            [(r["speed_in_gbps"], r["endpoints"]) for r in _registrations(playbook)],
            [(200, link0), (400, link1), (800, link0)] * 6,
        )
        start = {
            "dut.test:eth1/10/1": 200,
            "dut.test:eth1/10/5": 400,
            "peer.test:eth1/3/1": 200,
            "peer.test:eth1/3/5": 400,
        }
        at_800g = {"dut.test:eth1/10/1": 800, "peer.test:eth1/3/1": 800}
        default = dict.fromkeys(start, 400)
        self.assertEqual(
            _speed_validations(playbook),
            (
                [start, at_800g, start, default]  # link 1 admin-up
                + [start, at_800g, start, default]  # link 1 admin-down
            )
            * 3,
        )
        # Link 1 is expected oper-down or removed at 800G (subsumed) in both
        # variants. Admin-down link 1 at the start state must still exist.
        at_800g_stages = 0
        for stage in playbook.stages:
            if any(
                is_port_speed_validation(step) and "800" in (step.input_json or "")
                for step in stage.steps
            ):
                at_800g_stages += 1
                checks = _oper_checks(stage)
                self.assertEqual(checks[("dut.test", False)], ["eth1/10/5"])
                self.assertEqual(checks[("peer.test", False)], ["eth1/3/5"])
                self.assertEqual(
                    _removable_ports(stage),
                    {"dut.test": ["eth1/10/5"], "peer.test": ["eth1/3/5"]},
                )
            else:
                self.assertEqual(_removable_ports(stage), {})
        self.assertEqual(at_800g_stages, 6)
        # Each cycle: link 1 admin-up (variant 1), admin-down (variant 2),
        # on both switches. The 800G cold boot drops the admin-down, so no
        # step re-enables link 1; cleanup still does, in case a cycle stops.
        self.assertEqual(
            _admin_changes(playbook),
            [
                (True, "dut.test", ["eth1/10/5"]),
                (True, "peer.test", ["eth1/3/5"]),
                (False, "dut.test", ["eth1/10/5"]),
                (False, "peer.test", ["eth1/3/5"]),
            ]
            * 3,
        )
        # Link 1 is expected down only at the admin-down start state and at
        # 800G; back from 800G it is expected up in both variants.
        link1_down_checks = [
            ("800" in (stage.steps[-1].input_json or ""))
            for stage in playbook.stages
            if ("dut.test", False) in _oper_checks(stage)
        ]
        self.assertEqual(link1_down_checks, [True, False, True] * 3)
        cleanup_flaps = [
            _json(step.step_params)
            for step in playbook.cleanup_steps or []
            if step.name == taac_types.StepName.INTERFACE_FLAP_STEP
        ]
        self.assertEqual(
            [(f["enable"], f["device_name"]) for f in cleanup_flaps],
            [(True, "dut.test"), (True, "peer.test")],
        )

    def test_800g_needs_links_on_one_cage(self) -> None:
        for overrides in [
            {"dut_ports": ("eth1/10/5", "eth1/10/1")},
            {"peer_ports": ("eth1/3/1", "eth1/4/5")},
            {"churn_dut_ports": _CHURN_DUT[:4]},
            {"churn_peer_ports": _CHURN_PEER[2:4] * 3},
            {
                "churn_dut_ports": ("eth1/10/1", "eth1/11/5", *_CHURN_DUT[2:]),
            },
            {"baseline_speed_gbps": 200},
            {"supported_speeds_gbps": frozenset({200, 400})},
        ]:
            with self.subTest(overrides=overrides):
                with self.assertRaises(ValueError):
                    _bed_800(**overrides)


def _churn_states(playbook: taac_types.Playbook) -> list[tuple]:
    """(cage speeds on the DUT, DUT ports expected down) per link check."""
    states = []
    for stage in playbook.stages:
        checks = _oper_checks(stage)
        if not checks:
            continue
        speeds = _speed_validations(taac_types.Playbook(name="s", stages=[stage]))[0]
        states.append(
            (
                tuple(speeds[f"dut.test:{port}"] for port in _CHURN_DUT[::2]),
                tuple(checks.get(("^dut\\.test$", False), [])),
            )
        )
    return states


class GenericSpeedFlipChurnTest(unittest.TestCase):
    def setUp(self) -> None:
        self.playbook = _playbook(
            build_generic_speed_flip_test_config(_bed_800()),
            "SPD_041_400G_TO_800G_SUBSUME_CHURN",
        )

    def test_patcher_sequence_follows_the_test_plan(self) -> None:
        p1 = "change_speed_test_test_bed_spd_041_p1_cages_1_2_3_800g"
        p2 = "change_speed_test_test_bed_spd_041_p2_cages_2_3_800g"
        sequence = [
            (_json(step.step_params)["register_patcher"], params["patcher_name"])
            for stage in self.playbook.stages
            for step in stage.steps
            if (params := _json(step.step_params)).get("patcher_name")
        ]
        plan_round = [(False, p1), (False, p2), (True, p1), (True, p2), (False, p2)]
        self.assertEqual(
            sequence,
            [(True, p1), (True, p2)]
            + plan_round
            + [(True, p2)]
            + plan_round
            + [(True, p2)]
            + plan_round
            + [(False, p1)],
        )
        registrations = {r["patcher_name"]: r for r in _registrations(self.playbook)}
        # Only each cage's /1: Coop has no 800G profile on a /5.
        self.assertEqual(
            registrations[p1]["endpoints"],
            {"dut.test": list(_CHURN_DUT[::2]), "peer.test": list(_CHURN_PEER[::2])},
        )
        self.assertEqual(
            registrations[p2]["endpoints"],
            {
                "dut.test": list(_CHURN_DUT[2::2]),
                "peer.test": list(_CHURN_PEER[2::2]),
            },
        )
        self.assertEqual(registrations[p1]["target_port_cage_count"], 3)
        self.assertEqual(registrations[p2]["target_port_cage_count"], 2)
        self.assertEqual({r["speed_in_gbps"] for r in registrations.values()}, {800})

    def test_every_step_checks_all_six_links(self) -> None:
        a, b, c, d, e, f = _CHURN_DUT
        all_800g = ((800, 800, 800), (b, d, f))
        cage_1_400g = ((400, 800, 800), (d, f))
        all_400g_f_down = ((400, 400, 400), (f,))
        plan_round = [
            cage_1_400g,  # remove p1
            all_400g_f_down,  # remove p2
            all_800g,  # reapply p1
            all_800g,  # reapply p2
            all_800g,  # remove p2 (p1 still covers every cage)
        ]
        self.assertEqual(
            _churn_states(self.playbook),
            [
                ((400, 400, 400), ()),  # start: all six links up at 400G
                all_400g_f_down,  # F admin-down
                all_800g,  # p1: B, D, F subsumed
                all_800g,  # p2
                *plan_round,
                all_800g,  # reapply p2 before round 2
                *plan_round,
                all_800g,  # reapply p2 before round 3
                *plan_round,
                all_400g_f_down,  # remove p1
                ((400, 400, 400), ()),  # F admin-up: back to the start
            ],
        )

    def test_f_is_disabled_again_after_each_cold_boot_to_400g(self) -> None:
        # The cold boot re-creates F admin-up whenever cage 3 returns to 400G.
        events = []
        for stage in self.playbook.stages:
            for step in stage.steps:
                params = _json(step.step_params)
                if "patcher_name" in params:
                    sign = "+" if params["register_patcher"] else "-"
                    events.append(
                        sign + params["patcher_name"].split("_spd_041_")[1][:2]
                    )
                elif step.name == taac_types.StepName.INTERFACE_FLAP_STEP:
                    label = "F up" if params["enable"] else "F down"
                    if not events or events[-1] != label:
                        events.append(label)
        plan_round = ["-p1", "-p2", "F down", "+p1", "+p2", "-p2"]
        self.assertEqual(
            events,
            ["F down", "+p1", "+p2"]
            + plan_round
            + ["+p2"]
            + plan_round
            + ["+p2"]
            + plan_round
            + ["-p1", "F down", "F up"],
        )

    def test_only_subsumed_ports_may_be_removed(self) -> None:
        # A /5 may be gone from the agent config only while its cage is at
        # 800G; F admin-down at 400G must still exist.
        for stage in self.playbook.stages:
            if not _oper_checks(stage):
                continue
            speeds = _speed_validations(taac_types.Playbook(name="s", stages=[stage]))[
                0
            ]
            subsumed = [
                secondary
                for primary, secondary in zip(_CHURN_DUT[::2], _CHURN_DUT[1::2])
                if speeds[f"dut.test:{primary}"] == 800
            ]
            self.assertEqual(_removable_ports(stage).get("^dut\\.test$", []), subsumed)

    def test_f_is_admin_down_on_both_ends_and_restored(self) -> None:
        f_down = [
            (False, "dut.test", ["eth1/12/5"]),
            (False, "peer.test", ["eth1/5/5"]),
        ]
        f_up = [(True, "dut.test", ["eth1/12/5"]), (True, "peer.test", ["eth1/5/5"])]
        # Once at the start, then after each of the 4 cold boots back to 400G.
        self.assertEqual(_admin_changes(self.playbook), f_down * 5 + f_up)
        cleanup = list(self.playbook.cleanup_steps or [])
        self.assertEqual(
            [_json(s.step_params).get("register_patcher") for s in cleanup[:2]],
            [False, False],
        )
        self.assertEqual(
            [
                (p["enable"], p["device_name"], p["interfaces"])
                for s in cleanup[2:]
                if (p := _json(s.step_params))
            ],
            f_up,
        )

    def test_checks_cover_the_six_links(self) -> None:
        ports = [
            {"switch_name": host, "interface_name": port}
            for host, host_ports in (
                ("dut.test", _CHURN_DUT),
                ("peer.test", _CHURN_PEER),
            )
            for port in host_ports
        ]
        for check in list(self.playbook.prechecks or []) + list(
            self.playbook.postchecks or []
        ):
            if check.name == hc_types.CheckName.PORT_STATE_CHECK:
                self.assertEqual(
                    _json(check.check_params)["additional_interfaces"], ports
                )
        snapshot = [
            _json(check.check_params)
            for check in self.playbook.snapshot_checks or []
            if check.name == hc_types.CheckName.PORT_SPEED_SNAPSHOT_CHECK
        ]
        self.assertEqual(
            snapshot,
            [
                {
                    "endpoints": {
                        "dut.test": list(_CHURN_DUT),
                        "peer.test": list(_CHURN_PEER),
                    }
                }
            ],
        )


class GenericSpeedFlipCoreDumpTest(unittest.TestCase):
    def _core_check_params(self, bed: SpeedFlipBed) -> list[dict[str, t.Any]]:
        return [
            _json(check.check_params)
            for playbook in build_generic_speed_flip_test_config(bed).playbooks
            for check in playbook.snapshot_checks or []
            if check.name == hc_types.CheckName.CORE_DUMPS_CHECK
        ]

    def test_no_core_is_ignored_by_default(self) -> None:
        params = self._core_check_params(_bed())
        self.assertEqual(len(params), 19)
        self.assertTrue(all(p == {} for p in params))

    def test_ignored_processes_reach_every_core_check(self) -> None:
        params = self._core_check_params(_bed(ignored_core_processes=("fw_util",)))
        self.assertEqual(len(params), 19)
        for p in params:
            self.assertEqual(p["core_dumps_to_ignore"], ["fw_util"])
            self.assertEqual(p["core_dump_processes_to_ignore"], ["fw_util"])


def _patcher_steps(playbook: taac_types.Playbook) -> list[dict[str, t.Any]]:
    """Params of every speed-patcher step, stages then cleanup."""
    steps = [step for stage in playbook.stages for step in stage.steps]
    steps += list(playbook.cleanup_steps or [])
    return [
        _json(step.step_params)
        for step in steps
        if step.name == taac_types.StepName.REGISTER_SPEED_FLIP_PATCHER
    ]


class GenericSpeedFlipColdbootTest(unittest.TestCase):
    def test_only_800g_patcher_changes_cold_boot(self) -> None:
        config = build_generic_speed_flip_test_config(_bed_800())
        for playbook in config.playbooks:
            with self.subTest(playbook=playbook.name):
                steps = _patcher_steps(playbook)
                self.assertTrue(steps)
                for params in steps:
                    # Every move to or from 800G (apply, remove, cleanup) cold
                    # boots; every other speed change keeps the warmboot.
                    self.assertEqual(
                        params.get("coldboot", False),
                        params["speed_in_gbps"] == 800,
                        params,
                    )

    def test_subsume_and_churn_cases_cold_boot_both_ways(self) -> None:
        config = build_generic_speed_flip_test_config(_bed_800())
        for suffix in (
            "SPD_017_2X400G_TO_800G_REDUCED",
            "SPD_041_400G_TO_800G_SUBSUME_CHURN",
        ):
            with self.subTest(case=suffix):
                cold = [
                    params["register_patcher"]
                    for params in _patcher_steps(_playbook(config, suffix))
                    if params.get("coldboot")
                ]
                self.assertIn(True, cold)
                self.assertIn(False, cold)
