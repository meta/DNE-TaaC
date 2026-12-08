# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

import json
import unittest

from taac.playbooks.routing.openr_scale_playbooks import (
    get_openr_scale_physical_link_flap_playbook,
)


_KWARGS: dict = {
    "helper_name": "eb02.lab.ash6",
    "dut_name": "eb04.lab.ash6",
    "dut_inband_address": "2401:db00:e50d:11:8::10",
    "dut_mgmt_addresses": ["2401:db00:2066:304a::1005"],
    "num_spines": 64,
    "num_leaves": 252,
    "num_control_nodes": 0,
    "num_sites": 20,
    "ecmp_width": 8,
    "prefixes_per_node": 11,
    "prefix_seed": 20250903,
    "area": "0",
}


def _params(step) -> dict:
    if step.step_params is None or step.step_params.json_params is None:
        return {}
    return json.loads(step.step_params.json_params)


class OpenRScalePhysicalLinkFlapPlaybookTest(unittest.TestCase):
    def setUp(self) -> None:
        self.playbook = get_openr_scale_physical_link_flap_playbook(**_KWARGS)

    def test_one_background_injection_wraps_one_physical_down_up_cycle(self) -> None:
        steps = self.playbook.stages[0].steps
        self.assertEqual("openr_scale_physical_link_flap_playbook", self.playbook.name)
        self.assertEqual(
            [
                "VALIDATION_STEP",
                "CUSTOM_STEP",
                "LONGEVITY_STEP",
                "CUSTOM_STEP",
                "INTERFACE_FLAP_STEP",
                "VALIDATION_STEP",
                "VALIDATION_STEP",
                "CUSTOM_STEP",
                "LONGEVITY_STEP",
                "CUSTOM_STEP",
                "INTERFACE_FLAP_STEP",
                "VALIDATION_STEP",
                "VALIDATION_STEP",
                "CUSTOM_STEP",
                "CUSTOM_STEP",
            ],
            [step.name.name for step in steps],
        )
        self.assertEqual(
            [False, True], [_params(steps[index])["enable"] for index in (4, 10)]
        )
        for index in (4, 10):
            params = _params(steps[index])
            self.assertEqual(["Port-Channel1911"], params["interfaces"])
            self.assertEqual(4, params["interface_flap_method"])
            self.assertEqual("eb02.lab.ash6", params["device_name"])

        for index, expected_count in ((0, 2), (6, 1), (12, 2)):
            validation = json.loads(steps[index].input_json or "{}")
            check = validation["point_in_time_checks"][0]
            self.assertNotEqual(0, check["check_scope"])
            check_params = json.loads(check["check_params"]["json_params"])
            self.assertEqual(expected_count, check_params["expected_neighbor_count"])
            self.assertNotIn("expected_neighbors", check_params)

        for index, expected_up in ((5, False), (11, True)):
            validation = json.loads(steps[index].input_json or "{}")
            check = validation["point_in_time_checks"][0]
            self.assertNotEqual(0, check["check_scope"])
            check_params = json.loads(check["check_params"]["json_params"])
            self.assertEqual(expected_up, check_params["expected_up"])
            self.assertEqual(
                {
                    "eb02.lab.ash6": ["Port-Channel1911"],
                    "eb04.lab.ash6": ["Port-Channel1911"],
                },
                check_params["port_channel_names"],
            )

    def test_scale_session_stays_live_and_disables_background_key_bumps(self) -> None:
        injection = _params(self.playbook.stages[0].steps[1])

        self.assertTrue(injection["background"])
        self.assertEqual(900, injection["run_duration_sec"])
        self.assertEqual(90, injection["background_ready_timeout_sec"])
        self.assertEqual(64, injection["num_spines"])
        self.assertEqual(252, injection["num_leaves"])
        self.assertEqual(
            ["--num_pods=8", "--fake_key_version_bump_interval_sec=0"],
            injection["extra_flags"],
        )

    def test_performance_brackets_down_and_up_independently(self) -> None:
        steps = self.playbook.stages[0].steps
        measurements = [_params(steps[index]) for index in (3, 7, 9, 13)]

        self.assertEqual(
            ["start", "validate", "start", "validate"],
            [params["action"] for params in measurements],
        )
        self.assertEqual(
            ["physical_link_down"] * 2 + ["physical_link_up"] * 2,
            [params["profile"] for params in measurements],
        )
        self.assertEqual(
            ["link_down"] * 2 + ["link_up"] * 2,
            [params["phase"] for params in measurements],
        )
        self.assertEqual(
            ["openr_scale_test_4_performance"] * 4,
            [params["state_key"] for params in measurements],
        )
        self.assertEqual(305, _params(steps[8])["duration"])

        cleanup = [_params(step) for step in self.playbook.cleanup_steps or []]
        self.assertEqual(["link_up", "link_down"], [p["phase"] for p in cleanup])
        self.assertEqual(["cleanup", "cleanup"], [p["action"] for p in cleanup])

    def test_decision_settles_between_injection_and_link_down_bracket(self) -> None:
        steps = self.playbook.stages[0].steps
        injection, settle, bracket_start = (_params(steps[i]) for i in (1, 2, 3))

        self.assertTrue(injection["background"])
        self.assertEqual("LONGEVITY_STEP", steps[2].name.name)
        self.assertEqual(30, settle["duration"])
        self.assertEqual(
            ("start", "link_down"), (bracket_start["action"], bracket_start["phase"])
        )
        self.assertLess(
            settle["duration"] + _params(steps[8])["duration"],
            injection["run_duration_sec"],
        )

    def test_settle_is_configurable(self) -> None:
        playbook = get_openr_scale_physical_link_flap_playbook(
            **_KWARGS, decision_settle_seconds=45
        )

        self.assertEqual(45, _params(playbook.stages[0].steps[2])["duration"])

    def test_rejects_settle_that_disables_the_barrier_or_outlives_the_session(
        self,
    ) -> None:
        for settle in (0, -1, 75, 594):
            with self.subTest(decision_settle_seconds=settle):
                with self.assertRaises(ValueError):
                    get_openr_scale_physical_link_flap_playbook(
                        **_KWARGS, decision_settle_seconds=settle
                    )

    def test_injector_window_boundary_counts_the_whole_flap(self) -> None:
        # 90 s readiness + settle + 305 s hold + 4 x 40 s check retries
        # + 2 x 30 s publications + 30 s KvStore retries + 180 s allowance
        # = 825 s + settle, which must stay under the 900 s injector run.
        playbook = get_openr_scale_physical_link_flap_playbook(
            **_KWARGS, decision_settle_seconds=74
        )
        self.assertEqual(74, _params(playbook.stages[0].steps[2])["duration"])
        with self.assertRaisesRegex(ValueError, "900s"):
            get_openr_scale_physical_link_flap_playbook(
                **_KWARGS, decision_settle_seconds=75
            )

    def test_injector_window_includes_the_readiness_wait(self) -> None:
        playbook = get_openr_scale_physical_link_flap_playbook(
            **_KWARGS, injection_ready_timeout_sec=120
        )
        self.assertEqual(
            120, _params(playbook.stages[0].steps[1])["background_ready_timeout_sec"]
        )
        with self.assertRaises(ValueError):
            get_openr_scale_physical_link_flap_playbook(
                **_KWARGS, injection_ready_timeout_sec=120, decision_settle_seconds=45
            )

    def test_checks_inside_the_injector_window_have_bounded_retries(self) -> None:
        steps = self.playbook.stages[0].steps

        def check_params(index: int) -> dict:
            validation = json.loads(steps[index].input_json or "{}")
            check = validation["point_in_time_checks"][0]
            return json.loads(check["check_params"]["json_params"])

        for index in (5, 6, 11, 12):
            params = check_params(index)
            self.assertEqual(
                (20, 2.0, 1.0),
                (
                    params["retry_count"],
                    params["retry_delay_seconds"],
                    params["retry_delay_multiplier"],
                ),
            )
        self.assertNotIn("retry_delay_multiplier", check_params(0))
