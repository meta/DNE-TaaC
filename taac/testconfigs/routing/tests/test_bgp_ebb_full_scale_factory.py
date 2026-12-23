# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.
"""Focused coverage for EBB full-scale topology selection."""

import inspect
import json
import runpy
import typing as t
import unittest
from dataclasses import replace
from types import ModuleType, SimpleNamespace
from unittest import mock

from taac.abstractions.churn.route import RouteChurn
from taac.abstractions.compatibility.legacy_ebb_topology import (
    IBGP_PEER_SCALE_PER_PLANE,
)
from taac.abstractions.physical_inventory import (
    EB03_LAB_ASH6,
    NRQEB007_ASH6,
    NRQEB008_ASH6,
    NRQEB009_ASH6,
)
from taac.abstractions.topologies.ebb_full_scale import (
    EBB_AS_NUMBERS,
    EBB_FY26_SCALE,
    EBB_FY27_SCALE,
    EBB_NEXT_HOPS_IXIA03,
    EBB_OPENR_INJECTED_START_IPV4S,
    EBB_OPENR_INJECTED_START_IPV4S_IXIA03,
    EBB_OPENR_INJECTED_START_IPV6S,
    EBB_OPENR_INJECTED_START_IPV6S_IXIA03,
    EBB_PARENT_NETWORKS,
    EBB_PARENT_NETWORKS_IXIA03,
    EBB_PEER_GROUPS,
    EBB_PORT_MAP,
    EBB_PORT_MAP_WITH_BGPMON,
    ebb_topology,
    EbbScaleProfile,
)
from taac.abstractions.topology.model import (
    BoundTopology,
    LogicalTopology,
    NextHopMode,
    OpenRInjectionPlan,
    OpenRMode,
)
from taac.abstractions.validation import TopologyValidationError
from taac.constants import (
    BgpPlusPlusProfile,
    IXIA_BGP_HIGH_SCALE_ROUTE_MODE_TAG,
    TESTBED_ISOLATION_BYPASS_TAG,
)
from taac.ixia.churn import ebb14_origin
from taac.stages.stage_definitions import (
    create_ebb14_fy27_capture_steps,
    create_plane_drain_undrain_stage,
)
from taac.testconfigs.routing import (
    adhoc_fibagent_qualification_traffic,
    cicd_ebb_int_tc,
)
from taac.testconfigs.routing.factories import (
    bgp_ebb_full_scale as factory,
)
from taac.utils.json_thrift_utils import thrift_to_json
from taac.test_as_a_config import types as taac_types


_C16_PLAYBOOK = "bgp_ebb_nexthop_group_count_threshold_playbook"
_BGP_MON_CANARY_BUILDERS = {
    "CICD-EBB-05": "get_bgp_ebb_ebgp_route_oscillation_playbook",
    "CICD-EBB-09": "get_bgp_ebb_multipath_group_oscillation_playbook",
    "CICD-EBB-12": "get_bgp_ebb_route_registry_runtime_update_playbook",
    "CICD-EBB-16": "get_bgp_ebb_nexthop_group_count_threshold_playbook",
}
_EBB_PLAYBOOK_BUILDERS = (
    "get_bgp_ebb_attribute_churn_playbook",
    "get_bgp_ebb_route_storm_playbook",
    "get_bgp_ebb_route_registry_runtime_update_playbook",
    "get_bgp_ebb_multipath_group_oscillation_playbook",
    "get_bgp_ebb_igp_pnh_metric_oscillation_playbook",
    "get_bgp_ebb_fauu_drain_undrain_playbook",
    "get_bgp_ebb_plane_drain_undrain_playbook",
    "get_bgp_ebb_longevity_playbook",
    "get_bgp_ebb_daemon_restart_playbook",
    "get_bgp_ebb_cold_start_playbook",
    "get_bgp_ebb_ebgp_session_oscillation_playbook",
    "get_bgp_ebb_ebgp_route_oscillation_playbook",
    "get_bgp_ebb_ibgp_plane_session_oscillation_playbook",
    "get_bgp_ebb_ibgp_route_oscillation_playbook",
    "get_bgp_ebb_igp_unresolvable_pnh_playbook",
    "get_bgp_ebb_nexthop_group_count_threshold_playbook",
)
_PNH_RANGE_BUILDERS = (
    "get_bgp_ebb_attribute_churn_playbook",
    "get_bgp_ebb_route_storm_playbook",
    "get_bgp_ebb_route_registry_runtime_update_playbook",
    "get_bgp_ebb_multipath_group_oscillation_playbook",
    "get_bgp_ebb_daemon_restart_playbook",
    "get_bgp_ebb_cold_start_playbook",
    "get_bgp_ebb_ebgp_session_oscillation_playbook",
    "get_bgp_ebb_ebgp_route_oscillation_playbook",
    "get_bgp_ebb_ibgp_plane_session_oscillation_playbook",
    "get_bgp_ebb_ibgp_route_oscillation_playbook",
)
_PNH_START_LIST_BUILDERS = ("get_bgp_ebb_igp_pnh_metric_oscillation_playbook",)


def _inventory() -> mock.MagicMock:
    inventory = mock.MagicMock()
    inventory.device_name = "bag012.ash6"
    inventory.basset_pool = "dne.test"
    inventory.ixia_ports = []
    return inventory


def _compiled_topology() -> mock.MagicMock:
    topology = mock.MagicMock()
    topology.bind_to_inventory.return_value.compile.return_value = SimpleNamespace(
        endpoints=[],
        host_os_type_map={},
        setup_tasks=[
            taac_types.Task(
                task_name="interface_ip_configuration",
                ixia_needed=True,
                params=taac_types.Params(json_params="{}"),
            ),
            taac_types.Task(
                task_name="arista_daemon_control",
                ixia_needed=True,
                params=taac_types.Params(
                    json_params=json.dumps(
                        {"daemon_name": "Bgpcpp", "action": "enable"}
                    )
                ),
            ),
        ],
        teardown_tasks=[],
        basic_port_configs=[
            taac_types.BasicPortConfig(
                device_group_configs=[
                    taac_types.DeviceGroupConfig(
                        device_group_index=0,
                        device_group_name="DEVICE_GROUP_IPV6_EBGP",
                    )
                ]
            )
        ],
        basic_traffic_item_configs=[],
    )
    return topology


def _bound_shape(prefix_count: int) -> BoundTopology:
    topology = factory.ebb_topology(
        scale=EBB_FY26_SCALE,
        openr_mode=factory.OpenRMode.STANDALONE,
        ebgp_prefix_count=prefix_count,
    )
    return t.cast(
        BoundTopology,
        SimpleNamespace(
            device_groups=[
                SimpleNamespace(
                    role=group.role,
                    afi=group.afi,
                    peer_count=group.peer_count,
                    prefix_advertisements=[
                        SimpleNamespace(spec=advertisement)
                        for advertisement in group.prefix_advertisements
                    ],
                )
                for group in topology.device_groups
            ]
        ),
    )


# The factory resolves one injection plan from the bound topology and threads
# it into the PNH checks and Open/R steps, so a fake bound topology has to hand
# back a real plan.
_FY26_INJECTION = OpenRInjectionPlan(
    start_ipv4s=tuple(EBB_OPENR_INJECTED_START_IPV4S),
    start_ipv6s=tuple(EBB_OPENR_INJECTED_START_IPV6S),
    count=EBB_FY26_SCALE.he_sites_per_range,
    step=EBB_FY26_SCALE.next_hop_step,
)


class BgpEbbFullScaleFactoryTest(unittest.TestCase):
    def test_ebb06_public_wire_preserves_bounded_identity_at_both_scales(self) -> None:
        for scale in (EBB_FY26_SCALE, EBB_FY27_SCALE):
            with self.subTest(scale=scale):
                config = factory.create_bgp_ebb_full_scale_test_config(
                    NRQEB008_ASH6,
                    name="EBB06_PUBLIC_WIRE_TEST",
                    playbooks_selected=["bgp_ebb_ibgp_route_oscillation_playbook"],
                    profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
                    enable_update_group=True,
                    scale=scale,
                )
                serialized = json.loads(thrift_to_json(config))
                payloads = [
                    json.loads(step["step_params"]["json_params"])
                    for playbook in serialized["playbooks"]
                    for stage in playbook["stages"]
                    for step in stage["steps"]
                    if step.get("step_params", {}).get("json_params")
                    and json.loads(step["step_params"]["json_params"]).get(
                        "custom_step_name"
                    )
                    == "bgp_route_oscillation"
                ]
                self.assertEqual(1, len(payloads))
                payload = payloads[0]
                churn = RouteChurn.from_step_params(payload)
                self.assertEqual(
                    "bgp_ebb_ibgp_route_oscillation", payload["scenario_id"]
                )
                self.assertEqual(
                    "bgp_ebb_ibgp_route_oscillation", churn.scenario.scenario_id
                )
                self.assertEqual(
                    float(payload.get("transition_hard_timeout_seconds", 300)),
                    churn.observation.transition_hard_timeout_seconds,
                )
                self.assertEqual(
                    (60.0, 60.0),
                    (churn.cycle.withdraw_seconds, churn.cycle.readvertise_seconds),
                )
                self.assertEqual(30, churn.scenario.execution.max_iterations)
                self.assertEqual(
                    (0, scale.routes_per_he_peer),
                    (
                        churn.selector.prefix_start_index,
                        churn.selector.prefix_end_index,
                    ),
                )
                self.assertEqual(8, len(churn.selector.expected_prefix_pool_names))

    _AUTOMATION = factory._EbbAutomationContract(
        non_monitor_established_session_count=1272,
        has_bgp_monitor=True,
        internal_peer_group_names_by_afi={"ipv4": "IBGP-V4", "ipv6": "IBGP-V6"},
        ebgp_peer_group_names_by_afi={"ipv4": "EBGP-V4", "ipv6": "EBGP-V6"},
        ebgp_peer_item_names_by_afi={"ipv4": "PEER-V4", "ipv6": "PEER-V6"},
        ebgp_peer_counts_by_afi={"ipv4": 140, "ipv6": 140},
        ebgp_route_item_names_by_afi={
            "ipv4": "ROUTE.POOL[V4]",
            "ipv6": "ROUTE+POOL(V6)",
        },
    )

    def test_nrq_lifecycle_configs_inherit_routing_qual_pool(self) -> None:
        nrq_configs = [
            getattr(cicd_ebb_int_tc, name)
            for name in cicd_ebb_int_tc.__all__
            if name.startswith("NRQEB")
        ]

        self.assertTrue(nrq_configs)
        for config in nrq_configs:
            with self.subTest(config=config.name):
                self.assertEqual("routing.qual", config.basset_pool)

    def test_all_stage1_bindings_inherit_the_fy27_full_scale_default(self) -> None:
        expected_names = {
            f"NRQEB{number:03d}_STAGE1_FULL_SCALE_TEST_CONFIG_{variant}"
            for number in range(6, 10)
            for variant in ("UG", "NO_UG")
        }
        configs = {
            name: getattr(cicd_ebb_int_tc, name)
            for name in cicd_ebb_int_tc.__all__
            if "_STAGE1_FULL_SCALE_" in name
        }
        self.assertEqual(expected_names, set(configs))
        for name, config in configs.items():
            with self.subTest(config=name):
                session_counts = {
                    value
                    for path, value in _integer_leaves(
                        json.loads(thrift_to_json(config))
                    )
                    if path[-1]
                    in {
                        "expected_established_sessions",
                        "expected_established_session_count",
                        "expected_in_scope_sessions",
                    }
                }
                self.assertEqual({1880}, session_counts)
                self.assertNotIn(
                    "DEVICE_GROUP_BGP_MON", _enabled_device_group_names(config)
                )
                ibgp_endpoints = {
                    port.endpoint
                    for port in config.basic_port_configs or ()
                    for group in port.device_group_configs or ()
                    if group.enable and "IBGP" in (group.device_group_name or "")
                }
                self.assertEqual(2, len(ibgp_endpoints))

    def test_nrqeb008_default_matches_the_explicit_fy27_contract(self) -> None:
        scheduled = cicd_ebb_int_tc.NRQEB008_STAGE1_FULL_SCALE_TEST_CONFIG_UG
        expected = factory.create_bgp_ebb_full_scale_test_config(
            NRQEB008_ASH6,
            name=scheduled.name,
            playbooks_selected=[
                "bgp_ebb_route_storm_playbook",
                "bgp_ebb_multipath_group_oscillation_playbook",
                "bgp_ebb_igp_pnh_metric_oscillation_playbook",
                "bgp_ebb_ebgp_session_oscillation_playbook",
            ],
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            enable_update_group=True,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=EBB_FY27_SCALE,
            guard_openr_persistent_store=True,
        )(netcastle_cli_args=["--no-force-ixia-port-ownership"])
        self.assertEqual(thrift_to_json(expected), thrift_to_json(scheduled))

    @staticmethod
    def _configured_shard_peer_counts(
        config: taac_types.TestConfig, base_pool: str
    ) -> list[tuple[str, int | None]]:
        groups = (
            group
            for port in config.basic_port_configs or ()
            for group in port.device_group_configs or ()
        )
        bgp_groups = [
            (group.multiplier, bgp)
            for group in groups
            for bgp in (group.v4_bgp_config, group.v6_bgp_config)
            if bgp is not None
        ]
        rows = [
            (scale.prefix_name, peers)
            for peers, bgp in bgp_groups
            for spec in bgp.route_scales or ()
            for scale in (spec.v4_route_scale, spec.v6_route_scale)
            if scale is not None
        ]
        rows.extend(
            (prefix.prefix_pool_name, peers)
            for peers, bgp in bgp_groups
            for prefix in bgp.import_bgp_routes_params_list or ()
        )
        return [
            (name, peers)
            for name, peers in rows
            if name is not None
            and (name == base_pool or name.startswith(f"{base_pool}_SHARD_"))
        ]

    def test_nrqeb008_scheduled_keeps_full_route_storm_geometry_and_dwell(self) -> None:
        config = cicd_ebb_int_tc.NRQEB008_STAGE1_FULL_SCALE_TEST_CONFIG_UG
        (storm,) = [
            p
            for p in config.playbooks or ()
            if p.name == "bgp_ebb_route_storm_playbook"
        ]
        (payload,) = [
            params
            for stage in storm.stages or ()
            for step in stage.steps
            if (params := _json_params(step.step_params)).get("custom_step_name")
            == "bgp_route_storm"
        ]
        self.assertEqual(1880, payload["expected_established_sessions"])
        self.assertEqual(60, payload["cycles"])
        self.assertEqual(
            (30, 30), (payload["withdraw_seconds"], payload["advertise_seconds"])
        )
        self.assertEqual(1000, payload["routes_per_peer"])
        self.assertEqual([0, 16, 33, 49, 66, 82, 99], payload["selected_peer_rows"])
        self.assertEqual({"ipv4", "ipv6"}, set(payload["prefix_pool_names"]))
        for base_pool in payload["prefix_pool_names"].values():
            expected = [(base_pool, 15)] + [
                (f"{base_pool}_SHARD_{index}", 15 if index == 2 else 14)
                for index in range(2, 8)
            ]
            self.assertEqual(
                expected, sorted(self._configured_shard_peer_counts(config, base_pool))
            )
        self.assertEqual(
            NRQEB008_ASH6.ixia_ports[1][0], payload["ixia_interface_mimic_ibgp"]
        )
        self.assertEqual(120, payload["quiet_window_seconds"])

    def test_nrqeb008_scheduled_has_standing_link_and_dut_owned_store_restoration(
        self,
    ) -> None:
        config = cicd_ebb_int_tc.NRQEB008_STAGE1_FULL_SCALE_TEST_CONFIG_UG
        standing = [
            (task.hostname, params["interface"], params["port_channel_id"])
            for task in config.setup_tasks or ()
            if (params := _json_params(task.params)).get("action")
            == "verify_openr_standalone_link"
        ]
        self.assertEqual(
            [
                ("nrqeb008.ash6", "Ethernet3/1/1", 100308),
                ("nrqeb009.ash6", "Ethernet3/1/1", 100308),
            ],
            standing,
        )
        teardown = list(config.teardown_tasks or ())
        self.assertNotIn("nrqeb009.ash6", [task.hostname for task in teardown])
        self.assertEqual("openr_route_action", teardown[0].task_name)
        withdrawal = _json_params(teardown[0].params)
        self.assertEqual(100, withdrawal["delete_count"])
        self.assertIs(True, withdrawal["verify_withdrawal"])
        (restore,) = [
            params
            for task in teardown
            if (params := _json_params(task.params)).get("action")
            == "routing_component_restore"
        ]
        self.assertIn(
            ("/mnt/flash/openr_persistent_config_store.bin", "Openr"),
            [
                (entry.get("destination"), entry.get("stopped_writer_daemon"))
                for entry in restore["file_restores"]
            ],
        )

    def test_stage1_default_migrates_only_nrqeb007_ug(self) -> None:
        migrated = "NRQEB007_STAGE1_FULL_SCALE_TEST_CONFIG_UG"
        create = factory.create_bgp_ebb_full_scale_test_config

        def previous_scale(*args: t.Any, **kwargs: t.Any) -> taac_types.TestConfig:
            if kwargs.get("name") == migrated:
                kwargs["scale"] = EBB_FY26_SCALE
            return create(*args, **kwargs)

        with mock.patch.object(
            factory, "create_bgp_ebb_full_scale_test_config", side_effect=previous_scale
        ):
            previous = runpy.run_module(cicd_ebb_int_tc.__name__)
        changed = {
            name
            for name in cicd_ebb_int_tc.__all__
            if "_STAGE1_FULL_SCALE_" in name
            and thrift_to_json(getattr(cicd_ebb_int_tc, name))
            != thrift_to_json(previous[name])
        }
        self.assertEqual({migrated}, changed)
        self.assertEqual(
            ["--no-force-ixia-port-ownership"],
            list(getattr(cicd_ebb_int_tc, migrated).netcastle_cli_args or ()),
        )

    def test_stage1_rollout_boundary_is_exactly_the_named_fy27_canaries(self) -> None:
        """Every Stage 1 binding uses FY27 without changing its Playbook list.

        FY27 drops the BGP monitor, splits the Tornado planes over two iBGP
        links, and forces the `ebb` BGP++ platform before the first Bgpcpp
        enable. The separate factory tests retain explicit FY26 compatibility.
        """
        expected_playbooks = {
            "NRQEB006_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG": [
                "bgp_ebb_route_registry_runtime_update_playbook",
                "bgp_ebb_daemon_restart_playbook",
            ],
            "NRQEB006_STAGE1_FULL_SCALE_TEST_CONFIG_UG": [
                "bgp_ebb_route_registry_runtime_update_playbook",
                "bgp_ebb_daemon_restart_playbook",
                "bgp_ebb_cold_start_playbook",
                "bgp_ebb_longevity_playbook",
            ],
            "NRQEB007_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG": [
                "bgp_ebb_attribute_churn_playbook",
                "bgp_ebb_fauu_drain_undrain_playbook",
            ],
            "NRQEB007_STAGE1_FULL_SCALE_TEST_CONFIG_UG": [
                "bgp_ebb_attribute_churn_playbook",
                "bgp_ebb_fauu_drain_undrain_playbook",
                "bgp_ebb_plane_drain_undrain_playbook",
                "bgp_ebb_ibgp_route_oscillation_playbook",
            ],
            "NRQEB008_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG": [
                "bgp_ebb_ebgp_session_oscillation_playbook",
                "bgp_ebb_cold_start_playbook",
            ],
            "NRQEB008_STAGE1_FULL_SCALE_TEST_CONFIG_UG": [
                "bgp_ebb_route_storm_playbook",
                "bgp_ebb_multipath_group_oscillation_playbook",
                "bgp_ebb_igp_pnh_metric_oscillation_playbook",
                "bgp_ebb_ebgp_session_oscillation_playbook",
            ],
            "NRQEB009_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG": [
                "bgp_ebb_ebgp_route_oscillation_playbook",
                "bgp_ebb_igp_unresolvable_pnh_playbook",
            ],
            "NRQEB009_STAGE1_FULL_SCALE_TEST_CONFIG_UG": [
                "bgp_ebb_ebgp_route_oscillation_playbook",
                "bgp_ebb_ibgp_plane_session_oscillation_playbook",
                "bgp_ebb_igp_unresolvable_pnh_playbook",
                "bgp_ebb_nexthop_group_count_threshold_playbook",
            ],
        }
        stage1_names = {
            name for name in cicd_ebb_int_tc.__all__ if "_STAGE1_FULL_SCALE_" in name
        }

        self.assertEqual(set(expected_playbooks), stage1_names)
        self.assertEqual(_FY27_CANARY_NAMES, stage1_names)

        for name in sorted(stage1_names):
            config = getattr(cicd_ebb_int_tc, name)
            fy27 = name in _FY27_CANARY_NAMES
            with self.subTest(config=name, fy27=fy27):
                self.assertEqual(
                    expected_playbooks[name],
                    [playbook.name for playbook in config.playbooks or []],
                )
                (endpoint,) = config.endpoints or []
                self.assertEqual(3, len(endpoint.ixia_ports or ()))
                platform_tasks = sum(
                    task.task_name == "configure_bgpcpp_startup"
                    and _json_params(task.params).get("flags") == {"platform": "ebb"}
                    for task in config.setup_tasks or []
                )
                if fy27:
                    self.assertNotIn(
                        "DEVICE_GROUP_BGP_MON", _enabled_device_group_names(config)
                    )
                    self.assertEqual(1, platform_tasks)
                else:
                    self.assertIn(
                        "DEVICE_GROUP_BGP_MON", _enabled_device_group_names(config)
                    )
                    self.assertEqual(0, platform_tasks)

    def test_nrqeb006_ug_canary_keeps_the_whole_node_contract(self) -> None:
        """The NRQEB006 UG canary moves scale and nothing else.

        CICD-EBB-15's four-hour soak and 300-second quiescence are scale
        independent, so FY27 must not shorten either, and the four whole-node
        cases must keep their order, Update Groups, and the FY27 1,880-session
        fleet the checks are written against.
        """
        config = cicd_ebb_int_tc.NRQEB006_STAGE1_FULL_SCALE_TEST_CONFIG_UG
        playbooks = {playbook.name: playbook for playbook in config.playbooks or []}

        longevity_durations = [
            params["duration_seconds"]
            for stage in playbooks["bgp_ebb_longevity_playbook"].stages or []
            for step in stage.steps or []
            if "duration_seconds" in (params := _json_params(step.step_params))
        ]
        self.assertEqual([factory._LONGEVITY_DURATION_SECONDS], longevity_durations)
        self.assertEqual(14_400, factory._LONGEVITY_DURATION_SECONDS)

        update_group_validations = [
            _json_params(task.params).get("expect_enabled")
            for task in config.setup_tasks or []
            if task.task_name == "validate_bgpcpp_update_group_state"
        ]
        self.assertTrue(update_group_validations)
        self.assertTrue(all(update_group_validations))

        identities = [
            params["expected_peer_identity"]
            for playbook in config.playbooks or []
            for check in playbook.snapshot_checks or []
            if check.check_params is not None
            and "expected_peer_identity" in (params := _json_params(check.check_params))
        ]
        self.assertTrue(identities)
        self.assertTrue(all(len(identity) == 1_880 for identity in identities))

    def test_nrqeb009_ug_canary_keeps_the_whole_node_contract(self) -> None:
        """The NRQEB009 UG canary moves scale and nothing else.

        CICD-EBB-04, CICD-EBB-05, CICD-EBB-08 and CICD-EBB-16 keep their
        order, Update Groups and case geometry. FY27 derives the 1,880-session
        fleet, the monitor-free two-link port map, the `ebb` BGP++ platform
        task and the fy27 state guard from the scale profile rather than from
        anything restated in the lifecycle module.
        """
        config = cicd_ebb_int_tc.NRQEB009_STAGE1_FULL_SCALE_TEST_CONFIG_UG
        self.assertEqual(
            [
                "bgp_ebb_ebgp_route_oscillation_playbook",
                "bgp_ebb_ibgp_plane_session_oscillation_playbook",
                "bgp_ebb_igp_unresolvable_pnh_playbook",
                "bgp_ebb_nexthop_group_count_threshold_playbook",
            ],
            [playbook.name for playbook in config.playbooks or []],
        )

        update_group_validations = [
            _json_params(task.params).get("expect_enabled")
            for task in config.setup_tasks or []
            if task.task_name == "validate_bgpcpp_update_group_state"
        ]
        self.assertTrue(update_group_validations)
        self.assertTrue(all(update_group_validations))

        identities = [
            params["expected_peer_identity"]
            for playbook in config.playbooks or []
            for check in playbook.snapshot_checks or []
            if check.check_params is not None
            and "expected_peer_identity" in (params := _json_params(check.check_params))
        ]
        self.assertTrue(identities)
        self.assertTrue(all(len(identity) == 1_880 for identity in identities))

        session_totals = {
            value
            for path, value in _integer_leaves(json.loads(thrift_to_json(config)))
            if path[-1]
            in {
                "expected_established_sessions",
                "expected_established_session_count",
                "expected_in_scope_sessions",
            }
        }
        self.assertEqual({1_880}, session_totals)

        self.assertNotIn("DEVICE_GROUP_BGP_MON", _enabled_device_group_names(config))
        platform_tasks = sum(
            task.task_name == "configure_bgpcpp_startup"
            and _json_params(task.params).get("flags") == {"platform": "ebb"}
            for task in config.setup_tasks or []
        )
        self.assertEqual(1, platform_tasks)

        guards = _state_guard_tasks(config)
        self.assertTrue(guards)
        self.assertEqual({"setup", "teardown"}, {phase for phase, _ in guards})
        self.assertIn(
            "state_guard_arm",
            [action for phase, action in guards if phase == "setup"],
        )

        ibgp_endpoints = {
            port.endpoint
            for port in config.basic_port_configs or []
            for group in port.device_group_configs or []
            if group.enable and "IBGP" in (group.device_group_name or "")
        }
        self.assertEqual(2, len(ibgp_endpoints))

    def test_fy27_fauu_waits_for_stable_full_peer_baseline_only(self) -> None:
        def baseline_params(config: taac_types.TestConfig) -> dict[str, t.Any]:
            playbook = next(
                playbook
                for playbook in config.playbooks or []
                if playbook.name == "bgp_ebb_fauu_drain_undrain_playbook"
            )
            matches = [
                params
                for stage in playbook.stages or []
                for step in stage.steps or []
                if (params := _json_params(step.step_params)).get("custom_step_name")
                == "snapshot_bgp_restoration_baseline"
            ]
            self.assertEqual(1, len(matches))
            return matches[0]

        fy27 = baseline_params(
            cicd_ebb_int_tc.NRQEB007_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG
        )
        self.assertTrue(fy27["require_stable_baseline"])
        self.assertEqual(1880, fy27["expected_peer_count"])
        self.assertEqual(1880, len(fy27["expected_peer_addresses"]))
        self.assertEqual(
            sorted(fy27["expected_peer_addresses"]),
            fy27["expected_peer_addresses"],
        )
        self.assertEqual(480, fy27["stability_timeout_seconds"])

        fy26 = baseline_params(
            factory.create_bgp_ebb_full_scale_test_config(
                NRQEB007_ASH6,
                name="NRQEB007_STAGE1_FULL_SCALE_TEST_CONFIG_UG",
                playbooks_selected=EbbPlaneDualScaleFactoryTest._UG_FOUR,
                profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
                enable_update_group=True,
                parent_networks=EBB_PARENT_NETWORKS_IXIA03,
                next_hops=EBB_NEXT_HOPS_IXIA03,
                scale=EBB_FY26_SCALE,
            )
        )
        self.assertNotIn("require_stable_baseline", fy26)
        self.assertNotIn("expected_peer_count", fy26)
        self.assertNotIn("expected_peer_addresses", fy26)
        self.assertNotIn("stability_timeout_seconds", fy26)

    def test_fy27_route_oscillation_uses_advertise_only_threshold(self) -> None:
        def route_oscillation_params(
            config: taac_types.TestConfig,
        ) -> dict[str, t.Any]:
            playbook = next(
                playbook
                for playbook in config.playbooks or []
                if playbook.name == "bgp_ebb_ebgp_route_oscillation_playbook"
            )
            matches = [
                params
                for stage in playbook.stages or []
                for step in stage.steps or []
                if (params := _json_params(step.step_params)).get("custom_step_name")
                == "bgp_route_oscillation"
            ]
            self.assertEqual(1, len(matches))
            return matches[0]

        for config in (
            cicd_ebb_int_tc.NRQEB009_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG,
            cicd_ebb_int_tc.NRQEB009_STAGE1_FULL_SCALE_TEST_CONFIG_UG,
        ):
            with self.subTest(config=config.name):
                params = route_oscillation_params(config)
                self.assertEqual(
                    120,
                    params["advertise_transition_soft_threshold_seconds"],
                )
                self.assertNotIn("transition_soft_threshold_seconds", params)

    def test_ibgp_route_oscillation_records_late_transitions_under_a_hard_bound(
        self,
    ) -> None:
        def ibgp_params(scale: EbbScaleProfile) -> dict[str, t.Any]:
            config = factory.create_bgp_ebb_full_scale_test_config(
                NRQEB009_ASH6,
                name=f"EBB06_{scale.name}_TEST",
                playbooks_selected=["bgp_ebb_ibgp_route_oscillation_playbook"],
                profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
                parent_networks=EBB_PARENT_NETWORKS_IXIA03,
                next_hops=EBB_NEXT_HOPS_IXIA03,
                scale=scale,
            )
            (playbook,) = config.playbooks or []
            (params,) = [
                params
                for stage in playbook.stages or []
                for step in stage.steps or []
                if (params := _json_params(step.step_params)).get("custom_step_name")
                == "bgp_route_oscillation"
            ]
            return params

        fy27 = ibgp_params(EBB_FY27_SCALE)
        self.assertIs(False, fy27["transition_sla_blocking"])
        self.assertEqual(120, fy27["advertise_transition_soft_threshold_seconds"])
        self.assertEqual(360, fy27["transition_hard_timeout_seconds"])
        fy26 = ibgp_params(EBB_FY26_SCALE)
        self.assertIs(False, fy26["transition_sla_blocking"])
        self.assertNotIn("transition_hard_timeout_seconds", fy26)
        self.assertNotIn("advertise_transition_soft_threshold_seconds", fy26)

    def test_non_fy26_forces_ebb_platform_before_bgpcpp_enable(self) -> None:
        topology = _compiled_topology()
        with mock.patch.object(factory, "ebb_topology", return_value=topology):
            config = factory.create_bgp_ebb_full_scale_test_config(
                _inventory(),
                name="FY27_PLATFORM_TEST",
                profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
                scale=EBB_FY27_SCALE,
                setup_only=True,
            )

        setup_tasks = list(config.setup_tasks or [])
        params = [json.loads(task.params.json_params or "{}") for task in setup_tasks]
        platform_indices = [
            index
            for index, (task, task_params) in enumerate(zip(setup_tasks, params))
            if task.task_name == "configure_bgpcpp_startup"
            and task_params.get("flags") == {"platform": "ebb"}
        ]
        bgpcpp_enable_indices = [
            index
            for index, (task, task_params) in enumerate(zip(setup_tasks, params))
            if task.task_name == "arista_daemon_control"
            and task_params.get("daemon_name") == "Bgpcpp"
            and task_params.get("action") == "enable"
        ]

        self.assertEqual(1, len(platform_indices))
        self.assertEqual(1, len(bgpcpp_enable_indices))
        self.assertEqual(platform_indices[0] + 1, bgpcpp_enable_indices[0])
        self.assertTrue(params[platform_indices[0]]["use_managed_shell"])

    def test_fy27_route_storm_builds_with_dual_link_scale_geometry(self) -> None:
        config = factory.create_bgp_ebb_full_scale_test_config(
            NRQEB009_ASH6,
            name="FY27_ROUTE_STORM_TEST",
            playbooks_selected=["bgp_ebb_route_storm_playbook"],
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=EBB_FY27_SCALE,
        )

        self.assertEqual(
            ["bgp_ebb_route_storm_playbook"],
            [playbook.name for playbook in config.playbooks or []],
        )
        playbook = (config.playbooks or [])[0]
        route_storm_payloads = [
            payload
            for stage in playbook.stages or []
            for step in stage.steps
            if step.step_params is not None
            and (payload := json.loads(step.step_params.json_params or "{}")).get(
                "custom_step_name"
            )
            == "bgp_route_storm"
        ]
        self.assertEqual(1, len(route_storm_payloads))
        payload = route_storm_payloads[0]
        self.assertEqual(100, payload["peer_count_per_plane"])
        self.assertEqual(1_000, payload["routes_per_peer"])
        self.assertEqual([0, 16, 33, 49, 66, 82, 99], payload["selected_peer_rows"])
        self.assertEqual(15_000, payload["heavy_route_batch_rows"])
        self.assertEqual(
            NRQEB009_ASH6.ixia_ports[1][0],
            payload["ixia_interface_mimic_ibgp"],
        )
        self.assertIn(
            NRQEB009_ASH6.ixia_ports[2][0],
            config.endpoints[0].ixia_ports or [],
        )

    def test_non_fy26_cpu_and_rss_periodics_are_observe_only(self) -> None:
        def periodic(key: str) -> taac_types.PeriodicTask:
            return taac_types.PeriodicTask(
                name=key,
                interval=60,
                task=taac_types.Task(
                    task_name="counter_utilization",
                    params=taac_types.Params(
                        json_params=json.dumps(
                            {"hostname": "bag012.ash6", "key": key, "threshold": 1}
                        )
                    ),
                ),
                retryable=False,
                terminate_on_error=False,
            )

        playbook = taac_types.Playbook(
            name="OBSERVE_ONLY_TEST",
            periodic_tasks=[
                periodic("bgpd.process.cpu.percent"),
                periodic("bgpd.process.memory.rss.bytes"),
                periodic("other.counter"),
            ],
        )
        updated = factory._observe_only_cpu_rss_periodic_tasks(playbook)
        params = [
            json.loads(periodic_task.task.params.json_params or "{}")
            for periodic_task in updated.periodic_tasks or []
        ]

        self.assertTrue(params[0]["observe_only"])
        self.assertTrue(params[1]["observe_only"])
        self.assertNotIn("observe_only", params[2])

    def test_fy26_does_not_add_platform_startup_task(self) -> None:
        topology = _compiled_topology()
        with mock.patch.object(factory, "ebb_topology", return_value=topology):
            config = factory.create_bgp_ebb_full_scale_test_config(
                _inventory(),
                name="FY26_PLATFORM_COMPATIBILITY_TEST",
                setup_only=True,
            )

        platform_tasks = [
            task
            for task in config.setup_tasks or []
            if task.task_name == "configure_bgpcpp_startup"
            and json.loads(task.params.json_params or "{}").get("flags")
            == {"platform": "ebb"}
        ]
        self.assertEqual([], platform_tasks)

    def test_openr_mode_owns_testbed_isolation_policy(self) -> None:
        for profile, expected_bypass in (
            (BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R, True),
            (BgpPlusPlusProfile.BGP_PLUS_PLUS_WITHOUT_OPEN_R, False),
        ):
            with self.subTest(profile=profile):
                topology = _compiled_topology()
                with mock.patch.object(factory, "ebb_topology", return_value=topology):
                    config = factory.create_bgp_ebb_full_scale_test_config(
                        _inventory(),
                        name="ISOLATION_POLICY_TEST",
                        profile=profile,
                        setup_only=True,
                    )

                self.assertEqual(
                    expected_bypass,
                    TESTBED_ISOLATION_BYPASS_TAG in (config.tags or ()),
                )

    def test_ixia_bgp_high_scale_route_mode_is_opt_in(self) -> None:
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                topology = _compiled_topology()
                with mock.patch.object(factory, "ebb_topology", return_value=topology):
                    config = factory.create_bgp_ebb_full_scale_test_config(
                        _inventory(),
                        name="HIGH_SCALE_ROUTE_MODE_TEST",
                        scale=EBB_FY27_SCALE,
                        setup_only=True,
                        ixia_bgp_high_scale_route_mode=enabled,
                    )

                self.assertEqual(
                    enabled,
                    IXIA_BGP_HIGH_SCALE_ROUTE_MODE_TAG in (config.tags or ()),
                )
                self.assertIn(TESTBED_ISOLATION_BYPASS_TAG, config.tags or ())

    def test_only_nrqeb006_enables_ixia_bgp_high_scale_route_mode(self) -> None:
        for name in cicd_ebb_int_tc.__all__:
            config = getattr(cicd_ebb_int_tc, name)
            with self.subTest(config=config.name):
                self.assertEqual(
                    name.startswith("NRQEB006_STAGE1_FULL_SCALE_TEST_CONFIG"),
                    IXIA_BGP_HIGH_SCALE_ROUTE_MODE_TAG in (config.tags or ()),
                )

    def test_all_ebb_playbooks_use_bound_bgp_mon_network(self) -> None:
        bgp_mon_parent_network = "2401:db00:e50d:44:a"
        inventory = _inventory()
        inventory.ixia_ports = [("Ethernet1",), ("Ethernet2",)]
        bound = t.cast(
            BoundTopology,
            SimpleNamespace(
                device_config=SimpleNamespace(
                    fibagent_bgp_nhg_watermark_high=1000,
                    fibagent_bgp_nhg_watermark_low=1000,
                    openr_mode=OpenRMode.STANDALONE,
                ),
                parent_networks={"bgpmon_v6": bgp_mon_parent_network},
                resolve_openr_injection_plan=lambda: _FY26_INJECTION,
            ),
        )
        builders = {
            name: mock.Mock(return_value=taac_types.Playbook(name=name))
            for name in _EBB_PLAYBOOK_BUILDERS
        }
        with (
            mock.patch.multiple(factory, **builders),
            mock.patch.object(
                factory,
                "_ebb_fauu_capture_kwargs",
                return_value={"tcp_dump_capture_interface_ibgp": "Ethernet2"},
            ),
            mock.patch.object(
                factory,
                "_ebb_plane_capture_kwargs",
                return_value={"tcp_dump_capture_interface_ibgp": "Ethernet2"},
            ),
            mock.patch.object(
                factory,
                "_ebb_route_count_histogram_by_afi",
                return_value={"ipv4": {}, "ipv6": {}},
            ),
            mock.patch.object(
                factory,
                "_ebb_peer_prefix_exclusion_blocks_by_pool",
                return_value={
                    "ROUTE.POOL[V4]": [],
                    "ROUTE+POOL(V6)": [],
                },
            ),
            mock.patch.object(
                factory,
                "_ebb_automation_contract",
                return_value=self._AUTOMATION,
            ),
            mock.patch.object(factory, "_nhg_storm_ixia_items", return_value={}),
            mock.patch.object(
                factory, "ebb_ibgp_route_next_hop_starts", return_value={}
            ),
            mock.patch.object(factory, "build_expected_peer_identity", return_value={}),
            mock.patch.object(factory, "_openr_owner_kv_link", return_value={}),
            mock.patch.object(factory, "_openr_helper_kv_link", return_value={}),
        ):
            playbooks = factory._get_bgp_ebb_full_scale_playbooks(
                inventory,
                profile=factory.DEFAULT_PROFILE,
                bound=bound,
                ebgp_prefix_count=850,
                selected_tc7_playbooks=set(),
            )

        self.assertEqual(len(_EBB_PLAYBOOK_BUILDERS), len(playbooks))
        for name, builder in builders.items():
            with self.subTest(builder=name):
                self.assertEqual(
                    bgp_mon_parent_network,
                    builder.call_args.kwargs["bgp_mon_parent_network"],
                )

    def test_canary_cases_use_paired_canonical_bgp_mon_network(self) -> None:
        inventory = _inventory()
        inventory.ixia_ports = [("Ethernet1",), ("Ethernet2",)]
        canonical_pairs = (
            (
                "BAG/IXIA11",
                EBB_PARENT_NETWORKS,
                "2401:db00:e50d:22:a",
                "2401:db00:e50d:44:a",
                EBB_OPENR_INJECTED_START_IPV4S,
                EBB_OPENR_INJECTED_START_IPV6S,
            ),
            (
                "NRQ/IXIA03",
                EBB_PARENT_NETWORKS_IXIA03,
                "2401:db00:e50d:44:a",
                "2401:db00:e50d:22:a",
                EBB_OPENR_INJECTED_START_IPV4S_IXIA03,
                EBB_OPENR_INJECTED_START_IPV6S_IXIA03,
            ),
        )

        for (
            profile,
            parent_networks,
            expected,
            forbidden,
            start_ipv4s,
            start_ipv6s,
        ) in canonical_pairs:
            with self.subTest(profile=profile):
                self.assertEqual(expected, parent_networks["bgpmon_v6"])
                self.assertNotEqual(forbidden, parent_networks["bgpmon_v6"])
                bound = t.cast(
                    BoundTopology,
                    SimpleNamespace(
                        device_config=SimpleNamespace(
                            fibagent_bgp_nhg_watermark_high=1000,
                            fibagent_bgp_nhg_watermark_low=1000,
                            openr_mode=OpenRMode.STANDALONE,
                        ),
                        parent_networks=parent_networks,
                        resolve_openr_injection_plan=lambda plan=OpenRInjectionPlan(
                            start_ipv4s=tuple(start_ipv4s),
                            start_ipv6s=tuple(start_ipv6s),
                            count=EBB_FY26_SCALE.he_sites_per_range,
                            step=EBB_FY26_SCALE.next_hop_step,
                        ): plan,
                    ),
                )
                builders = {
                    name: mock.Mock(return_value=taac_types.Playbook(name=name))
                    for name in _EBB_PLAYBOOK_BUILDERS
                }
                with (
                    mock.patch.multiple(factory, **builders),
                    mock.patch.object(
                        factory,
                        "_ebb_fauu_capture_kwargs",
                        return_value={"tcp_dump_capture_interface_ibgp": "Ethernet2"},
                    ),
                    mock.patch.object(
                        factory,
                        "_ebb_plane_capture_kwargs",
                        return_value={"tcp_dump_capture_interface_ibgp": "Ethernet2"},
                    ),
                    mock.patch.object(
                        factory,
                        "_ebb_route_count_histogram_by_afi",
                        return_value={"ipv4": {}, "ipv6": {}},
                    ),
                    mock.patch.object(
                        factory,
                        "_ebb_peer_prefix_exclusion_blocks_by_pool",
                        return_value={
                            "ROUTE.POOL[V4]": [],
                            "ROUTE+POOL(V6)": [],
                        },
                    ),
                    mock.patch.object(
                        factory,
                        "_ebb_automation_contract",
                        return_value=self._AUTOMATION,
                    ),
                    mock.patch.object(
                        factory, "_nhg_storm_ixia_items", return_value={}
                    ),
                    mock.patch.object(
                        factory, "ebb_ibgp_route_next_hop_starts", return_value={}
                    ),
                    mock.patch.object(
                        factory, "build_expected_peer_identity", return_value={}
                    ),
                    mock.patch.object(factory, "_openr_owner_kv_link", return_value={}),
                    mock.patch.object(
                        factory, "_openr_helper_kv_link", return_value={}
                    ),
                ):
                    factory._get_bgp_ebb_full_scale_playbooks(
                        inventory,
                        profile=factory.DEFAULT_PROFILE,
                        bound=bound,
                        ebgp_prefix_count=850,
                        selected_tc7_playbooks=set(),
                    )

                for catalog_id, builder_name in _BGP_MON_CANARY_BUILDERS.items():
                    with self.subTest(profile=profile, catalog_id=catalog_id):
                        configured = builders[builder_name].call_args.kwargs[
                            "bgp_mon_parent_network"
                        ]
                        self.assertEqual(expected, configured)
                        self.assertNotEqual(forbidden, configured)

                for builder_name in _PNH_RANGE_BUILDERS:
                    with self.subTest(profile=profile, builder=builder_name):
                        kwargs = builders[builder_name].call_args.kwargs
                        self.assertEqual(start_ipv4s, kwargs["ibgp_pnh_start_ipv4s"])
                        self.assertEqual(start_ipv6s, kwargs["ibgp_pnh_start_ipv6s"])

                for builder_name in _PNH_START_LIST_BUILDERS:
                    with self.subTest(profile=profile, builder=builder_name):
                        kwargs = builders[builder_name].call_args.kwargs
                        self.assertEqual(list(start_ipv4s), kwargs["start_ipv4s"])
                        self.assertEqual(list(start_ipv6s), kwargs["start_ipv6s"])

                unresolvable_kwargs = builders[
                    "get_bgp_ebb_igp_unresolvable_pnh_playbook"
                ].call_args.kwargs
                self.assertEqual([start_ipv4s[0]], unresolvable_kwargs["start_ipv4s"])
                self.assertEqual([start_ipv6s[0]], unresolvable_kwargs["start_ipv6s"])
                self.assertEqual(
                    list(start_ipv4s),
                    unresolvable_kwargs["restore_start_ipv4s"],
                )
                self.assertEqual(
                    list(start_ipv6s),
                    unresolvable_kwargs["restore_start_ipv6s"],
                )

    def test_full_scale_rejects_missing_bgp_mon_network(self) -> None:
        inventory = _inventory()
        inventory.ixia_ports = [("Ethernet1",), ("Ethernet2",)]
        bound = t.cast(
            BoundTopology,
            SimpleNamespace(
                device_config=SimpleNamespace(
                    fibagent_bgp_nhg_watermark_high=1000,
                    fibagent_bgp_nhg_watermark_low=1000,
                    openr_mode=OpenRMode.STANDALONE,
                ),
                parent_networks={},
                resolve_openr_injection_plan=lambda: _FY26_INJECTION,
            ),
        )

        with (
            mock.patch.object(
                factory,
                "_ebb_automation_contract",
                return_value=self._AUTOMATION,
            ),
            self.assertRaisesRegex(ValueError, "missing required bgpmon_v6"),
        ):
            factory._get_bgp_ebb_full_scale_playbooks(
                inventory,
                profile=factory.DEFAULT_PROFILE,
                bound=bound,
                ebgp_prefix_count=850,
                selected_tc7_playbooks=set(),
            )

    def test_canonical_route_contract_is_derived_per_afi(self) -> None:
        bound = _bound_shape(850)

        self.assertEqual(
            {
                "ipv4": {720: 50, 750: 90},
                "ipv6": {720: 50, 750: 90},
            },
            factory._ebb_route_count_histogram_by_afi(bound, 750),
        )
        self.assertEqual(
            {
                "ipv4": {816: 50, 850: 90},
                "ipv6": {816: 50, 850: 90},
            },
            factory._ebb_route_count_histogram_by_afi(bound, 850),
        )

    def test_route_histogram_unions_overlapping_exclusion_blocks(self) -> None:
        bound = _bound_shape(850)
        groups: list[t.Any] = list(bound.device_groups)
        first_uplink_index = next(
            index for index, group in enumerate(groups) if group.role == "uplink"
        )
        first_uplink = groups[first_uplink_index]
        advertisement = first_uplink.prefix_advertisements[0].spec
        groups[first_uplink_index] = SimpleNamespace(
            role=first_uplink.role,
            afi=first_uplink.afi,
            peer_count=first_uplink.peer_count,
            prefix_advertisements=[
                SimpleNamespace(
                    spec=SimpleNamespace(
                        allocation=advertisement.allocation,
                        peer_prefix_activation=SimpleNamespace(
                            exclusion_blocks=(
                                SimpleNamespace(
                                    prefix_start_index=10,
                                    prefix_count=10,
                                    peer_indices=(0,),
                                ),
                                SimpleNamespace(
                                    prefix_start_index=15,
                                    prefix_count=10,
                                    peer_indices=(0,),
                                ),
                            )
                        ),
                    )
                )
            ],
        )
        overlapping_bound = t.cast(BoundTopology, SimpleNamespace(device_groups=groups))

        histogram = factory._ebb_route_count_histogram_by_afi(overlapping_bound, 850)

        afi = "ipv4" if first_uplink.afi == "v4" else "ipv6"
        self.assertEqual({835: 1, 850: 139}, histogram[afi])

    def test_route_histogram_rejects_out_of_range_exclusion_peer(self) -> None:
        bound = _bound_shape(850)
        groups: list[t.Any] = list(bound.device_groups)
        first_uplink_index = next(
            index for index, group in enumerate(groups) if group.role == "uplink"
        )
        first_uplink = groups[first_uplink_index]
        advertisement = first_uplink.prefix_advertisements[0].spec
        groups[first_uplink_index] = SimpleNamespace(
            role=first_uplink.role,
            afi=first_uplink.afi,
            name="uplink-with-invalid-exclusion",
            peer_count=first_uplink.peer_count,
            prefix_advertisements=[
                SimpleNamespace(
                    spec=SimpleNamespace(
                        allocation=advertisement.allocation,
                        peer_prefix_activation=SimpleNamespace(
                            exclusion_blocks=(
                                SimpleNamespace(
                                    prefix_start_index=750,
                                    prefix_count=4,
                                    peer_indices=(first_uplink.peer_count,),
                                ),
                            )
                        ),
                    )
                )
            ],
        )
        invalid_bound = t.cast(BoundTopology, SimpleNamespace(device_groups=groups))

        with self.assertRaisesRegex(ValueError, "indices outside"):
            factory._ebb_route_count_histogram_by_afi(invalid_bound, 850)

    def test_canonical_exclusion_blocks_are_keyed_by_prefix_pool(self) -> None:
        blocks_by_pool = factory._ebb_peer_prefix_exclusion_blocks_by_pool(
            _bound_shape(850)
        )

        self.assertEqual(
            {"PREFIX_POOL_IPV4_EBGP", "PREFIX_POOL_IPV6_EBGP"},
            set(blocks_by_pool),
        )
        for blocks in blocks_by_pool.values():
            self.assertEqual(50, len(blocks))
            self.assertEqual(
                {
                    "prefix_start_index": 750,
                    "prefix_count": 4,
                    "peer_indices": [90, 91],
                },
                blocks[25],
            )

    def test_exclusion_blocks_reject_duplicate_prefix_pool_names(self) -> None:
        bound = _bound_shape(850)
        uplink_groups = [
            group for group in bound.device_groups if group.role == "uplink"
        ]
        first_spec = uplink_groups[0].prefix_advertisements[0].spec
        second_spec = uplink_groups[1].prefix_advertisements[0].spec
        duplicate_bound = t.cast(
            BoundTopology,
            SimpleNamespace(
                device_groups=[
                    SimpleNamespace(
                        role="uplink",
                        prefix_advertisements=[SimpleNamespace(spec=first_spec)],
                    ),
                    SimpleNamespace(
                        role="uplink",
                        prefix_advertisements=[
                            SimpleNamespace(
                                spec=SimpleNamespace(
                                    legacy_ixia_name=first_spec.legacy_ixia_name,
                                    peer_prefix_activation=(
                                        second_spec.peer_prefix_activation
                                    ),
                                )
                            )
                        ],
                    ),
                ]
            ),
        )

        with self.assertRaisesRegex(ValueError, "duplicate eBGP IXIA prefix-pool name"):
            factory._ebb_peer_prefix_exclusion_blocks_by_pool(duplicate_bound)

    def test_ebb12_oracle_keys_must_match_bound_automation_contract(self) -> None:
        histograms = {
            "ipv4": {720: 50, 750: 90},
            "ipv6": {720: 50, 750: 90},
        }
        blocks = {
            "ROUTE.POOL[V4]": [],
            "ROUTE+POOL(V6)": [],
        }
        factory._validate_ebb12_automation_oracles(
            self._AUTOMATION,
            histograms,
            histograms,
            blocks,
        )

        with self.assertRaisesRegex(ValueError, "route-count AFIs"):
            factory._validate_ebb12_automation_oracles(
                self._AUTOMATION,
                {"ipv4": histograms["ipv4"]},
                histograms,
                blocks,
            )
        with self.assertRaisesRegex(ValueError, "exclusion-block pools"):
            factory._validate_ebb12_automation_oracles(
                self._AUTOMATION,
                histograms,
                histograms,
                {"WRONG": []},
            )

    def test_setup_only_compiles_canonical_topology_without_playbooks(self) -> None:
        topology = _compiled_topology()
        with (
            mock.patch.object(
                factory, "ebb_topology", return_value=topology
            ) as topology_builder,
            mock.patch.object(
                factory, "_get_bgp_ebb_full_scale_playbooks"
            ) as playbook_builder,
        ):
            config = factory.create_bgp_ebb_full_scale_test_config(
                _inventory(),
                name="BAG012_DIVERSE_SETUP_ONLY",
                setup_only=True,
            )

        self.assertEqual([], list(config.playbooks))
        topology_builder.assert_called_once()
        playbook_builder.assert_not_called()
        self.assertEqual(750, topology_builder.call_args.kwargs["ebgp_prefix_count"])
        self.assertFalse(topology_builder.call_args.kwargs["route_storm_shards"])
        topology.bind_to_inventory.assert_called_once()

    def test_setup_only_rejects_any_playbook_selector(self) -> None:
        for selection in ([], [_C16_PLAYBOOK]):
            with self.subTest(selection=selection):
                with self.assertRaisesRegex(
                    ValueError, "setup_only requires playbooks_selected=None"
                ):
                    factory.create_bgp_ebb_full_scale_test_config(
                        _inventory(),
                        name="INVALID_SETUP_ONLY",
                        playbooks_selected=selection,
                        setup_only=True,
                    )

    def test_c16_uses_canonical_diverse_topology(self) -> None:
        topology = _compiled_topology()
        playbook = taac_types.Playbook(name=_C16_PLAYBOOK)
        with (
            mock.patch.object(
                factory, "ebb_topology", return_value=topology
            ) as topology_builder,
            mock.patch.object(
                factory,
                "_get_bgp_ebb_full_scale_playbooks",
                return_value=[playbook],
            ) as playbook_builder,
        ):
            config = factory.create_bgp_ebb_full_scale_test_config(
                _inventory(),
                name="BAG012_DIVERSE_C16",
                playbooks_selected=[_C16_PLAYBOOK],
            )

        self.assertEqual([_C16_PLAYBOOK], [item.name for item in config.playbooks])
        topology_builder.assert_called_once()
        playbook_builder.assert_called_once()
        self.assertFalse(topology_builder.call_args.kwargs["route_storm_shards"])

    def test_runtime_update_uses_canonical_850_prefix_inventory(self) -> None:
        topology = _compiled_topology()
        playbook_name = "bgp_ebb_route_registry_runtime_update_playbook"
        playbook = taac_types.Playbook(name=playbook_name)
        with (
            mock.patch.object(
                factory, "ebb_topology", return_value=topology
            ) as topology_builder,
            mock.patch.object(
                factory,
                "_get_bgp_ebb_full_scale_playbooks",
                return_value=[playbook],
            ),
        ):
            config = factory.create_bgp_ebb_full_scale_test_config(
                _inventory(),
                name="BAG010_RUNTIME_UPDATE",
                playbooks_selected=[playbook_name],
            )

        self.assertEqual([playbook_name], [item.name for item in config.playbooks])
        self.assertEqual(850, topology_builder.call_args.kwargs["ebgp_prefix_count"])


class EbbMultipathOscillationDualScaleFactoryTest(unittest.TestCase):
    _PLAYBOOK = "bgp_ebb_multipath_group_oscillation_playbook"

    @classmethod
    def _config(cls, scale: EbbScaleProfile) -> taac_types.TestConfig:
        return factory.create_bgp_ebb_full_scale_test_config(
            NRQEB008_ASH6,
            name=f"MULTIPATH_{scale.name}",
            playbooks_selected=[cls._PLAYBOOK],
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            enable_update_group=False,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=scale,
        )

    @staticmethod
    def _workload_params(config: taac_types.TestConfig) -> dict[str, t.Any]:
        payloads = []
        for playbook in config.playbooks or []:
            for stage in playbook.stages or []:
                for step in stage.steps or []:
                    payload = _json_params(step.step_params)
                    if payload.get("custom_step_name") == "bgp_multipath_oscillation":
                        payloads.append(payload)
        if len(payloads) != 1:
            raise AssertionError(f"expected one multipath workload, got {payloads}")
        return payloads[0]

    def test_fy26_output_matches_legacy_monitor_defaults(self) -> None:
        builder = factory.get_bgp_ebb_multipath_group_oscillation_playbook
        with mock.patch.object(factory, builder.__name__, wraps=builder) as wrapped:
            config = self._config(EBB_FY26_SCALE)

        kwargs = wrapped.call_args.kwargs
        legacy_kwargs = dict(kwargs)
        legacy_kwargs.pop("exclude_bgp_mon")
        self.assertEqual(builder(**legacy_kwargs), builder(**kwargs))
        self.assertTrue(kwargs["exclude_bgp_mon"])
        self.assertEqual(
            EBB_PARENT_NETWORKS_IXIA03["bgpmon_v6"],
            kwargs["bgp_mon_parent_network"],
        )
        self.assertEqual(1272, kwargs["expected_established_sessions"])
        self.assertEqual(63, kwargs["ibgp_pnh_count"])
        self.assertIn("DEVICE_GROUP_BGP_MON", _enabled_device_group_names(config))

    def test_fy27_derives_140_peer_monitor_free_dynamic_cohorts(self) -> None:
        builder = factory.get_bgp_ebb_multipath_group_oscillation_playbook
        with mock.patch.object(factory, builder.__name__, wraps=builder) as wrapped:
            config = self._config(EBB_FY27_SCALE)

        kwargs = wrapped.call_args.kwargs
        self.assertFalse(kwargs["exclude_bgp_mon"])
        self.assertIsNone(kwargs["bgp_mon_parent_network"])
        self.assertEqual(1880, kwargs["expected_established_sessions"])
        self.assertEqual(100, kwargs["ibgp_pnh_count"])
        self.assertNotIn("DEVICE_GROUP_BGP_MON", _enabled_device_group_names(config))
        workload = self._workload_params(config)
        self.assertEqual(
            {
                "ipv4_peer_regex": "^BGP_PEER_IPV4_EBGP$",
                "ipv6_peer_regex": "^BGP_PEER_IPV6_EBGP$",
                "ipv4_session_count": 140,
                "ipv6_session_count": 140,
                "prefix_subnets": [],
                "probe_prefixes_per_afi": 2,
            },
            {
                key: workload[key]
                for key in (
                    "ipv4_peer_regex",
                    "ipv6_peer_regex",
                    "ipv4_session_count",
                    "ipv6_session_count",
                    "prefix_subnets",
                    "probe_prefixes_per_afi",
                )
            },
        )


class StuckIxiaSessionRecoveryTest(unittest.TestCase):
    @staticmethod
    def _last_custom_step_name(playbook: taac_types.Playbook) -> str | None:
        step_params = (playbook.setup_steps or [])[-1].step_params
        if step_params is None:
            return None
        return json.loads(step_params.json_params or "{}").get("custom_step_name")

    def test_active_peer_cases_end_setup_with_session_recovery(self) -> None:
        """A stuck IXIA peer held back End-of-RIB and failed convergence on
        nrqeb006, so each case that starts with peers up must recover them
        after its own setup."""
        for config in (
            cicd_ebb_int_tc.NRQEB006_STAGE1_FULL_SCALE_TEST_CONFIG_UG,
            cicd_ebb_int_tc.NRQEB009_STAGE1_FULL_SCALE_TEST_CONFIG_UG,
        ):
            for playbook in config.playbooks or []:
                if playbook.name == "bgp_ebb_cold_start_playbook":
                    continue
                with self.subTest(config=config.name, playbook=playbook.name):
                    step_params = (playbook.setup_steps or [])[-1].step_params
                    assert step_params is not None
                    params = json.loads(step_params.json_params or "{}")
                    self.assertEqual(
                        "bgp_ixia_session_recovery", params["custom_step_name"]
                    )
                    self.assertEqual("^BGP_PEER_", params["ixia_bgp_peer_regex"])

    def test_cold_start_skips_session_recovery(self) -> None:
        """Cold start disables every IXIA device group in setup, so requiring
        established peers there failed the case before it ran."""
        cold_start = next(
            playbook
            for playbook in cicd_ebb_int_tc.NRQEB006_STAGE1_FULL_SCALE_TEST_CONFIG_UG.playbooks
            or []
            if playbook.name == "bgp_ebb_cold_start_playbook"
        )
        self.assertNotEqual(
            "bgp_ixia_session_recovery", self._last_custom_step_name(cold_start)
        )


def _json_params(params: taac_types.Params | None) -> dict[str, t.Any]:
    return json.loads((params.json_params if params else None) or "{}")


def _is_gateway_gate(params: taac_types.Params | None) -> bool:
    return (
        _json_params(params).get("api_name") == "refresh_and_verify_gateway_resolution"
    )


def _gate_device_group_names(params: taac_types.Params | None) -> list[str]:
    return json.loads(_json_params(params)["args_json"])["device_group_names"]


def _enabled_device_groups(
    config: taac_types.TestConfig,
) -> list[taac_types.DeviceGroupConfig]:
    return [
        device_group
        for port_config in config.basic_port_configs or []
        for device_group in port_config.device_group_configs or []
        if device_group.enable
    ]


def _enabled_device_group_names(config: taac_types.TestConfig) -> list[str]:
    return [
        device_group.device_group_name or ""
        for device_group in _enabled_device_groups(config)
    ]


def _bgp_peer_names(device_group: taac_types.DeviceGroupConfig) -> list[str]:
    return [
        bgp_config.bgp_peer_name or ""
        for bgp_config in (device_group.v4_bgp_config, device_group.v6_bgp_config)
        if bgp_config is not None
    ]


_COLD_START_PLAYBOOK = "bgp_ebb_cold_start_playbook"
_FY27_CANARY_NAMES = frozenset(
    {
        "NRQEB006_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG",
        "NRQEB006_STAGE1_FULL_SCALE_TEST_CONFIG_UG",
        "NRQEB007_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG",
        "NRQEB007_STAGE1_FULL_SCALE_TEST_CONFIG_UG",
        "NRQEB008_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG",
        "NRQEB008_STAGE1_FULL_SCALE_TEST_CONFIG_UG",
        "NRQEB009_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG",
        "NRQEB009_STAGE1_FULL_SCALE_TEST_CONFIG_UG",
    }
)

# Every registered TestConfig the gateway gates change. The golden manifest
# skips NRQEB006_STAGE1_FULL_SCALE_TEST_CONFIG_UG.
_GATED_FULL_SCALE_CONFIGS: tuple[tuple[ModuleType, str], ...] = (
    (cicd_ebb_int_tc, "NRQEB006_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG"),
    (cicd_ebb_int_tc, "NRQEB006_STAGE1_FULL_SCALE_TEST_CONFIG_UG"),
    (cicd_ebb_int_tc, "NRQEB007_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG"),
    (cicd_ebb_int_tc, "NRQEB007_STAGE1_FULL_SCALE_TEST_CONFIG_UG"),
    (cicd_ebb_int_tc, "NRQEB008_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG"),
    (cicd_ebb_int_tc, "NRQEB008_STAGE1_FULL_SCALE_TEST_CONFIG_UG"),
    (cicd_ebb_int_tc, "NRQEB009_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG"),
    (cicd_ebb_int_tc, "NRQEB009_STAGE1_FULL_SCALE_TEST_CONFIG_UG"),
    (
        adhoc_fibagent_qualification_traffic,
        "NRQEB009_EBB16_FIBAGENT_QUALIFICATION_TRAFFIC_UG_ADHOC",
    ),
)


def _gated_full_scale_configs() -> dict[str, taac_types.TestConfig]:
    return {name: getattr(module, name) for module, name in _GATED_FULL_SCALE_CONFIGS}


class SetupEosFastFailoverTest(unittest.TestCase):
    @staticmethod
    def _fast_failover_commands(
        tasks: t.Iterable[taac_types.Task],
    ) -> list[tuple[str, str | None, str]]:
        return [
            (task.task_name, task.hostname, command)
            for task in tasks
            for command in _json_params(task.params).get("cmds", [])
            if "hardware next-hop fast-failover" in command
            or "ecmp shrinkage disabled" in command
        ]

    _EXPECTED_COMMAND = (
        "configure\n"
        "router general\n"
        "  hardware next-hop fast-failover\n"
        "    ecmp shrinkage disabled\n"
        "end"
    )

    def _assert_once_on_dut(self, config: taac_types.TestConfig) -> None:
        dut = next(endpoint.name for endpoint in config.endpoints or [] if endpoint.dut)
        self.assertEqual(
            self._fast_failover_commands(config.setup_tasks or []),
            [("run_commands_on_shell", dut, self._EXPECTED_COMMAND)],
        )

    def test_full_scale_setup_disables_ecmp_shrinkage_once(self) -> None:
        for config in _gated_full_scale_configs().values():
            with self.subTest(config=config.name):
                self._assert_once_on_dut(config)

    def test_full_scale_ecmp_shrinkage_is_default_without_factory_override(
        self,
    ) -> None:
        compiled = (
            ebb_topology(
                scale=EBB_FY26_SCALE,
                openr_mode=OpenRMode.NONE,
                include_bgpmon=False,
            )
            .bind_to_inventory(
                physical_inventory=EB03_LAB_ASH6,
                port_map=EBB_PORT_MAP,
                parent_networks=EBB_PARENT_NETWORKS,
                peer_groups=EBB_PEER_GROUPS,
                as_numbers=EBB_AS_NUMBERS,
            )
            .compile()
        )
        self.assertEqual(
            self._fast_failover_commands(compiled.setup_tasks),
            [
                (
                    "run_commands_on_shell",
                    EB03_LAB_ASH6.device_name,
                    self._EXPECTED_COMMAND,
                )
            ],
        )

    def test_characteristic_setup_disables_ecmp_shrinkage_once(self) -> None:
        for name in cicd_ebb_int_tc.__all__:
            if "_STAGE1_FULL_SCALE_" not in name:
                with self.subTest(config=name):
                    self._assert_once_on_dut(getattr(cicd_ebb_int_tc, name))


def _gateless_namespace(module: ModuleType) -> dict[str, t.Any]:
    """Re-run `module` with no device group named for either gateway gate.

    `runpy` builds the configs in a fresh namespace and leaves `sys.modules`
    untouched.
    """
    with mock.patch.object(
        factory, "_enabled_ixia_device_group_names", return_value=[]
    ):
        return runpy.run_module(module.__name__)


def _without_gateway_gates(config: taac_types.TestConfig) -> taac_types.TestConfig:
    """Strip the IXIA gateway-resolution gates.

    The BGP++ lifecycle convergence gate is deliberately not stripped: it is
    scoped by the peer population rather than by the gateway list, so the
    gate-free build carries it too and it must compare equal on both sides.
    """
    return config(
        setup_tasks=[
            task
            for task in config.setup_tasks or []
            if not _is_gateway_gate(task.params)
        ],
        playbooks=[
            playbook
            if playbook.stages is None
            else playbook(
                stages=[
                    stage(
                        steps=[
                            step
                            for step in stage.steps
                            if not _is_gateway_gate(step.step_params)
                        ]
                    )
                    for stage in playbook.stages
                ]
            )
            for playbook in config.playbooks or []
        ],
    )


class GatewayResolutionGateTest(unittest.TestCase):
    """The setup NS precedes the DUT interface IP configuration, and cold start
    re-enables every IXIA device group, so full-scale setup and the cold-start
    enable must each re-resolve every IXIA gateway before BGP needs it."""

    def test_setup_without_ixia_device_groups_adds_no_gate(self) -> None:
        topology = _compiled_topology()
        compiled = topology.bind_to_inventory.return_value.compile.return_value
        compiled.basic_port_configs = []
        with mock.patch.object(factory, "ebb_topology", return_value=topology):
            config = factory.create_bgp_ebb_full_scale_test_config(
                _inventory(), name="NO_IXIA_DEVICE_GROUPS", setup_only=True
            )

        self.assertEqual(
            ["interface_ip_configuration", "arista_daemon_control"],
            [task.task_name for task in config.setup_tasks or []],
        )

    def test_ixia_device_groups_without_gate_anchors_fail_construction(self) -> None:
        topology = _compiled_topology()
        compiled = topology.bind_to_inventory.return_value.compile.return_value
        compiled.setup_tasks = []
        with (
            mock.patch.object(factory, "ebb_topology", return_value=topology),
            self.assertRaisesRegex(ValueError, "interface_ip_configuration"),
        ):
            factory.create_bgp_ebb_full_scale_test_config(
                _inventory(), name="MISSING_GATE_ANCHORS", setup_only=True
            )

    def test_gate_names_skip_disabled_device_groups(self) -> None:
        port_config = taac_types.BasicPortConfig(
            endpoint="bag012.ash6:Ethernet3/35/1",
            device_group_configs=[
                taac_types.DeviceGroupConfig(
                    device_group_index=0, device_group_name="DEVICE_GROUP_IPV6_EBGP"
                ),
                taac_types.DeviceGroupConfig(
                    device_group_index=1,
                    device_group_name="DEVICE_GROUP_IPV4_EBGP",
                    enable=False,
                ),
                taac_types.DeviceGroupConfig(device_group_index=2, enable=False),
            ],
        )

        self.assertEqual(
            ["DEVICE_GROUP_IPV6_EBGP"],
            factory._enabled_ixia_device_group_names([port_config]),
        )

    def test_unnamed_enabled_device_group_fails_construction(self) -> None:
        port_config = taac_types.BasicPortConfig(
            endpoint="bag012.ash6:Ethernet3/35/1",
            device_group_configs=[taac_types.DeviceGroupConfig(device_group_index=3)],
        )

        with self.assertRaisesRegex(ValueError, "device group 3 on .* has no name"):
            factory._enabled_ixia_device_group_names([port_config])

    def test_setup_gates_first_bgpcpp_enable_on_every_ixia_gateway(self) -> None:
        for name, config in _gated_full_scale_configs().items():
            with self.subTest(config=name):
                tasks = list(config.setup_tasks or [])
                gates = [
                    index
                    for index, task in enumerate(tasks)
                    if task.task_name == "invoke_ixia_api"
                    and _is_gateway_gate(task.params)
                ]
                self.assertEqual(1, len(gates))
                last_interface_ip = max(
                    index
                    for index, task in enumerate(tasks)
                    if task.task_name == "interface_ip_configuration"
                    and task.ixia_needed
                )
                first_bgpcpp_enable = next(
                    index
                    for index in range(last_interface_ip + 1, len(tasks))
                    if tasks[index].task_name == "arista_daemon_control"
                    and _json_params(tasks[index].params).get("daemon_name") == "Bgpcpp"
                    and _json_params(tasks[index].params).get("action") == "enable"
                )
                # The EOS_BGP open, and on FY27 the BGP++ startup flags, sit
                # between the gate and the enable.
                expected_gate_offset = 3 if name in _FY27_CANARY_NAMES else 2
                self.assertEqual(first_bgpcpp_enable - expected_gate_offset, gates[0])
                self.assertLess(last_interface_ip, gates[0])
                names = _gate_device_group_names(tasks[gates[0]].params)
                self.assertEqual(_enabled_device_group_names(config), names)
                self.assertTrue(
                    {
                        "DEVICE_GROUP_IPV6_EBGP",
                        "DEVICE_GROUP_IPV4_EBGP",
                    }
                    <= set(names)
                )
                if name in _FY27_CANARY_NAMES:
                    self.assertNotIn("DEVICE_GROUP_BGP_MON", names)
                else:
                    self.assertIn("DEVICE_GROUP_BGP_MON", names)
                self.assertEqual(len(names), len(set(names)))
                for device_group in _enabled_device_groups(config):
                    self.assertTrue(
                        any(
                            stack is not None and stack.gateway_starting_ip
                            for stack in (
                                device_group.v4_addresses_config,
                                device_group.v6_addresses_config,
                            )
                        ),
                        device_group.device_group_name,
                    )

    def test_session_recovery_already_requires_every_gated_device_group(
        self,
    ) -> None:
        """Every case but cold start ends setup by requiring each `^BGP_PEER_`
        IXIA session, so no gated device group is one a case leaves unused."""
        for name, config in _gated_full_scale_configs().items():
            with self.subTest(config=name):
                for device_group in _enabled_device_groups(config):
                    peer_names = _bgp_peer_names(device_group)
                    self.assertTrue(peer_names, device_group.device_group_name)
                    for peer_name in peer_names:
                        self.assertRegex(peer_name, "^BGP_PEER_")
                active_peer_cases = [
                    playbook
                    for playbook in config.playbooks or []
                    if playbook.name != _COLD_START_PLAYBOOK
                ]
                self.assertTrue(active_peer_cases)
                for playbook in active_peer_cases:
                    params = _json_params((playbook.setup_steps or [])[-1].step_params)
                    self.assertEqual(
                        "bgp_ixia_session_recovery",
                        params.get("custom_step_name"),
                        playbook.name,
                    )
                    self.assertEqual(
                        "^BGP_PEER_", params.get("ixia_bgp_peer_regex"), playbook.name
                    )

    def test_cold_start_gates_convergence_on_every_ixia_gateway(self) -> None:
        cold_start_configs = set()
        for name, config in _gated_full_scale_configs().items():
            for playbook in config.playbooks or []:
                steps = [
                    step for stage in playbook.stages or [] for step in stage.steps
                ]
                gates = [
                    index
                    for index, step in enumerate(steps)
                    if _is_gateway_gate(step.step_params)
                ]
                with self.subTest(config=name, playbook=playbook.name):
                    if playbook.name != _COLD_START_PLAYBOOK:
                        self.assertEqual([], gates)
                        continue
                    cold_start_configs.add(name)
                    self.assertEqual(1, len(gates))
                    self.assertEqual(
                        "toggle_device_groups",
                        _json_params(steps[gates[0] - 1].step_params).get("api_name"),
                    )
                    self.assertEqual(
                        "test_bgp_thread_cpu_monitor_eos_bgp_plus_plus",
                        _json_params(steps[gates[0] + 1].step_params).get(
                            "custom_step_name"
                        ),
                    )
                    # The cold-start verdict excludes auxiliary observation peers.
                    self.assertEqual(
                        [
                            device_group_name
                            for device_group_name in _enabled_device_group_names(config)
                            if device_group_name != "DEVICE_GROUP_BGP_MON"
                        ],
                        _gate_device_group_names(steps[gates[0]].step_params),
                    )
        self.assertEqual(
            {
                "NRQEB006_STAGE1_FULL_SCALE_TEST_CONFIG_UG",
                "NRQEB008_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG",
            },
            cold_start_configs,
        )


class GatewayGateScopeTest(unittest.TestCase):
    """Each gated config must differ from its gate-free build only by the
    gateway gates."""

    gated: dict[str, taac_types.TestConfig]
    gateless: dict[str, taac_types.TestConfig]

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        modules = {module.__name__: module for module, _ in _GATED_FULL_SCALE_CONFIGS}
        namespaces = {
            module_name: _gateless_namespace(module)
            for module_name, module in modules.items()
        }
        cls.gated = _gated_full_scale_configs()
        cls.gateless = {
            name: namespaces[module.__name__][name]
            for module, name in _GATED_FULL_SCALE_CONFIGS
        }

    def test_gates_are_the_only_change(self) -> None:
        for name, config in self.gated.items():
            with self.subTest(config=name):
                self.assertNotEqual(self.gateless[name], config)
                self.assertEqual(self.gateless[name], _without_gateway_gates(config))

    def test_state_guard_matches_registered_scale(self) -> None:
        for name, config in self.gated.items():
            with self.subTest(config=name):
                guards = _state_guard_tasks(config)
                if name in _FY27_CANARY_NAMES:
                    self.assertIn(("setup", "routing_component_snapshot"), guards)
                    self.assertIn(("teardown", "routing_component_restore"), guards)
                else:
                    self.assertEqual([("setup", "state_guard_arm")], guards)


_STATE_GUARD_ACTIONS = frozenset(
    {
        "routing_component_snapshot",
        "routing_config_snapshot",
        "interface_config_snapshot",
        "state_guard_arm",
        "routing_component_restore",
        "interface_config_restore",
    }
)


def _state_guard_tasks(config: taac_types.TestConfig) -> list[tuple[str, str]]:
    found = []
    for phase, tasks in (
        ("setup", config.setup_tasks or []),
        ("teardown", config.teardown_tasks or []),
    ):
        for task in tasks:
            if task.task_name != "eos_compiler_lifecycle":
                continue
            params = json.loads(
                t.cast(taac_types.Params, task.params).json_params or "{}"
            )
            if params["action"] in _STATE_GUARD_ACTIONS or "preserve_symlink" in params:
                found.append((phase, params["action"]))
    return found


# The state D129805999 validated on NRQEB008: an 80-node FY27-era injection
# over the unchanged 62-peer FY26 fleet. It keeps 18 rows of injected
# headroom no peer advertises, which is what exposed the row-78 class of
# failure, so it stays the regression scale for that class even though the
# authoritative FY27 profile now injects exactly its advertised population.
_INJECTION_ONLY_SCALE = replace(
    EBB_FY26_SCALE,
    name="EBB_FY27_INJECTION_ONLY",
    he_sites_per_range=80,
    openr_injection_headroom=18,
)


class EbbInjectionScaleReachesEveryPnhCheckTest(unittest.TestCase):
    """Every PNH readiness check must describe the injection setup performed.

    Threading the resolved scale into two named playbooks and leaving the rest
    on the starts alone is the failure this guards: the factory builds a dozen
    playbooks that emit `startup_ibgp_pnh_verification`, and a check given
    only the range starts falls back to the runtime's own defaults of 63
    nodes at stride 2. Those equal the FY26 scale, so an unthreaded check
    passes under FY26 by coincidence of two independent defaults while
    validating 63 under every other scale, whatever setup injected. These run
    the real public factory, with a real topology and inventory, and compare
    every emitted check against the setup task's own numbers rather than
    against a literal.
    """

    # Playbooks that emit the PNH readiness check and need neither the
    # runtime-update prefix window nor route-storm sharding, so the override
    # topology below matches what the factory would have built.
    _SELECTED = [
        "bgp_ebb_attribute_churn_playbook",
        "bgp_ebb_igp_pnh_metric_oscillation_playbook",
        "bgp_ebb_igp_unresolvable_pnh_playbook",
        "bgp_ebb_ebgp_session_oscillation_playbook",
        "bgp_ebb_ibgp_route_oscillation_playbook",
    ]

    @staticmethod
    def _config(scale: EbbScaleProfile) -> taac_types.TestConfig:
        topology = ebb_topology(
            scale=scale,
            openr_mode=OpenRMode.STANDALONE,
            next_hops=EBB_NEXT_HOPS_IXIA03,
        )
        return factory.create_bgp_ebb_full_scale_test_config(
            NRQEB009_ASH6,
            name=f"PNH_SCALE_{scale.name}",
            playbooks_selected=list(
                EbbInjectionScaleReachesEveryPnhCheckTest._SELECTED
            ),
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            topology_override=topology,
        )

    @staticmethod
    def _json_params(params: taac_types.Params | None) -> dict:
        if params is None or params.json_params is None:
            raise AssertionError("expected serialized json_params")
        return json.loads(params.json_params)

    @classmethod
    def _injection_task_params(cls, config: taac_types.TestConfig) -> dict:
        tasks = [
            cls._json_params(task.params)
            for task in (config.setup_tasks or [])
            if task.task_name == "openr_route_action"
        ]
        if len(tasks) != 1:
            raise AssertionError(f"expected one injection task, got {len(tasks)}")
        return tasks[0]

    @classmethod
    def _pnh_payloads(cls, config: taac_types.TestConfig) -> list[dict]:
        return [
            cls._json_params(check.check_params)
            for playbook in (config.playbooks or [])
            for check in (playbook.prechecks or [])
            if check.check_id == "startup_ibgp_pnh_verification"
        ]

    def _assert_every_check_matches_setup(self, scale: EbbScaleProfile) -> None:
        config = self._config(scale)
        injected = self._injection_task_params(config)
        payloads = self._pnh_payloads(config)

        self.assertEqual(scale.he_sites_per_range, injected["count"])
        self.assertEqual(scale.next_hop_step, injected["step"])
        # Several playbooks emit the check; a single one passing would not
        # show that the threading is complete.
        self.assertGreater(len(payloads), 1)
        for index, payload in enumerate(payloads):
            with self.subTest(scale=scale.name, check=index):
                self.assertEqual(injected["count"], payload["count"])
                self.assertEqual(injected["step"], payload["step"])
                self.assertEqual(
                    injected["start_ipv4s"],
                    payload["start_ipv4s"][: len(injected["start_ipv4s"])],
                )

    def test_fy26_scale_reaches_every_pnh_check(self) -> None:
        self._assert_every_check_matches_setup(EBB_FY26_SCALE)

    def test_injection_only_scale_reaches_every_pnh_check(self) -> None:
        """80 HE sites per range, through the real factory, end to end."""
        self._assert_every_check_matches_setup(_INJECTION_ONLY_SCALE)

    def test_sixty_two_node_override_reaches_every_pnh_check(self) -> None:
        """The tightest scale that still covers 62 advertised peers per plane."""
        self._assert_every_check_matches_setup(
            replace(
                EBB_FY26_SCALE,
                name="EBB_TEST_62",
                he_sites_per_range=62,
                openr_injection_headroom=0,
            )
        )

    def test_production_readiness_count_is_the_scale_not_the_peer_count(
        self,
    ) -> None:
        """63 injected nodes per range, not the 62 emulated peers.

        These two numbers differ by exactly one, and the wrong one is the
        plausible mistake: the peer count is what the topology advertises,
        while the injected count is what Open/R must make reachable, with one
        node of headroom. Threading the peer count would leave the spare node
        -- the one proving the injection has headroom -- unvalidated, and the
        check would still pass. Asserted against the production FY26 config
        the scheduled bindings use.
        """
        config = self._config(EBB_FY26_SCALE)
        payloads = self._pnh_payloads(config)

        self.assertGreater(len(payloads), 1)
        self.assertEqual(63, EBB_FY26_SCALE.he_sites_per_range)
        self.assertEqual(62, IBGP_PEER_SCALE_PER_PLANE)
        for index, payload in enumerate(payloads):
            with self.subTest(check=index):
                self.assertEqual(EBB_FY26_SCALE.he_sites_per_range, payload["count"])
                self.assertNotEqual(IBGP_PEER_SCALE_PER_PLANE, payload["count"])

    def test_every_pnh_emitting_playbook_is_covered(self) -> None:
        """No playbook emits a check the factory left without a scale.

        Guards the specific regression of threading the scale into some
        construction sites and not others: any check missing count or step
        means a builder the factory did not thread.
        """
        config = self._config(_INJECTION_ONLY_SCALE)
        missing = [
            payload
            for payload in self._pnh_payloads(config)
            if "count" not in payload or "step" not in payload
        ]
        self.assertEqual([], missing)


class EbbInjectionRangeAnchorWithRuntimeAdvertisementsTest(unittest.TestCase):
    """A plane may bind more than one advertisement and still anchor a range.

    The TC7 runtime intents add a second, next-hop-self advertisement to the
    DC planes. Counting advertisements rather than eligible injection sources
    rejected the whole UG 2.7 suite at compile time, because a SELF
    advertisement is auxiliary here: its next hops are the session addresses,
    which no injection covers. These lock the filter in place.
    """

    @staticmethod
    def _tc7_config() -> taac_types.TestConfig:
        """Compile the real UG 2.7 / TC7 topology with runtime advertisements."""
        return factory.create_bgp_ebb_full_scale_test_config(
            NRQEB009_ASH6,
            name="TC7_RUNTIME_ADVERTISEMENT_ANCHOR",
            playbooks_selected=["bgp_ug_link_flap_recovery"],
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
        )

    def test_tc7_topology_resolves_its_injection_with_runtime_advertisements(
        self,
    ) -> None:
        config = self._tc7_config()

        injections = [
            json.loads(task.params.json_params)
            for task in (config.setup_tasks or [])
            if task.task_name == "openr_route_action"
            and task.params is not None
            and task.params.json_params is not None
        ]
        self.assertEqual(1, len(injections))
        # The auxiliary SELF advertisement must not perturb the anchor: the
        # resolved range starts are the plane next hops, at the FY26 scale.
        self.assertEqual(EBB_FY26_SCALE.he_sites_per_range, injections[0]["count"])
        self.assertEqual(EBB_FY26_SCALE.next_hop_step, injections[0]["step"])
        self.assertEqual(4, len(injections[0]["start_ipv4s"]))
        self.assertEqual(4, len(injections[0]["start_ipv6s"]))

    def test_tc7_planes_really_do_bind_a_second_advertisement(self) -> None:
        """Guards the guard: without this the test above proves nothing."""
        topology = ebb_topology(
            scale=EBB_FY26_SCALE,
            openr_mode=OpenRMode.STANDALONE,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            extra_advertisements=factory._tc7_runtime_intents(
                {"bgp_ug_link_flap_recovery"}
            )[1],
            extra_prefix_sets=factory._tc7_runtime_intents(
                {"bgp_ug_link_flap_recovery"}
            )[0],
        )
        multi = [
            group
            for group in topology.device_groups
            if group.openr_injection_range_ordinal is not None
            and len(group.prefix_advertisements) > 1
        ]
        self.assertTrue(multi)
        for group in multi:
            with self.subTest(group=group.name):
                self.assertTrue(
                    any(
                        advertisement.next_hop.mode is NextHopMode.SELF
                        for advertisement in group.prefix_advertisements
                    )
                )

    def _bind_with_advertisements(
        self, replacement: t.Callable[[t.Any], tuple[t.Any, ...]]
    ) -> BoundTopology:
        bound = ebb_topology(
            scale=EBB_FY26_SCALE,
            openr_mode=OpenRMode.STANDALONE,
            next_hops=EBB_NEXT_HOPS_IXIA03,
        ).bind_to_inventory(
            physical_inventory=NRQEB009_ASH6,
            port_map=EBB_PORT_MAP_WITH_BGPMON,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            peer_groups=EBB_PEER_GROUPS,
            as_numbers=EBB_AS_NUMBERS,
        )
        return replace(
            bound,
            device_groups=tuple(
                replace(group, prefix_advertisements=replacement(group))
                if group.name == "dg_ibgp_v4_dc_p1"
                else group
                for group in bound.device_groups
            ),
        )

    def test_zero_eligible_sources_is_rejected(self) -> None:
        """Every advertisement next-hop-self leaves nothing to anchor on."""
        bound = self._bind_with_advertisements(
            lambda group: tuple(
                replace(
                    advertisement,
                    spec=replace(
                        advertisement.spec,
                        next_hop=replace(
                            advertisement.spec.next_hop, mode=NextHopMode.SELF
                        ),
                    ),
                )
                for advertisement in group.prefix_advertisements
            )
        )

        with self.assertRaises(ValueError) as caught:
            bound.resolve_openr_injection_plan()
        message = str(caught.exception)
        self.assertIn("dg_ibgp_v4_dc_p1", message)
        self.assertIn("0 eligible of 1", message)
        self.assertIn("next-hop-self", message)

    def test_multiple_eligible_sources_are_rejected(self) -> None:
        """Two externally resolved advertisements make the anchor ambiguous."""
        bound = self._bind_with_advertisements(
            lambda group: group.prefix_advertisements * 2
        )

        with self.assertRaises(ValueError) as caught:
            bound.resolve_openr_injection_plan()
        message = str(caught.exception)
        self.assertIn("dg_ibgp_v4_dc_p1", message)
        self.assertIn("2 eligible of 2", message)
        self.assertIn("ambiguous", message)
        self.assertIn("per_peer", message)

    def _unresolvable_injection_topology(self) -> t.Any:
        """The FY26 topology with range 1 declared twice for v4."""
        logical = self._bind_with_advertisements(
            lambda group: group.prefix_advertisements
        ).logical_topology
        return replace(
            logical,
            device_groups=tuple(
                replace(group, openr_injection_range_ordinal=1)
                if group.name == "dg_ibgp_v4_dc_p2"
                else group
                for group in logical.device_groups
            ),
        )

    def test_factory_fails_closed_with_the_compilers_injection_issue(self) -> None:
        """An unresolvable range is the same topology error at either layer.

        The factory resolves the plan to build its playbooks before it compiles
        the topology, so it reaches a bad declaration first. It must fail with
        the structured issue the compiler raises, not with a bare ValueError.
        """
        duplicated = self._unresolvable_injection_topology()

        def build(*, setup_only: bool) -> taac_types.TestConfig:
            return factory.create_bgp_ebb_full_scale_test_config(
                NRQEB009_ASH6,
                name="UNRESOLVABLE_INJECTION",
                playbooks_selected=(
                    None
                    if setup_only
                    else ["bgp_ebb_igp_pnh_metric_oscillation_playbook"]
                ),
                profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
                parent_networks=EBB_PARENT_NETWORKS_IXIA03,
                next_hops=EBB_NEXT_HOPS_IXIA03,
                setup_only=setup_only,
                topology_override=duplicated,
            )

        with self.assertRaises(TopologyValidationError) as from_factory:
            build(setup_only=False)
        with self.assertRaises(TopologyValidationError) as from_compiler:
            build(setup_only=True)

        (issue,) = from_factory.exception.issues
        self.assertEqual("device_config.openr_injection_scale", issue.path)
        self.assertEqual("unresolvable_openr_injection", issue.code)
        self.assertIn("range 1 is declared twice for v4", issue.message)
        self.assertEqual(from_compiler.exception.issues, from_factory.exception.issues)

    def test_non_standalone_binding_never_resolves_a_declared_injection(
        self,
    ) -> None:
        """Without standalone Open/R the factory ignores a stale injection scale.

        The compiler resolves the plan only for standalone Open/R. A profile
        without Open/R binds the topology in NONE mode but leaves its declared
        injection scale in place, so the factory must not resolve it either:
        an unusable declaration builds exactly the config no declaration
        builds, with no injection task and no PNH readiness check.
        """
        duplicated = self._unresolvable_injection_topology()

        def build(topology: t.Any) -> taac_types.TestConfig:
            return factory.create_bgp_ebb_full_scale_test_config(
                NRQEB009_ASH6,
                name="NON_STANDALONE_INJECTION",
                playbooks_selected=["bgp_ebb_ebgp_session_oscillation_playbook"],
                profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITHOUT_OPEN_R,
                parent_networks=EBB_PARENT_NETWORKS_IXIA03,
                next_hops=EBB_NEXT_HOPS_IXIA03,
                topology_override=topology,
            )

        stale = build(duplicated)
        undeclared = build(
            replace(
                duplicated,
                device_config=replace(
                    duplicated.device_config, openr_injection_scale=None
                ),
            )
        )

        self.assertEqual(undeclared, stale)
        self.assertNotIn(
            "openr_route_action",
            [task.task_name for task in stale.setup_tasks or []],
        )
        self.assertEqual(
            [], EbbInjectionScaleReachesEveryPnhCheckTest._pnh_payloads(stale)
        )

    def test_readiness_checks_the_compatibility_injection_without_a_plan(
        self,
    ) -> None:
        """Standalone Open/R with no injection scale still injects a default.

        The compiler renders the compatibility injection when no plan
        resolves, so every PNH readiness check must assert that injection's
        starts, count and step, not fall back to the runtime's own defaults.
        """
        logical = self._bind_with_advertisements(
            lambda group: group.prefix_advertisements
        ).logical_topology
        unscaled = replace(
            logical,
            device_config=replace(logical.device_config, openr_injection_scale=None),
        )
        checks = EbbInjectionScaleReachesEveryPnhCheckTest
        config = factory.create_bgp_ebb_full_scale_test_config(
            NRQEB009_ASH6,
            name="UNSCALED_INJECTION",
            playbooks_selected=list(checks._SELECTED),
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            topology_override=unscaled,
        )

        injected = checks._injection_task_params(config)
        payloads = checks._pnh_payloads(config)

        self.assertGreater(len(payloads), 1)
        for index, payload in enumerate(payloads):
            with self.subTest(check=index):
                self.assertEqual(injected["count"], payload.get("count"))
                self.assertEqual(injected["step"], payload.get("step"))
                self.assertEqual(
                    injected["start_ipv4s"],
                    payload["start_ipv4s"][: len(injected["start_ipv4s"])],
                )


class EbbDaemonRestartDualScaleFactoryTest(unittest.TestCase):
    @staticmethod
    def _config(scale: EbbScaleProfile) -> taac_types.TestConfig:
        return factory.create_bgp_ebb_full_scale_test_config(
            NRQEB008_ASH6,
            name=f"DAEMON_RESTART_{scale.name}",
            playbooks_selected=["bgp_ebb_daemon_restart_playbook"],
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            enable_update_group=False,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=scale,
        )

    @staticmethod
    def _restart_toggle_steps(
        config: taac_types.TestConfig,
    ) -> list[taac_types.Step]:
        return [
            step
            for playbook in config.playbooks or []
            for stage in playbook.stages or []
            for step in stage.steps or []
            if step.name == taac_types.StepName.INVOKE_IXIA_API_STEP
            and step.description
            in {
                "Toggle all device groups to inactive",
                "Toggle all device groups back to active",
            }
        ]

    def test_fy27_cycles_ixia_peers_before_bgpcpp_restart(self) -> None:
        steps = self._restart_toggle_steps(self._config(EBB_FY27_SCALE))

        self.assertEqual(
            [
                "Toggle all device groups to inactive",
                "Toggle all device groups back to active",
            ],
            [step.description for step in steps],
        )
        self.assertEqual(
            [False, True],
            [
                json.loads(json.loads(step.step_params.json_params)["args_json"])[
                    "enable"
                ]
                for step in steps
                if step.step_params is not None and step.step_params.json_params
            ],
        )
        for step in steps:
            assert step.step_params is not None
            payload = json.loads(step.step_params.json_params or "{}")
            args = json.loads(payload["args_json"])
            self.assertTrue(args["require_match"])
            self.assertTrue(args["verify_readback"])

    def test_fy26_preserves_restart_without_ixia_toggle(self) -> None:
        self.assertEqual([], self._restart_toggle_steps(self._config(EBB_FY26_SCALE)))


class EbbFauuDualScaleFactoryTest(unittest.TestCase):
    @staticmethod
    def _config(scale: EbbScaleProfile) -> taac_types.TestConfig:
        return factory.create_bgp_ebb_full_scale_test_config(
            NRQEB008_ASH6,
            name=f"FAUU_{scale.name}",
            playbooks_selected=["bgp_ebb_fauu_drain_undrain_playbook"],
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            enable_update_group=False,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=scale,
        )

    def test_fy27_factory_threads_pnh_inventory_and_every_capture_link(self) -> None:
        builder = factory.get_bgp_ebb_fauu_drain_undrain_playbook
        with mock.patch.object(factory, builder.__name__, wraps=builder) as wrapped:
            config = self._config(EBB_FY27_SCALE)
        (playbook,) = config.playbooks or []
        self.assertEqual("bgp_ebb_fauu_drain_undrain_playbook", playbook.name)
        expected_interfaces = tuple(port[0] for port in NRQEB008_ASH6.ixia_ports[1:3])
        self.assertEqual(
            expected_interfaces,
            wrapped.call_args.kwargs["tcp_dump_capture_interfaces_ibgp"],
        )
        self.assertNotIn("tcp_dump_capture_interface_ibgp", wrapped.call_args.kwargs)
        injected = EbbInjectionScaleReachesEveryPnhCheckTest._injection_task_params(
            config
        )
        (pnh,) = EbbInjectionScaleReachesEveryPnhCheckTest._pnh_payloads(config)
        self.assertEqual(100, pnh["count"])
        self.assertEqual(2, pnh["step"])
        self.assertEqual(injected["start_ipv4s"], pnh["start_ipv4s"])
        self.assertEqual(injected["start_ipv6s"], pnh["start_ipv6s"])
        steps = [step for stage in playbook.stages or [] for step in stage.steps or []]
        captures = [
            json.loads(json.loads(step.input_json)["task"]["params"]["json_params"])
            for step in steps
            if step.name == taac_types.StepName.RUN_TASK_STEP
            and step.input_json is not None
            and json.loads(step.input_json)["task"]["task_name"]
            == "ixia_packet_capture"
        ]
        verifiers = [
            json.loads(step.step_params.json_params)
            for step in steps
            if step.step_params is not None
            and step.step_params.json_params is not None
            and json.loads(step.step_params.json_params).get("custom_step_name")
            == "verify_drain_convergence"
            and json.loads(step.step_params.json_params)["use_pcap_analysis"]
        ]
        self.assertEqual(18, len(captures))
        self.assertEqual(6, len(verifiers))
        for phase in ("drain", "undrain"):
            for index, interface in enumerate(expected_interfaces, start=1):
                capture_id = f"fauu_{phase}_ibgp_{index}"
                matching = [p for p in captures if p["capture_id"] == capture_id]
                self.assertEqual(
                    ["start", "stop", "save"], [p["mode"] for p in matching]
                )
                self.assertEqual({interface}, {p["interface"] for p in matching})
                self.assertIn(
                    f"bgp_{capture_id}.pcap", [p["pcap_filename"] for p in verifiers]
                )

    def test_fy26_factory_passes_only_legacy_capture_and_omits_pnh_fields(self) -> None:
        builder = factory.get_bgp_ebb_fauu_drain_undrain_playbook
        with mock.patch.object(factory, builder.__name__, wraps=builder) as wrapped:
            config = self._config(EBB_FY26_SCALE)
        kwargs = wrapped.call_args.kwargs
        self.assertEqual(
            NRQEB008_ASH6.ixia_ports[1][0], kwargs["tcp_dump_capture_interface_ibgp"]
        )
        self.assertNotIn("tcp_dump_capture_interfaces_ibgp", kwargs)
        self.assertEqual(
            [], EbbInjectionScaleReachesEveryPnhCheckTest._pnh_payloads(config)
        )

    def test_capture_interfaces_follow_bound_port_mapping(self) -> None:
        port_map = factory.ebb_port_map(EBB_FY27_SCALE)
        port_map["ibgp"], port_map["ibgp_b"] = port_map["ibgp_b"], port_map["ibgp"]
        bound = ebb_topology(
            scale=EBB_FY27_SCALE, openr_mode=OpenRMode.NONE
        ).bind_to_inventory(
            NRQEB008_ASH6,
            port_map=port_map,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            peer_groups=EBB_PEER_GROUPS,
            as_numbers=EBB_AS_NUMBERS,
        )
        self.assertEqual(
            tuple(port[0] for port in NRQEB008_ASH6.ixia_ports[1:3]),
            factory._ebb_ibgp_capture_interfaces(bound),
        )
        self.assertEqual(
            {
                "tcp_dump_capture_interfaces_ibgp": factory._ebb_ibgp_capture_interfaces(
                    bound
                )
            },
            factory._ebb_fauu_capture_kwargs(bound, EBB_FY27_SCALE),
        )
        with self.assertRaisesRegex(ValueError, "exactly one bound iBGP link"):
            factory._ebb_fauu_capture_kwargs(bound, EBB_FY26_SCALE)

    def test_missing_bound_capture_interface_fails_closed(self) -> None:
        bound = ebb_topology(
            scale=EBB_FY27_SCALE, openr_mode=OpenRMode.NONE
        ).bind_to_inventory(
            NRQEB008_ASH6,
            port_map=factory.ebb_port_map(EBB_FY27_SCALE),
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            peer_groups=EBB_PEER_GROUPS,
            as_numbers=EBB_AS_NUMBERS,
        )
        (target, *_) = [
            group
            for group in bound.device_groups
            if group.peer_relationship is factory.PeerRelationship.INTERNAL
        ]
        damaged = replace(
            bound,
            device_groups=tuple(
                replace(group, port_assignment=None) if group is target else group
                for group in bound.device_groups
            ),
        )
        with self.assertRaisesRegex(ValueError, "has no physical capture interface"):
            factory._ebb_fauu_capture_kwargs(damaged, EBB_FY27_SCALE)


class EbbPlaneDualScaleFactoryTest(unittest.TestCase):
    """CICD-EBB-14 accepts FY27 once it carries bound PNH ranges and both links.

    The plane drain matches ``.*IBGP.*PLANE_.*`` across all four planes, and
    FY27 binds planes 1-2 and 3-4 to two iBGP links. Capturing only the first
    link would silently miss planes 3-4, so FY27 must resolve every bound
    iBGP SOURCE interface with distinct per-link capture identities, while
    FY26 keeps the legacy singular serialization byte-identically.
    """

    _PLAYBOOK = "bgp_ebb_plane_drain_undrain_playbook"
    _UG_FOUR = [
        "bgp_ebb_attribute_churn_playbook",
        "bgp_ebb_fauu_drain_undrain_playbook",
        "bgp_ebb_plane_drain_undrain_playbook",
        "bgp_ebb_ibgp_route_oscillation_playbook",
    ]

    @staticmethod
    def _config(
        scale: EbbScaleProfile, playbooks: list[str] | None = None
    ) -> taac_types.TestConfig:
        return factory.create_bgp_ebb_full_scale_test_config(
            NRQEB008_ASH6,
            name=f"PLANE_{scale.name}",
            playbooks_selected=playbooks or [EbbPlaneDualScaleFactoryTest._PLAYBOOK],
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            enable_update_group=True,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=scale,
        )

    def test_fy27_factory_threads_pnh_inventory_and_every_capture_link(self) -> None:
        builder = factory.get_bgp_ebb_plane_drain_undrain_playbook
        with mock.patch.object(factory, builder.__name__, wraps=builder) as wrapped:
            config = self._config(EBB_FY27_SCALE)
        (playbook,) = config.playbooks or []
        self.assertEqual(self._PLAYBOOK, playbook.name)
        expected_interfaces = tuple(port[0] for port in NRQEB008_ASH6.ixia_ports[1:3])
        self.assertEqual(
            expected_interfaces,
            wrapped.call_args.kwargs["tcp_dump_capture_interfaces_ibgp"],
        )
        self.assertNotIn("tcp_dump_capture_interface_ibgp", wrapped.call_args.kwargs)
        injected = EbbInjectionScaleReachesEveryPnhCheckTest._injection_task_params(
            config
        )
        (pnh,) = EbbInjectionScaleReachesEveryPnhCheckTest._pnh_payloads(config)
        self.assertEqual(100, pnh["count"])
        self.assertEqual(2, pnh["step"])
        self.assertEqual(injected["start_ipv4s"], pnh["start_ipv4s"])
        self.assertEqual(injected["start_ipv6s"], pnh["start_ipv6s"])
        steps = [step for stage in playbook.stages or [] for step in stage.steps or []]
        captures = [
            json.loads(json.loads(step.input_json)["task"]["params"]["json_params"])
            for step in steps
            if step.name == taac_types.StepName.RUN_TASK_STEP
            and step.input_json is not None
            and json.loads(step.input_json)["task"]["task_name"]
            == "ixia_packet_capture"
        ]
        verifiers = [
            json.loads(step.step_params.json_params)
            for step in steps
            if step.step_params is not None
            and step.step_params.json_params is not None
            and json.loads(step.step_params.json_params).get("custom_step_name")
            == "verify_drain_convergence"
            and json.loads(step.step_params.json_params)["use_pcap_analysis"]
        ]
        self.assertEqual(4, len(captures))
        self.assertEqual(6, len(verifiers))
        reports = [
            payload
            for step in steps
            if (payload := _json_params(step.step_params)).get("custom_step_name")
            == "generate_consolidated_convergence_report"
        ]
        self.assertEqual(
            ["drain", "undrain"], [payload["phase"] for payload in reports]
        )
        for payload in reports:
            phase = payload["phase"]
            self.assertEqual(
                {
                    role: f"bgp_plane_{phase}_{role}.pcap"
                    for role in ("ebgp", "ibgp_source_1", "ibgp_source_2")
                },
                payload["pcap_files"],
            )
        for phase in ("drain", "undrain"):
            matching = [p for p in captures if p["phase"] == phase]
            self.assertEqual(
                ["start_ebb14_phase", "finish_ebb14_phase"],
                [p["mode"] for p in matching],
            )
            self.assertTrue(
                all(tuple(p["interfaces"][1:]) == expected_interfaces for p in matching)
            )
        coordinated = [
            _json_params(step.step_params)
            for stage in playbook.stages or []
            for branch in stage.concurrent_steps or []
            for step in branch.steps or []
            if _json_params(step.step_params).get("custom_step_name")
            == "ebb14_fy27_transition"
        ]
        self.assertEqual(["drain", "undrain"], [p["phase"] for p in coordinated])
        for params in coordinated:
            self.assertTrue(params["skip_start_traffic"])
            self.assertEqual(8, len(params["targets"]))
            self.assertEqual(
                800_000,
                sum(
                    t["peer_count"] * t["prefixes_per_peer"] for t in params["targets"]
                ),
            )
        counter = [
            json.loads(step.step_params.json_params)
            for stage in playbook.stages or []
            for step in stage.steps or []
            if step.step_params is not None
            and step.step_params.json_params is not None
            and json.loads(step.step_params.json_params).get("custom_step_name")
            == "verify_drain_convergence"
            and not json.loads(step.step_params.json_params).get(
                "use_pcap_analysis", False
            )
        ]
        self.assertEqual(["drain", "undrain"], [p["phase"] for p in counter])
        for payload in counter:
            self.assertEqual(20, payload["quiescence_window_seconds"])
            self.assertEqual(600, payload["max_convergence_time_seconds"])
            self.assertEqual(5, payload["poll_interval_seconds"])

    def test_fy26_factory_passes_only_legacy_capture_and_omits_pnh_fields(self) -> None:
        builder = factory.get_bgp_ebb_plane_drain_undrain_playbook
        with mock.patch.object(factory, builder.__name__, wraps=builder) as wrapped:
            config = self._config(EBB_FY26_SCALE)
        kwargs = wrapped.call_args.kwargs
        self.assertEqual(
            NRQEB008_ASH6.ixia_ports[1][0], kwargs["tcp_dump_capture_interface_ibgp"]
        )
        self.assertNotIn("tcp_dump_capture_interfaces_ibgp", kwargs)
        self.assertIsNone(kwargs["ibgp_pnh_start_ipv4s"])
        self.assertIsNone(kwargs["ibgp_pnh_start_ipv6s"])
        self.assertIsNone(kwargs["ibgp_pnh_count"])
        self.assertIsNone(kwargs["ibgp_pnh_step"])
        self.assertEqual(
            [], EbbInjectionScaleReachesEveryPnhCheckTest._pnh_payloads(config)
        )
        (playbook,) = config.playbooks or []
        steps = [step for stage in playbook.stages or [] for step in stage.steps or []]
        capture_ids = {
            json.loads(json.loads(step.input_json)["task"]["params"]["json_params"])[
                "capture_id"
            ]
            for step in steps
            if step.name == taac_types.StepName.RUN_TASK_STEP
            and step.input_json is not None
            and json.loads(step.input_json)["task"]["task_name"]
            == "ixia_packet_capture"
        }
        self.assertIn("plane_drain_ibgp_source", capture_ids)
        self.assertIn("plane_undrain_ibgp_source", capture_ids)
        self.assertNotIn("plane_drain_ibgp_source_1", capture_ids)

    def test_plane_capture_kwargs_follow_bound_port_mapping(self) -> None:
        port_map = factory.ebb_port_map(EBB_FY27_SCALE)
        port_map["ibgp"], port_map["ibgp_b"] = port_map["ibgp_b"], port_map["ibgp"]
        bound = ebb_topology(
            scale=EBB_FY27_SCALE, openr_mode=OpenRMode.NONE
        ).bind_to_inventory(
            NRQEB008_ASH6,
            port_map=port_map,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            peer_groups=EBB_PEER_GROUPS,
            as_numbers=EBB_AS_NUMBERS,
        )
        self.assertEqual(
            {
                "tcp_dump_capture_interfaces_ibgp": factory._ebb_ibgp_capture_interfaces(
                    bound
                )
            },
            factory._ebb_plane_capture_kwargs(bound, EBB_FY27_SCALE),
        )
        self.assertEqual(
            tuple(port[0] for port in NRQEB008_ASH6.ixia_ports[1:3]),
            factory._ebb_plane_capture_kwargs(bound, EBB_FY27_SCALE)[
                "tcp_dump_capture_interfaces_ibgp"
            ],
        )
        with self.assertRaisesRegex(ValueError, "exactly one bound iBGP link"):
            factory._ebb_plane_capture_kwargs(bound, EBB_FY26_SCALE)

    def test_fy27_unscheduled_equivalent_keeps_all_four_ug_cases(self) -> None:
        """Preserve all four UG selections and topology-resolved PNH readiness."""
        config = self._config(EBB_FY27_SCALE, playbooks=list(self._UG_FOUR))
        self.assertEqual(
            self._UG_FOUR, [playbook.name for playbook in config.playbooks or []]
        )
        self.assertEqual(
            self._UG_FOUR,
            [
                playbook.name
                for playbook in cicd_ebb_int_tc.NRQEB007_STAGE1_FULL_SCALE_TEST_CONFIG_UG.playbooks
                or []
            ],
        )
        injected = EbbInjectionScaleReachesEveryPnhCheckTest._injection_task_params(
            config
        )
        for playbook in config.playbooks or []:
            if playbook.name != self._PLAYBOOK:
                continue
            payloads = [
                json.loads(check.check_params.json_params or "{}")
                for check in playbook.prechecks or []
                if check.check_id == "startup_ibgp_pnh_verification"
                and check.check_params is not None
            ]
            self.assertEqual(1, len(payloads))
            self.assertEqual(injected["start_ipv4s"], payloads[0]["start_ipv4s"])
            self.assertEqual(injected["start_ipv6s"], payloads[0]["start_ipv6s"])
            self.assertEqual(100, payloads[0]["count"])
            self.assertEqual(2, payloads[0]["step"])

    def test_plane_singleton_plural_preserves_legacy_capture_payloads(self) -> None:
        builder = factory.get_bgp_ebb_plane_drain_undrain_playbook
        with mock.patch.object(factory, builder.__name__, wraps=builder) as wrapped:
            self._config(EBB_FY26_SCALE)
        kwargs = dict(wrapped.call_args.kwargs)
        interface = kwargs.pop("tcp_dump_capture_interface_ibgp")
        singular = builder(**kwargs, tcp_dump_capture_interface_ibgp=interface)
        plural = builder(**kwargs, tcp_dump_capture_interfaces_ibgp=(interface,))

        def captures(playbook):
            return [
                json.loads(json.loads(step.input_json)["task"]["params"]["json_params"])
                for stage in playbook.stages or []
                for step in stage.steps or []
                if step.name == taac_types.StepName.RUN_TASK_STEP
                and step.input_json is not None
                and json.loads(step.input_json)["task"]["task_name"]
                == "ixia_packet_capture"
            ]

        self.assertTrue(captures(singular))
        self.assertEqual(captures(singular), captures(plural))
        for invalid in (("",), (interface, interface)):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                builder(**kwargs, tcp_dump_capture_interfaces_ibgp=invalid)

    def _plane_prefix_scope_kwargs(self) -> dict[str, t.Any]:
        builder = factory.get_bgp_ebb_plane_drain_undrain_playbook
        with mock.patch.object(factory, builder.__name__, wraps=builder) as wrapped:
            self._config(EBB_FY27_SCALE)
        kwargs = wrapped.call_args.kwargs
        return {
            "soak_time_seconds": kwargs.get("soak_time_seconds", 1200),
            **{
                name: kwargs[name]
                for name in (
                    "device_name",
                    "tcp_dump_capture_interface_ebgp",
                    "tcp_dump_capture_interfaces_ibgp",
                    "ebb14_origin_targets",
                    "quiescence_window_seconds",
                )
            },
        }

    def _assert_plane_prefix_scope_matches_runtime_and_playbook_default(self) -> None:
        selector = ebb14_origin._POOL_SCOPE
        builder = factory.get_bgp_ebb_plane_drain_undrain_playbook
        self.assertEqual(
            selector, inspect.signature(builder).parameters["prefix_pool_regex"].default
        )
        stages = create_plane_drain_undrain_stage(
            **self._plane_prefix_scope_kwargs(), prefix_pool_regex=selector
        )
        self.assertEqual(6, len(stages))
        self.assertTrue(stages[1].concurrent_steps)
        self.assertTrue(stages[4].concurrent_steps)

    def test_plane_prefix_scope_matches_runtime_and_playbook_default(self) -> None:
        self._assert_plane_prefix_scope_matches_runtime_and_playbook_default()

    def test_plane_prefix_scope_parity_detects_deliberate_runtime_drift(self) -> None:
        with mock.patch.object(ebb14_origin, "_POOL_SCOPE", ".*IBGP.*PLANE_1.*"):
            with self.assertRaises(AssertionError):
                self._assert_plane_prefix_scope_matches_runtime_and_playbook_default()

    def test_plane_prefix_scope_rejects_narrow_or_unsupported_fy27_selector(
        self,
    ) -> None:
        kwargs = self._plane_prefix_scope_kwargs()
        for selector in (None, ".*IBGP.*PLANE_1.*", ".*IBGP.*PLANE_2.*", ".*", "("):
            with self.subTest(selector=selector):
                options: dict[str, t.Any] = (
                    {} if selector is None else {"prefix_pool_regex": selector}
                )
                with self.assertRaisesRegex(ValueError, "canonical all-plane"):
                    create_plane_drain_undrain_stage(**kwargs, **options)

    def test_plane_prefix_scope_canonical_preserves_complete_fy27_payload(self) -> None:
        kwargs = self._plane_prefix_scope_kwargs()
        stages = create_plane_drain_undrain_stage(
            **kwargs, prefix_pool_regex=".*IBGP.*PLANE_.*"
        )
        phases = [
            _json_params(step.step_params)
            for stage in stages
            for branch in stage.concurrent_steps or ()
            for step in branch.steps or ()
            if _json_params(step.step_params).get("custom_step_name")
            == "ebb14_fy27_transition"
        ]
        self.assertEqual(["drain", "undrain"], [p["phase"] for p in phases])
        for params in phases:
            self.assertEqual(list(kwargs["ebb14_origin_targets"]), params["targets"])
            self.assertEqual(8, len(params["targets"]))
            self.assertEqual(
                800_000,
                sum(
                    target["peer_count"] * target["prefixes_per_peer"]
                    for target in params["targets"]
                ),
            )
        self.assertEqual(
            [1200, 1200],
            [
                params["duration"]
                for stage in stages
                for step in stage.steps or ()
                if (params := _json_params(step.step_params)).get("duration") == 1200
            ],
        )

    def test_plane_prefix_scope_legacy_keeps_requested_regex(self) -> None:
        for selector in (".*IBGP.*PLANE_1.*", ".*IBGP.*PLANE_2.*"):
            with self.subTest(selector=selector):
                options: dict[str, t.Any] = {
                    "device_name": "dut.example.com",
                    "prefix_pool_regex": selector,
                    "convergence_mode": "counter",
                }
                omitted = create_plane_drain_undrain_stage(**options)
                explicit = create_plane_drain_undrain_stage(
                    **options, ebb14_origin_targets=()
                )
                self.assertEqual(
                    [thrift_to_json(stage) for stage in omitted],
                    [thrift_to_json(stage) for stage in explicit],
                )
                self.assertIn(selector, thrift_to_json(omitted[1]))
                self.assertIn(selector, thrift_to_json(omitted[4]))

    def test_plane_rejects_dual_capture_inputs(self) -> None:
        with self.assertRaisesRegex(ValueError, "not both"):
            factory.get_bgp_ebb_plane_drain_undrain_playbook(
                device_name="dut.example.com",
                peergroup_ibgp_v6="IBGP_V6",
                peergroup_ibgp_v4="IBGP_V4",
                tcp_dump_capture_interface_ibgp="Ethernet1",
                tcp_dump_capture_interfaces_ibgp=("Ethernet1", "Ethernet2"),
            )


class EbbFy27AttributeChurnFactoryTest(unittest.TestCase):
    def test_factory_carries_bound_prefix_inventory_into_ebb10(self) -> None:
        config = factory.create_bgp_ebb_full_scale_test_config(
            NRQEB008_ASH6,
            name="FY27_EBB10_FACTORY_TEST",
            playbooks_selected=["bgp_ebb_attribute_churn_playbook"],
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            enable_update_group=False,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=EBB_FY27_SCALE,
        )

        (payload,) = [
            json.loads(step.step_params.json_params)
            for playbook in config.playbooks or []
            for stage in playbook.stages or []
            for step in stage.steps or []
            if step.step_params is not None
            and step.step_params.json_params is not None
            and json.loads(step.step_params.json_params).get("custom_step_name")
            == "bgp_attribute_churn"
        ]
        self.assertEqual(100, payload["peer_count_per_plane"])
        self.assertEqual(1_000, payload["routes_per_block"])
        self.assertEqual(240, payload["cadence_seconds"])
        self.assertEqual(150, payload["transition_timeout_seconds"])
        self.assertEqual(150, payload["ixia_apply_timeout_seconds"])
        self.assertEqual(100_000, payload["prefix_sources"]["ipv4"]["count"])
        self.assertEqual(100_000, payload["prefix_sources"]["ipv6"]["count"])
        self.assertEqual(
            factory.NO_CHARACTERIZATION_GATES,
            factory._characterization_gates(
                "bgp_ebb_attribute_churn_playbook",
                enable_update_group=False,
                scale=EBB_FY27_SCALE,
            ),
        )


class EbbFy27RouteRegistryFactoryTest(unittest.TestCase):
    @staticmethod
    def _task(step: taac_types.Step) -> tuple[str, dict[str, t.Any]] | None:
        if step.input_json is None:
            return None
        outer = json.loads(step.input_json)
        task = outer.get("task")
        if not isinstance(task, dict):
            return None
        return (
            str(task["task_name"]),
            json.loads(task["params"]["json_params"]),
        )

    def test_factory_builds_generic_n_plus_100_ebb12(self) -> None:
        config = factory.create_bgp_ebb_full_scale_test_config(
            NRQEB008_ASH6,
            name="FY27_EBB12_FACTORY_TEST",
            playbooks_selected=["bgp_ebb_route_registry_runtime_update_playbook"],
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            enable_update_group=False,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=EBB_FY27_SCALE,
        )
        (playbook,) = config.playbooks or []
        tasks = [
            parsed
            for step in (
                *(playbook.setup_steps or []),
                *(
                    step
                    for stage in playbook.stages or []
                    for step in stage.steps or []
                ),
                *(playbook.cleanup_steps or []),
            )
            if (parsed := self._task(step)) is not None
        ]
        policy_params = [
            params for name, params in tasks if name == "bgp_set_route_filter"
        ]
        self.assertEqual(
            [1_000, 1_100, 1_000, 1_100],
            [
                params["formulaic_prefix_sources"]["EB-FA-V4"]["count"]
                for params in policy_params
            ],
        )
        self.assertEqual(
            ["120.0.0.0/14", "120.4.0.0/17"],
            policy_params[0]["formulaic_prefix_sources"]["EB-FA-V4"]["parent_networks"],
        )
        cleanup = next(
            params for name, params in tasks if name == "bgp_route_registry_cleanup"
        )
        self.assertEqual(
            1_100,
            cleanup["expanded_policy_prefix_sources"]["EB-FA-V4"]["count"],
        )
        toggles = [
            params
            for name, params in tasks
            if name == "ixia_enable_disable_bgp_prefixes"
        ]
        self.assertTrue(toggles)
        self.assertTrue(
            all(
                params["prefix_start_index"] == 1_000
                and params["prefix_end_index"] == 1_100
                for params in toggles
            )
        )

    def test_factory_rejects_unrecognized_playbook_selection(self) -> None:
        with self.assertRaisesRegex(
            ValueError, "Unrecognized BGP EBB playbook selections.*typo"
        ):
            factory.create_bgp_ebb_full_scale_test_config(
                NRQEB008_ASH6,
                name="FY27_UNKNOWN_PLAYBOOK_FACTORY_TEST",
                playbooks_selected=[
                    "bgp_ebb_route_registry_runtime_update_playbook",
                    "typo",
                ],
                profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
                enable_update_group=False,
                parent_networks=EBB_PARENT_NETWORKS_IXIA03,
                next_hops=EBB_NEXT_HOPS_IXIA03,
                scale=EBB_FY27_SCALE,
            )


_SUPPORTED_NON_UG_FY27_PLAYBOOKS = [
    "bgp_ebb_daemon_restart_playbook",
    "bgp_ebb_ebgp_session_oscillation_playbook",
    "bgp_ebb_ibgp_plane_session_oscillation_playbook",
    "bgp_ebb_cold_start_playbook",
    "bgp_ebb_ebgp_route_oscillation_playbook",
    "bgp_ebb_igp_unresolvable_pnh_playbook",
]
_STALE_FY26_COUNTS = frozenset({62, 63, 248, 252, 496, 504, 992, 1_272, 1_274, 46_500})


def _integer_leaves(
    value: t.Any, path: tuple[t.Any, ...] = ()
) -> t.Iterator[tuple[tuple[t.Any, ...], int]]:
    if isinstance(value, dict):
        for key, child in value.items():
            yield from _integer_leaves(child, (*path, key))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _integer_leaves(child, (*path, index))
    elif isinstance(value, str) and value[:1] in "{[":
        try:
            decoded = json.loads(value)
        except ValueError:
            return
        yield from _integer_leaves(decoded, (*path, "<json>"))
    elif isinstance(value, int) and not isinstance(value, bool):
        yield path, value


class EbbFy27SupportedNonUgFactoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.config = factory.create_bgp_ebb_full_scale_test_config(
            NRQEB008_ASH6,
            name="FY27_SUPPORTED_NON_UG_FACTORY_TEST",
            playbooks_selected=_SUPPORTED_NON_UG_FY27_PLAYBOOKS,
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            enable_update_group=False,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=EBB_FY27_SCALE,
        )
        cls.serialized = json.loads(thrift_to_json(cls.config))

    def test_state_guard_arms_before_any_mutation_and_restores_last(self) -> None:
        def action(task: taac_types.Task) -> str | None:
            if task.task_name != "eos_compiler_lifecycle":
                return None
            return json.loads(t.cast(str, task.params.json_params))["action"]

        setup = [
            phase_action
            for phase, phase_action in _state_guard_tasks(self.config)
            if phase == "setup"
        ]
        self.assertEqual("state_guard_arm", setup[-1])
        pre_ixia = [
            task for task in self.config.setup_tasks or [] if not task.ixia_needed
        ]
        self.assertEqual(
            ["verify_openr_standalone_link"] * 2 + setup,
            [action(task) for task in pre_ixia[: len(setup) + 2]],
        )
        self.assertEqual(
            "routing_component_restore",
            action((self.config.teardown_tasks or [])[-1]),
        )

    def test_cases_build_in_non_ug_selection_order(self) -> None:
        self.assertEqual(
            [
                "bgp_ebb_daemon_restart_playbook",
                "bgp_ebb_ebgp_session_oscillation_playbook",
                "bgp_ebb_ibgp_plane_session_oscillation_playbook",
                "bgp_ebb_cold_start_playbook",
                "bgp_ebb_ebgp_route_oscillation_playbook",
                "bgp_ebb_igp_unresolvable_pnh_playbook",
            ],
            [playbook.name for playbook in self.config.playbooks or []],
        )

    def test_cases_contain_no_stale_fy26_scale_counts(self) -> None:
        stale = [
            (path, value)
            for path, value in _integer_leaves(self.serialized)
            if value in _STALE_FY26_COUNTS
        ]
        self.assertEqual([], stale)

    def _playbook_leaves(self, name: str, key: str) -> set[int]:
        (playbook,) = [
            playbook
            for playbook in self.serialized["playbooks"]
            if playbook["name"] == name
        ]
        return {value for path, value in _integer_leaves(playbook) if path[-1] == key}

    def test_case_specific_session_and_route_geometry(self) -> None:
        self.assertEqual(
            {140},
            self._playbook_leaves(
                "bgp_ebb_ebgp_session_oscillation_playbook", "session_count"
            ),
        )
        self.assertEqual(
            {1_000},
            self._playbook_leaves(
                "bgp_ebb_ebgp_route_oscillation_playbook", "prefix_end_index"
            ),
        )
        session_totals = {
            value
            for path, value in _integer_leaves(self.serialized)
            if path[-1]
            in {
                "expected_established_sessions",
                "expected_established_session_count",
                "expected_in_scope_sessions",
            }
        }
        self.assertEqual({1_880}, session_totals)

    def test_ibgp_plane_session_oscillation_targets_fy27_groups(self) -> None:
        (playbook,) = [
            playbook
            for playbook in self.config.playbooks or []
            if playbook.name == "bgp_ebb_ibgp_plane_session_oscillation_playbook"
        ]
        payloads = [
            json.loads(step.step_params.json_params)
            for stage in playbook.stages or []
            for step in stage.steps or []
            if step.step_params is not None
            and step.step_params.json_params is not None
            and json.loads(step.step_params.json_params).get("custom_step_name")
            == "bgp_session_oscillation"
        ]
        self.assertEqual(1, len(payloads))
        payload = payloads[0]
        expected_group_names = [
            f"plane_{plane}_{role}_ipv{afi}"
            for plane in range(1, 5)
            for role in ("eb", "mp")
            for afi in (4, 6)
        ]

        self.assertEqual(
            expected_group_names,
            [group["name"] for group in payload["session_groups"]],
        )
        groups_by_name = {group["name"]: group for group in payload["session_groups"]}
        for plane in range(1, 5):
            for role in ("eb", "mp"):
                for afi in (4, 6):
                    with self.subTest(plane=plane, role=role, afi=afi):
                        self.assertEqual(
                            f".*IPV{afi}_IBGP_PLANE_{plane}_REMOTE_{role.upper()}$",
                            groups_by_name[f"plane_{plane}_{role}_ipv{afi}"][
                                "peer_regex"
                            ],
                        )
        self.assertEqual(
            [
                [f"plane_{plane}_{role}_ipv4", f"plane_{plane}_{role}_ipv6"]
                for plane in range(1, 5)
                for role in ("eb", "mp")
            ],
            payload["cycle_schedule"],
        )
        self.assertEqual(
            {100}, {group["session_count"] for group in payload["session_groups"]}
        )
        self.assertEqual(
            {8}, {group["sessions_per_cycle"] for group in payload["session_groups"]}
        )
        self.assertEqual(1880, payload["expected_established_sessions"])
        self.assertEqual(600, payload["ixia_restore_timeout_floor_seconds"])

    def test_monitor_free_three_port_binding(self) -> None:
        (endpoint,) = self.config.endpoints or []
        self.assertEqual(
            ["Ethernet3/35/1", "Ethernet3/35/2", "Ethernet3/35/3"],
            list(endpoint.ixia_ports or ()),
        )
        names = {
            str(group.device_group_name)
            for port in self.config.basic_port_configs or []
            for group in port.device_group_configs or []
        }
        self.assertFalse(any("BGP_MON" in name for name in names))
        self.assertEqual(18, len(names))

    def test_restart_and_cold_start_peer_identity_is_fy27(self) -> None:
        for name in ("bgp_ebb_daemon_restart_playbook", "bgp_ebb_cold_start_playbook"):
            with self.subTest(playbook=name):
                (playbook,) = [
                    playbook
                    for playbook in self.config.playbooks or []
                    if playbook.name == name
                ]
                identities = [
                    params["expected_peer_identity"]
                    for check in playbook.snapshot_checks or []
                    if check.check_params is not None
                    and check.check_params.json_params is not None
                    for params in [json.loads(check.check_params.json_params)]
                    if "expected_peer_identity" in params
                ]
                self.assertTrue(identities)
                self.assertTrue(all(len(identity) == 1_880 for identity in identities))


class EbbIgpPnhMetricOscillationDualScaleFactoryTest(unittest.TestCase):
    """CICD-EBB-07 oscillates whatever the bound scale injected, nothing else.

    The workload mutates one metric per plane across every injected row, and
    the fallback cleanup re-injects the same inventory, so both payloads have
    to carry the resolved site count: 63 per range at FY26, 100 at FY27.
    """

    _PLAYBOOK = "bgp_ebb_igp_pnh_metric_oscillation_playbook"

    @classmethod
    def _config(cls, scale: EbbScaleProfile) -> taac_types.TestConfig:
        return factory.create_bgp_ebb_full_scale_test_config(
            NRQEB008_ASH6,
            name=f"IGP_PNH_METRIC_{scale.name}",
            playbooks_selected=[cls._PLAYBOOK],
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            enable_update_group=False,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=scale,
        )

    @staticmethod
    def _oscillation_payload(playbook: taac_types.Playbook) -> dict:
        payloads = [
            _json_params(step.step_params)
            for stage in playbook.stages or []
            for step in stage.steps or []
            if _json_params(step.step_params).get("custom_step_name")
            == "bgp_igp_pnh_metric_oscillation"
        ]
        if len(payloads) != 1:
            raise AssertionError(f"expected one oscillation step, got {len(payloads)}")
        return payloads[0]

    @staticmethod
    def _cleanup_payload(playbook: taac_types.Playbook) -> dict:
        payloads = [
            _json_params(step.step_params)
            for step in playbook.cleanup_steps or []
            if _json_params(step.step_params).get("action") == "inject"
        ]
        if len(payloads) != 1:
            raise AssertionError(f"expected one cleanup inject, got {len(payloads)}")
        return payloads[0]

    def _assert_scale_reaches_the_workload(self, scale: EbbScaleProfile) -> None:
        config = self._config(scale)
        injected = EbbInjectionScaleReachesEveryPnhCheckTest._injection_task_params(
            config
        )
        (playbook,) = config.playbooks or []
        self.assertEqual(self._PLAYBOOK, playbook.name)
        workload = self._oscillation_payload(playbook)
        cleanup = self._cleanup_payload(playbook)

        self.assertEqual(scale.he_sites_per_range, injected["count"])
        for label, payload in (("workload", workload), ("cleanup", cleanup)):
            with self.subTest(scale=scale.name, payload=label):
                self.assertEqual(scale.he_sites_per_range, payload["count"])
                self.assertEqual(scale.next_hop_step, payload["step"])
                self.assertEqual(injected["start_ipv4s"], payload["start_ipv4s"])
                self.assertEqual(injected["start_ipv6s"], payload["start_ipv6s"])
                self.assertEqual(4, len(payload["start_ipv4s"]))
                self.assertEqual(4, len(payload["start_ipv6s"]))

    def test_fy26_still_oscillates_sixty_three_sites_per_range(self) -> None:
        self._assert_scale_reaches_the_workload(EBB_FY26_SCALE)
        self.assertEqual(63, EBB_FY26_SCALE.he_sites_per_range)

    def test_fy27_oscillates_one_hundred_sites_in_every_resolved_plane(self) -> None:
        self._assert_scale_reaches_the_workload(EBB_FY27_SCALE)
        self.assertEqual(100, EBB_FY27_SCALE.he_sites_per_range)

    def test_fy27_case_carries_no_stale_fy26_counts(self) -> None:
        (playbook,) = self._config(EBB_FY27_SCALE).playbooks or []
        serialized = json.loads(thrift_to_json(playbook))

        stale = [
            (path, value)
            for path, value in _integer_leaves(serialized)
            if value in _STALE_FY26_COUNTS
        ]
        self.assertEqual([], stale)


class Ebb16Fy27ContractTest(unittest.TestCase):
    """CICD-EBB-16 builds at FY27 with a scale-derived, unshortened contract."""

    @staticmethod
    def _storm_kwargs(scale: EbbScaleProfile | None) -> t.Mapping[str, t.Any]:
        builder = factory.get_bgp_ebb_nexthop_group_count_threshold_playbook
        kwargs: dict[str, t.Any] = {
            "name": "EBB16_CONTRACT_TEST",
            "playbooks_selected": [_C16_PLAYBOOK],
            "profile": BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            "enable_update_group": False,
            "parent_networks": EBB_PARENT_NETWORKS_IXIA03,
            "next_hops": EBB_NEXT_HOPS_IXIA03,
        }
        if scale is not None:
            kwargs["scale"] = scale
        with mock.patch.object(factory, builder.__name__, wraps=builder) as wrapped:
            factory.create_bgp_ebb_full_scale_test_config(NRQEB009_ASH6, **kwargs)
        return wrapped.call_args.kwargs

    def test_fy27_builds_the_nhg_storm_playbook(self) -> None:
        config = factory.create_bgp_ebb_full_scale_test_config(
            NRQEB009_ASH6,
            name="EBB16_FY27_BUILDS",
            playbooks_selected=[_C16_PLAYBOOK],
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            enable_update_group=False,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=EBB_FY27_SCALE,
        )
        self.assertEqual([_C16_PLAYBOOK], [pb.name for pb in config.playbooks or []])

    def test_fy27_storm_contract_is_scale_derived_and_unshortened(self) -> None:
        kwargs = self._storm_kwargs(EBB_FY27_SCALE)
        self.assertEqual(1880, kwargs["expected_established_sessions"])
        self.assertEqual(1000, kwargs["minimum_distinct_memberships_per_afi"])
        self.assertEqual(1000, kwargs["route_count_expected"])
        self.assertEqual(48, kwargs["epoch_count"])
        self.assertEqual(25, kwargs["epoch_interval_seconds"])
        self.assertEqual(300, kwargs["soak_duration"])
        self.assertEqual(25, kwargs["target_membership_width"])
        self.assertEqual(1001, kwargs["minimum_observed_bgp_multiway_memberships"])
        self.assertEqual(1000, kwargs["fibagent_nhg_watermark_high"])
        self.assertEqual(1000, kwargs["fibagent_nhg_watermark_low"])
        self.assertEqual(8192, kwargs["nexthop_group_threshold"])
        self.assertEqual(150, kwargs["restoration_stage_prefix_count"])
        self.assertEqual(180, kwargs["control_plane_read_timeout_seconds"])
        self.assertEqual(3, kwargs["minimum_confirmed_pause_fap_samples"])
        self.assertEqual(
            {"ipv4": 1000, "ipv6": 1000},
            {
                afi: items["target_prefix_count"]
                for afi, items in kwargs["ixia_items_by_afi"].items()
            },
        )

    @staticmethod
    def _storm_params(scale: EbbScaleProfile | None) -> dict[str, t.Any]:
        kwargs: dict[str, t.Any] = {"scale": scale} if scale is not None else {}
        config = factory.create_bgp_ebb_full_scale_test_config(
            NRQEB009_ASH6,
            name="EBB16_IXIA_BUDGETS",
            playbooks_selected=[_C16_PLAYBOOK],
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            enable_update_group=False,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            **kwargs,
        )
        (storm,) = [
            payload
            for playbook in config.playbooks or []
            for stage in playbook.stages or []
            for step in stage.steps or []
            if (payload := _json_params(step.step_params)).get("custom_step_name")
            == "bgp_nhg_random_storm"
        ]
        return storm

    def test_fy27_storm_sizes_ixia_budgets_for_the_measured_epoch_one_apply(
        self,
    ) -> None:
        storm = self._storm_params(EBB_FY27_SCALE)
        self.assertEqual(360, storm["ixia_apply_timeout_seconds"])
        self.assertEqual(540, storm["ixia_operation_timeout_seconds"])

    def test_fy27_storm_stages_its_first_epoch_like_its_restoration(self) -> None:
        storm = self._storm_params(EBB_FY27_SCALE)
        self.assertEqual(150, storm["entry_stage_prefix_count"])
        self.assertEqual(
            storm["restoration_stage_prefix_count"], storm["entry_stage_prefix_count"]
        )

    def test_fy26_storm_keeps_the_step_default_ixia_budgets(self) -> None:
        storm = self._storm_params(None)
        self.assertNotIn("ixia_apply_timeout_seconds", storm)
        self.assertNotIn("ixia_operation_timeout_seconds", storm)
        self.assertNotIn("entry_stage_prefix_count", storm)

    def test_fy26_membership_floor_and_sessions_are_unchanged(self) -> None:
        kwargs = self._storm_kwargs(None)
        self.assertEqual(750, kwargs["minimum_distinct_memberships_per_afi"])
        self.assertEqual(750, kwargs["route_count_expected"])
        self.assertEqual(1272, kwargs["expected_established_sessions"])
        self.assertEqual(48, kwargs["epoch_count"])


class EbbPlaneDrainQuiescenceScaleTest(unittest.TestCase):
    """CICD-EBB-14 resolves its drain-convergence quiescence floor from scale.

    FY26 keeps the historical 30s floor; FY27 resolves 20s, the largest round
    number the measured FY27 full-scale transient behavior clears (at most
    21.698s of per-peer RIB stability across 25 complete 1,880-peer maps in
    the 600s window, with exact restoration). Every asserted floor below is
    read back out of built playbook serialization, so the values are pinned
    through the factory threading rather than copied from the profile.
    """

    _PLAYBOOK = "bgp_ebb_plane_drain_undrain_playbook"

    @staticmethod
    def _counter_verify_params(
        playbook: taac_types.Playbook,
    ) -> list[dict[str, t.Any]]:
        params = []
        for stage in playbook.stages or []:
            for step in stage.steps or []:
                payload = _json_params(step.step_params)
                if payload.get("custom_step_name") != "verify_drain_convergence":
                    continue
                if payload.get("use_pcap_analysis", False):
                    continue
                params.append(payload)
        return params

    @classmethod
    def _plane_drain_kwargs(
        cls, scale: EbbScaleProfile | None
    ) -> t.Mapping[str, t.Any]:
        builder = factory.get_bgp_ebb_plane_drain_undrain_playbook
        kwargs: dict[str, t.Any] = {
            "name": "EBB14_QUIESCENCE_TEST",
            "playbooks_selected": [cls._PLAYBOOK],
            "profile": BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            "enable_update_group": False,
            "parent_networks": EBB_PARENT_NETWORKS_IXIA03,
            "next_hops": EBB_NEXT_HOPS_IXIA03,
        }
        if scale is not None:
            kwargs["scale"] = scale
        with mock.patch.object(factory, builder.__name__, wraps=builder) as wrapped:
            factory.create_bgp_ebb_full_scale_test_config(NRQEB008_ASH6, **kwargs)
        return wrapped.call_args.kwargs

    @staticmethod
    def _soak_durations(playbook: taac_types.Playbook) -> list[int]:
        return [
            int(_json_params(step.step_params)["duration"])
            for stage in playbook.stages or []
            for step in stage.steps or []
            if step.name == taac_types.StepName.LONGEVITY_STEP
            and (step.description or "").startswith("Soak after ")
        ]

    def test_fy27_hybrid_retains_configured_full_soaks_and_convergence_gates(
        self,
    ) -> None:
        kwargs = dict(self._plane_drain_kwargs(EBB_FY27_SCALE))
        baseline = factory.get_bgp_ebb_plane_drain_undrain_playbook(**kwargs)
        baseline_gates = self._counter_verify_params(baseline)
        self.assertEqual(2, len(baseline_gates))
        kwargs.pop("soak_time_seconds", None)
        for duration in (600, 1200):
            with self.subTest(duration=duration):
                playbook = factory.get_bgp_ebb_plane_drain_undrain_playbook(
                    soak_time_seconds=duration, **kwargs
                )
                self.assertEqual([duration, duration], self._soak_durations(playbook))
                self.assertEqual(baseline_gates, self._counter_verify_params(playbook))
                pcap_gates = [
                    payload
                    for stage in playbook.stages or []
                    for step in stage.steps or []
                    if (payload := _json_params(step.step_params)).get(
                        "custom_step_name"
                    )
                    == "verify_drain_convergence"
                    and payload.get("use_pcap_analysis")
                ]
                self.assertEqual(6, len(pcap_gates))

    def test_fy26_hybrid_keeps_legacy_settle_independent_of_full_soak(
        self,
    ) -> None:
        kwargs = dict(self._plane_drain_kwargs(EBB_FY26_SCALE))
        baseline = factory.get_bgp_ebb_plane_drain_undrain_playbook(**kwargs)
        baseline_soaks = self._soak_durations(baseline)
        self.assertEqual(2, len(baseline_soaks))
        kwargs.pop("soak_time_seconds", None)
        for duration in (600, 1200):
            with self.subTest(duration=duration):
                playbook = factory.get_bgp_ebb_plane_drain_undrain_playbook(
                    soak_time_seconds=duration, **kwargs
                )
                self.assertEqual(baseline_soaks, self._soak_durations(playbook))
                self.assertNotEqual([duration, duration], baseline_soaks)

    def test_fy26_factory_threads_the_unchanged_floor(self) -> None:
        kwargs = self._plane_drain_kwargs(None)
        self.assertEqual(30, kwargs["quiescence_window_seconds"])

    def test_fy26_serialization_keeps_the_30s_floor(self) -> None:
        config = factory.create_bgp_ebb_full_scale_test_config(
            NRQEB008_ASH6,
            name="EBB14_FY26_SERIALIZATION",
            playbooks_selected=[self._PLAYBOOK],
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            enable_update_group=False,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=EBB_FY26_SCALE,
        )
        (playbook,) = [
            playbook
            for playbook in config.playbooks or []
            if playbook.name == self._PLAYBOOK
        ]
        params = self._counter_verify_params(playbook)
        self.assertEqual(["drain", "undrain"], [payload["phase"] for payload in params])
        for payload in params:
            with self.subTest(phase=payload["phase"]):
                self.assertEqual(30, payload["quiescence_window_seconds"])
                self.assertEqual(600, payload["max_convergence_time_seconds"])
                self.assertEqual(5, payload["poll_interval_seconds"])
                self.assertEqual("per_peer_rib_version", payload["convergence_signal"])

    def test_scheduled_fy27_binding_uses_the_20s_floor(self) -> None:
        config = cicd_ebb_int_tc.NRQEB007_STAGE1_FULL_SCALE_TEST_CONFIG_UG
        playbook = next(p for p in config.playbooks or [] if p.name == self._PLAYBOOK)
        payloads = self._counter_verify_params(playbook)
        self.assertEqual(["drain", "undrain"], [p["phase"] for p in payloads])
        for payload in payloads:
            self.assertEqual(20, payload["quiescence_window_seconds"])
            self.assertEqual(600, payload["max_convergence_time_seconds"])
            self.assertEqual(5, payload["poll_interval_seconds"])

    def test_fy27_plane_rss_enforcement_is_only_for_update_group(self) -> None:
        builder = factory.get_bgp_ebb_plane_drain_undrain_playbook
        for enabled in (False, True):
            with self.subTest(update_group=enabled):
                with mock.patch.object(
                    factory, builder.__name__, wraps=builder
                ) as wrapped:
                    factory.create_bgp_ebb_full_scale_test_config(
                        NRQEB007_ASH6,
                        name="EBB14_FY27_RSS_POLICY",
                        playbooks_selected=[self._PLAYBOOK],
                        profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
                        enable_update_group=enabled,
                        parent_networks=EBB_PARENT_NETWORKS_IXIA03,
                        next_hops=EBB_NEXT_HOPS_IXIA03,
                        scale=EBB_FY27_SCALE,
                        guard_openr_persistent_store=True,
                    )
                gates = wrapped.call_args.kwargs["characterization_gates"]
                expected = (
                    factory._UG_CHARACTERIZATION_GATES[self._PLAYBOOK]
                    if enabled
                    else factory.NO_CHARACTERIZATION_GATES
                )
                self.assertEqual(expected, gates)
                if enabled:
                    self.assertEqual(30.0, gates.rss_max_growth_pct)
                self.assertEqual(
                    20, wrapped.call_args.kwargs["quiescence_window_seconds"]
                )

    def test_fy27_007_ug_keeps_the_fy27_floor_and_four_playbooks(self) -> None:
        config = factory.create_bgp_ebb_full_scale_test_config(
            NRQEB007_ASH6,
            name="NRQEB007_STAGE1_FULL_SCALE_TEST_CONFIG_UG",
            playbooks_selected=EbbPlaneDualScaleFactoryTest._UG_FOUR,
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            enable_update_group=True,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=EBB_FY27_SCALE,
            guard_openr_persistent_store=True,
        )
        self.assertEqual(
            EbbPlaneDualScaleFactoryTest._UG_FOUR,
            [playbook.name for playbook in config.playbooks or []],
        )
        playbook = next(
            playbook
            for playbook in config.playbooks or []
            if playbook.name == self._PLAYBOOK
        )
        params = self._counter_verify_params(playbook)
        self.assertEqual(["drain", "undrain"], [payload["phase"] for payload in params])
        for payload in params:
            with self.subTest(phase=payload["phase"]):
                self.assertEqual(20, payload["quiescence_window_seconds"])
                self.assertEqual(600, payload["max_convergence_time_seconds"])
                self.assertEqual(5, payload["poll_interval_seconds"])

    def test_ebb14_fy27_capture_brackets_keep_six_independent_pcap_checks(self) -> None:
        bound = ebb_topology(
            scale=EBB_FY27_SCALE, openr_mode=OpenRMode.STANDALONE
        ).bind_to_inventory(
            NRQEB007_ASH6,
            port_map=factory.ebb_port_map(EBB_FY27_SCALE),
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            peer_groups=EBB_PEER_GROUPS,
            as_numbers=EBB_AS_NUMBERS,
        )
        interfaces = (
            NRQEB007_ASH6.ixia_ports[0][0],
            *factory._ebb_ibgp_capture_interfaces(bound),
        )
        self.assertEqual(
            tuple(port[0] for port in NRQEB007_ASH6.ixia_ports[:3]), interfaces
        )
        all_pcaps = set()
        for phase in ("drain", "undrain"):
            start, finish = create_ebb14_fy27_capture_steps(
                NRQEB007_ASH6.device_name, phase, interfaces, timeout_seconds=30
            )
            for step, mode in ((start[0], "start"), (finish[0], "finish")):
                task = json.loads(step.input_json or "{}")["task"]
                self.assertEqual("ixia_packet_capture", task["task_name"])
                params = json.loads(task["params"]["json_params"])
                self.assertEqual(f"{mode}_ebb14_phase", params["mode"])
                self.assertEqual(30, params["timeout_seconds"])
                self.assertEqual(480, params["verification_timeout_seconds"])
                self.assertEqual(list(interfaces), params["interfaces"])
                self.assertTrue(_json_params(step.step_params)["skip_start_traffic"])
            self.assertEqual(5, _json_params(start[1].step_params)["duration"])
            verdicts = [_json_params(step.step_params) for step in finish[1:-1]]
            self.assertEqual(3, len(verdicts))
            for verdict in verdicts:
                self.assertTrue(verdict["use_pcap_analysis"])
                self.assertEqual(600, verdict["max_convergence_time_seconds"])
                all_pcaps.add(verdict["pcap_filename"])
        self.assertEqual(
            {
                f"bgp_plane_{phase}_{role}.pcap"
                for phase in ("drain", "undrain")
                for role in ("ebgp", "ibgp_source_1", "ibgp_source_2")
            },
            all_pcaps,
        )

    def test_fy27_resolved_floor_threads_through_the_playbook(self) -> None:
        playbook = factory.get_bgp_ebb_plane_drain_undrain_playbook(
            device_name="dut.example.com",
            peergroup_ibgp_v6="IBGP_V6",
            peergroup_ibgp_v4="IBGP_V4",
            expected_established_sessions=1880,
            quiescence_window_seconds=EBB_FY27_SCALE.drain_convergence_quiescence_seconds,
        )
        params = self._counter_verify_params(playbook)
        self.assertEqual(["drain", "undrain"], [payload["phase"] for payload in params])
        for payload in params:
            with self.subTest(phase=payload["phase"]):
                self.assertEqual(20, payload["quiescence_window_seconds"])
                self.assertEqual(600, payload["max_convergence_time_seconds"])
                self.assertEqual(5, payload["poll_interval_seconds"])


class NrqebScopedRestoreRegistrationsTest(unittest.TestCase):
    def test_registered_full_scale_routing_restore_scope(self) -> None:
        for number in range(6, 10):
            dut = f"nrqeb{number:03d}.ash6"
            for variant in ("UG", "NO_UG"):
                name = f"NRQEB{number:03d}_STAGE1_FULL_SCALE_TEST_CONFIG_{variant}"
                config = getattr(cicd_ebb_int_tc, name)
                with self.subTest(config=name):
                    guarded = name in _FY27_CANARY_NAMES
                    setup = [
                        _json_params(task.params) for task in config.setup_tasks or ()
                    ]
                    teardown = [
                        _json_params(task.params)
                        for task in config.teardown_tasks or ()
                    ]
                    snapshot = [
                        p
                        for p in setup
                        if p.get("action") == "routing_component_snapshot"
                    ]
                    self.assertEqual(int(guarded), len(snapshot))
                    if not guarded:
                        self.assertFalse(
                            any(
                                p.get("action") == "interface_config_restore"
                                for p in teardown
                            )
                        )
                        continue
                    (component,) = snapshot
                    first_channel = 100306 if number < 8 else 100308
                    scope = component["routing_config_scope"]
                    self.assertEqual(
                        {
                            "Ethernet3/1/1",
                            "Ethernet3/2/1",
                            f"Port-Channel{first_channel}",
                            f"Port-Channel{first_channel + 1}",
                        },
                        set(scope["protected_interfaces"]),
                    )
                    self.assertTrue(
                        set(scope["interfaces"]).isdisjoint(
                            scope["protected_interfaces"]
                        )
                    )
                    self.assertEqual(dut, component["hostname"])
                    restores = [
                        p
                        for p in teardown
                        if p.get("action") == "interface_config_restore"
                    ]
                    self.assertEqual([], restores)


class StandingOpenRFullScaleTest(unittest.TestCase):
    def test_nrq_pairs_only_read_the_owned_standing_link(self) -> None:
        expected = {
            6: (7, "Ethernet3/1/1", 100306, 100, 100),
            7: (6, "Ethernet3/2/1", 100307, 100, 100),
            8: (9, "Ethernet3/1/1", 100308, 100, 100),
            9: (8, "Ethernet3/2/1", 100309, 100, 100),
        }
        for n, (partner, interface, poc, ug, non_ug) in expected.items():
            dut, helper = f"nrqeb{n:03d}.ash6", f"nrqeb{partner:03d}.ash6"
            for variant, count in (("UG", ug), ("NO_UG", non_ug)):
                config = getattr(
                    cicd_ebb_int_tc,
                    f"NRQEB{n:03d}_STAGE1_FULL_SCALE_TEST_CONFIG_{variant}",
                )
                with self.subTest(config=config.name):
                    self._assert_lifecycle(config, dut, helper, interface, poc, count)
        config = adhoc_fibagent_qualification_traffic.NRQEB009_EBB16_FIBAGENT_QUALIFICATION_TRAFFIC_UG_ADHOC
        self._assert_lifecycle(
            config, "nrqeb009.ash6", "nrqeb008.ash6", "Ethernet3/2/1", 100309, 63
        )

    def _assert_lifecycle(
        self,
        config: taac_types.TestConfig,
        dut: str,
        helper: str,
        interface: str,
        poc: int,
        count: int,
    ) -> None:
        self.assertIn(TESTBED_ISOLATION_BYPASS_TAG, config.tags or [])
        setup = list(config.setup_tasks or [])
        teardown = list(config.teardown_tasks or [])
        link_checks, arm = setup[:2], setup[2]
        self.assertEqual([dut, helper], [task.hostname for task in link_checks])
        for task, peer in zip(link_checks, (helper, dut), strict=True):
            params = _json_params(task.params)
            self.assertEqual("eos_compiler_lifecycle", task.task_name)
            self.assertFalse(task.ixia_needed)
            self.assertEqual("verify_openr_standalone_link", params["action"])
            self.assertEqual(
                (peer, interface, poc),
                (
                    params["peer_hostname"],
                    params["interface"],
                    params["port_channel_id"],
                ),
            )
        self.assertEqual("eos_compiler_lifecycle", arm.task_name)
        self.assertEqual(dut, arm.hostname)
        self.assertFalse(arm.ixia_needed)
        arm_params = _json_params(arm.params)
        self.assertEqual("state_guard_arm", arm_params["action"])
        self.assertEqual(
            [
                {
                    "kind": "standing_openr",
                    "operation_id": _json_params(task.params)["operation_id"],
                }
                for task in link_checks
            ],
            arm_params["snapshots"],
        )
        self._assert_no_link_mutations((*setup[2:], *teardown), dut)
        (inject,) = [
            _json_params(task.params)
            for task in setup
            if task.task_name == "openr_route_action"
        ]
        (withdraw,) = [
            _json_params(task.params)
            for task in teardown
            if task.task_name == "openr_route_action"
        ]
        self.assertEqual(inject.pop("action"), "inject")
        self.assertEqual(withdraw.pop("action"), "delete")
        expected_withdraw = dict(inject)
        if config.name == "NRQEB008_STAGE1_FULL_SCALE_TEST_CONFIG_UG":
            expected_withdraw.update(delete_count=count, verify_withdrawal=True)
        self.assertEqual(expected_withdraw, withdraw)
        self.assertEqual(count, inject["count"])
        self.assertEqual(dut, inject["hostname"])
        self.assertEqual(f"po{poc}", inject["local_link"]["ifName"])

    def test_characteristics_keep_isolation_bypass_and_no_standing_mutations(
        self,
    ) -> None:
        configs = [
            value
            for name, value in vars(cicd_ebb_int_tc).items()
            if name.startswith(tuple(f"NRQEB{i:03d}_SC" for i in range(6, 10)))
            and isinstance(value, taac_types.TestConfig)
        ]
        self.assertEqual(8, len(configs))
        for config in configs:
            with self.subTest(config=config.name):
                self.assertIn(TESTBED_ISOLATION_BYPASS_TAG, config.tags or [])
                self._assert_no_link_mutations(
                    (*(config.setup_tasks or ()), *(config.teardown_tasks or ())),
                    next(ep.name for ep in config.endpoints if ep.dut),
                )

    def _assert_no_link_mutations(
        self, tasks: t.Iterable[taac_types.Task], dut: str
    ) -> None:
        for task in tasks:
            params = _json_params(task.params)
            self.assertLessEqual(
                {
                    host
                    for host in (
                        task.hostname,
                        params.get("hostname"),
                        params.get("device_name"),
                    )
                    if host
                },
                {dut},
            )
            self.assertNotIn(
                task.task_name, {"backup_running_config", "restore_running_config"}
            )
            self.assertNotIn(
                params.get("action"),
                {
                    "interface_config_snapshot",
                    "interface_config_restore",
                },
            )
            if params.get("action") in {"physical_apply", "physical_restore"}:
                self.assertTrue(params.get("scoped_interface_restore"), task)
            self.assertFalse(params.get("restore_from_backup"))
            if params.get("action") == "routing_component_snapshot":
                scope = params["routing_config_scope"]
                self.assertTrue(scope["interfaces"])
                self.assertTrue(
                    all(
                        name.startswith(("Ethernet3/35/", "Ethernet3/36/"))
                        for name in scope["interfaces"]
                    )
                )
            if params.get("action") == "routing_component_snapshot":
                # Protected names are deny-list metadata, not write targets.
                params["routing_config_scope"].pop("protected_interfaces", None)
            if task.task_name != "openr_route_action":
                serialized = json.dumps(params).lower()
                for forbidden in (
                    "ethernet3/1/1",
                    "ethernet3/2/1",
                    "port-channel10030",
                    "configure replace",
                ):
                    self.assertNotIn(forbidden, serialized)


class SetupConvergenceGateTest(unittest.TestCase):
    """Setup must not declare DONE on a BGP++ daemon that is still converging.

    The daemon's initialization-event record is what the startup precheck
    scores, and it survives for the whole boot, so a setup that returns while
    the daemon converges makes every playbook on that boot read a record
    nobody waited for.
    """

    @staticmethod
    def _setup_tasks(config) -> list:
        return list(config.setup_tasks or [])

    @staticmethod
    def _params(task) -> dict:
        return json.loads(task.params.json_params or "{}")

    def _config(self, **kwargs):
        return factory.create_bgp_ebb_full_scale_test_config(
            NRQEB009_ASH6,
            name="SETUP_CONVERGENCE_GATE_TEST",
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=EBB_FY27_SCALE,
            setup_only=True,
            **kwargs,
        )

    def _gate_order(self, tasks) -> dict:
        names = [task.task_name for task in tasks]
        enable_indices = [
            index
            for index, task in enumerate(tasks)
            if task.task_name == "arista_daemon_control"
            and self._params(task).get("daemon_name") == "Bgpcpp"
            and self._params(task).get("action") == "enable"
        ]
        self.assertEqual(1, len(enable_indices))
        return {
            "gates": [
                index
                for index, name in enumerate(names)
                if name == "bgp_lifecycle_convergence"
            ],
            "enable": enable_indices[0],
            "fail_fast": [
                index
                for index, name in enumerate(names)
                if name in ("verify_bgpcpp_stack", "validate_bgpcpp_update_group_state")
            ],
            "openr": [
                index
                for index, name in enumerate(names)
                if name == "openr_route_action"
            ],
        }

    def test_gate_follows_the_fail_fast_stack_checks_and_precedes_openr(self):
        """A broken stack still fails fast, ahead of the readiness wait."""
        order = self._gate_order(self._setup_tasks(self._config()))

        self.assertEqual(1, len(order["gates"]))
        gate = order["gates"][0]
        self.assertEqual(2, len(order["fail_fast"]))
        self.assertTrue(
            all(order["enable"] < index < gate for index in order["fail_fast"])
        )
        self.assertEqual(max(order["fail_fast"]) + 1, gate)
        self.assertTrue(order["openr"])
        self.assertLess(gate, min(order["openr"]))

    def test_gate_is_scoped_by_peers_not_by_the_gateway_list(self):
        """A binding whose compile names no IXIA gateway still gets the gate.

        The gateway-resolution gate and this one answer different questions,
        so tying this one to the gateway list would leave any gateway-less
        binding with live peers declaring setup DONE on a converging daemon.
        """
        with mock.patch.object(
            factory, "_enabled_ixia_device_group_names", return_value=[]
        ):
            tasks = self._setup_tasks(self._config())

        self.assertFalse(
            any(_is_gateway_gate(task.params) for task in tasks),
            "the gateway gate should be absent in this build",
        )
        names = [task.task_name for task in tasks]
        gate_indices = [
            index
            for index, name in enumerate(names)
            if name == "bgp_lifecycle_convergence"
        ]
        enable_indices = [
            index
            for index, task in enumerate(tasks)
            if task.task_name == "arista_daemon_control"
            and self._params(task).get("daemon_name") == "Bgpcpp"
            and self._params(task).get("action") == "enable"
        ]
        self.assertEqual(1, len(gate_indices))
        self.assertLess(enable_indices[0], gate_indices[0])

    def test_gate_requires_initialized_and_the_bound_session_population(self):
        """The gate passes on INITIALIZED plus one session, not on the full count.

        It still records the exact population the startup session precheck
        expects, so its log reads established against expected.
        """
        from taac.testconfigs.routing import cicd_ebb_int_tc

        config = cicd_ebb_int_tc.NRQEB009_STAGE1_FULL_SCALE_TEST_CONFIG_UG
        gate = next(
            task
            for task in self._setup_tasks(config)
            if task.task_name == "bgp_lifecycle_convergence"
        )
        params = self._params(gate)
        precheck_expected = {
            check.check_params.static_params[
                "expected_established_session_count"
            ].int_value
            for playbook in config.playbooks or []
            for check in playbook.prechecks or []
            if check.check_id == "startup_bgp_session_verification"
            and check.check_params is not None
            and check.check_params.static_params
        }

        self.assertTrue(gate.ixia_needed)
        self.assertTrue(params["require_initialized"])
        self.assertEqual(1, params["minimum_established_sessions"])
        self.assertEqual(1200, params["hard_timeout_seconds"])
        self.assertEqual({1880}, precheck_expected)
        self.assertEqual(1880, params["expected_established_sessions"])
        # The FY27 canary binds no BGP monitor, so no parent is excluded.
        self.assertNotIn("parent_prefixes_to_ignore", params)


class SetupEosBgpFirewallOrderTest(unittest.TestCase):
    """The setup gate must not wait on sessions the EOS firewall still blocks.

    After an EOS reload, or a state-guard restore of a post-reload snapshot,
    the EOS_BGP chain drops BGP++ until it is opened. Compiled setup opens it
    last, after the Open/R injection, so the gate placed before that injection
    needs its own earlier open.
    """

    _OPEN_COMMANDS = (
        "bash sudo iptables -F EOS_BGP",
        "bash sudo iptables -A EOS_BGP -j ACCEPT",
        "bash sudo ip6tables -F EOS_BGP",
        "bash sudo ip6tables -A EOS_BGP -j ACCEPT",
    )

    @classmethod
    def _opens_eos_bgp(cls, task) -> bool:
        if task.task_name != "run_commands_on_shell":
            return False
        cmds = json.loads(task.params.json_params or "{}").get("cmds", [])
        return all(command in cmds for command in cls._OPEN_COMMANDS)

    @staticmethod
    def _is_post_ixia_bgpcpp_enable(task) -> bool:
        params = json.loads(task.params.json_params or "{}")
        return (
            bool(task.ixia_needed)
            and task.task_name == "arista_daemon_control"
            and params.get("daemon_name") == "Bgpcpp"
            and params.get("action") == "enable"
        )

    def test_eos_bgp_opens_before_the_bgpcpp_enable_and_the_gate(self):
        from taac.testconfigs.routing import cicd_ebb_int_tc

        for config in (
            cicd_ebb_int_tc.NRQEB006_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG,
            cicd_ebb_int_tc.NRQEB006_STAGE1_FULL_SCALE_TEST_CONFIG_UG,
            cicd_ebb_int_tc.NRQEB007_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG,
            cicd_ebb_int_tc.NRQEB007_STAGE1_FULL_SCALE_TEST_CONFIG_UG,
            cicd_ebb_int_tc.NRQEB008_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG,
            cicd_ebb_int_tc.NRQEB008_STAGE1_FULL_SCALE_TEST_CONFIG_UG,
            cicd_ebb_int_tc.NRQEB009_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG,
            cicd_ebb_int_tc.NRQEB009_STAGE1_FULL_SCALE_TEST_CONFIG_UG,
        ):
            with self.subTest(config=config.name):
                tasks = list(config.setup_tasks or [])
                open_indices = [
                    index
                    for index, task in enumerate(tasks)
                    if self._opens_eos_bgp(task)
                ]
                enable_index = next(
                    index
                    for index, task in enumerate(tasks)
                    if self._is_post_ixia_bgpcpp_enable(task)
                )
                gate_index = next(
                    index
                    for index, task in enumerate(tasks)
                    if task.task_name == "bgp_lifecycle_convergence"
                )
                openr_indices = [
                    index
                    for index, task in enumerate(tasks)
                    if task.task_name == "openr_route_action"
                ]

                self.assertEqual(2, len(open_indices))
                self.assertTrue(all(tasks[index].ixia_needed for index in open_indices))
                self.assertLess(open_indices[0], enable_index)
                self.assertLess(enable_index, gate_index)
                # The final flush stays after the Open/R injection.
                self.assertGreater(
                    open_indices[-1], max(openr_indices, default=gate_index)
                )


class EbbPersistentStoreGuardFactoryTest(unittest.TestCase):
    _STORE = "/mnt/flash/openr_persistent_config_store.bin"

    def _build(
        self,
        scale: EbbScaleProfile,
        *,
        guard: bool,
        profile: BgpPlusPlusProfile = BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
        topology_override: LogicalTopology | None = None,
    ) -> taac_types.TestConfig:
        return factory.create_bgp_ebb_full_scale_test_config(
            NRQEB009_ASH6,
            name="EBB_STORE_GUARD_TEST",
            playbooks_selected=["bgp_ebb_ibgp_route_oscillation_playbook"],
            profile=profile,
            enable_update_group=False,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=scale,
            guard_openr_persistent_store=guard,
            topology_override=topology_override,
        )

    def test_opt_in_binds_store_snapshot_arm_and_scoped_restore_to_dut(self) -> None:
        plain = self._build(EBB_FY27_SCALE, guard=False)
        guarded = self._build(EBB_FY27_SCALE, guard=True)
        self.assertNotIn(self._STORE, str(thrift_to_json(plain)))
        self.assertEqual(plain.playbooks, guarded.playbooks)
        self.assertEqual(plain.endpoints, guarded.endpoints)
        guarded_withdrawal = next(
            task
            for task in guarded.teardown_tasks or []
            if task.task_name == "openr_route_action"
        )
        plain_withdrawal = next(
            task
            for task in plain.teardown_tasks or []
            if task.task_name == "openr_route_action"
        )
        self.assertEqual((guarded.teardown_tasks or [])[0], guarded_withdrawal)
        self.assertNotIn("delete_count", _json_params(plain_withdrawal.params))
        self.assertEqual(
            {
                **_json_params(plain_withdrawal.params),
                "delete_count": 100,
                "verify_withdrawal": True,
            },
            _json_params(guarded_withdrawal.params),
        )
        setup = [
            (task.hostname, json.loads(task.params.json_params or "{}"))
            for task in guarded.setup_tasks or []
            if task.task_name == "eos_compiler_lifecycle" and task.params is not None
        ]
        ((component_index, component),) = [
            (i, p)
            for i, (_, p) in enumerate(setup)
            if p.get("action") == "routing_component_snapshot"
        ]
        self.assertEqual(["Openr"], component["require_stopped_daemons"])
        self.assertIn(
            "Port-Channel100309",
            component["routing_config_scope"]["protected_interfaces"],
        )
        ((store_index, store_host, store),) = [
            (i, h, p)
            for i, (h, p) in enumerate(setup)
            if p.get("destination") == self._STORE
        ]
        self.assertEqual(NRQEB009_ASH6.device_name, store_host)
        self.assertLess(component_index, store_index)
        self.assertTrue(store["preserve_symlink"])
        (arm_index,) = [
            i
            for i, (_, p) in enumerate(setup)
            if p.get("action") == "state_guard_arm"
            and any(
                s.get("operation_id") == store["operation_id"] for s in p["snapshots"]
            )
        ]
        self.assertLess(store_index, arm_index)
        teardown = [
            (task.hostname, json.loads(task.params.json_params or "{}"))
            for task in guarded.teardown_tasks or []
            if task.task_name == "eos_compiler_lifecycle" and task.params is not None
        ]
        ((restore_host, restore),) = [
            (host, params)
            for host, params in teardown
            if params.get("action") == "routing_component_restore"
        ]
        self.assertEqual(NRQEB009_ASH6.device_name, restore_host)
        self.assertIn(
            {
                "destination": self._STORE,
                "operation_id": store["operation_id"],
                "stopped_writer_daemon": "Openr",
            },
            restore["file_restores"],
        )
        self.assertFalse(
            any(
                task.hostname == NRQEB008_ASH6.device_name
                for task in guarded.teardown_tasks or []
            )
        )

    def test_fy27_008_ug_route_storm_preserves_full_workload_and_cleanup(self) -> None:
        scheduled = cicd_ebb_int_tc.NRQEB008_STAGE1_FULL_SCALE_TEST_CONFIG_UG
        config = factory.create_bgp_ebb_full_scale_test_config(
            NRQEB008_ASH6,
            name=scheduled.name,
            playbooks_selected=[p.name for p in scheduled.playbooks or ()],
            profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R,
            enable_update_group=True,
            parent_networks=EBB_PARENT_NETWORKS_IXIA03,
            next_hops=EBB_NEXT_HOPS_IXIA03,
            scale=EBB_FY27_SCALE,
            guard_openr_persistent_store=True,
        )
        self.assertEqual(4, len(config.playbooks or ()))
        self.assertEqual(["nrqeb008.ash6"], [ep.name for ep in config.endpoints])
        (storm,) = [
            p
            for p in config.playbooks or ()
            if p.name == "bgp_ebb_route_storm_playbook"
        ]
        (payload,) = [
            params
            for stage in storm.stages or ()
            for step in stage.steps
            if (params := _json_params(step.step_params)).get("custom_step_name")
            == "bgp_route_storm"
        ]
        self.assertEqual(1880, payload["expected_established_sessions"])
        self.assertEqual(60, payload["cycles"])
        self.assertEqual(
            (30, 30), (payload["withdraw_seconds"], payload["advertise_seconds"])
        )
        self.assertEqual(1000, payload["routes_per_peer"])
        self.assertEqual([0, 16, 33, 49, 66, 82, 99], payload["selected_peer_rows"])
        self.assertEqual({"ipv4", "ipv6"}, set(payload["prefix_pool_names"]))
        self.assertEqual(
            NRQEB008_ASH6.ixia_ports[1][0], payload["ixia_interface_mimic_ibgp"]
        )
        self.assertIn(
            NRQEB008_ASH6.ixia_ports[2][0], config.endpoints[0].ixia_ports or ()
        )

        standing = [
            (task.hostname, p["interface"], p["port_channel_id"])
            for task in config.setup_tasks or ()
            if (p := _json_params(task.params)).get("action")
            == "verify_openr_standalone_link"
        ]
        self.assertEqual(
            [
                ("nrqeb008.ash6", "Ethernet3/1/1", 100308),
                ("nrqeb009.ash6", "Ethernet3/1/1", 100308),
            ],
            standing,
        )
        teardown = list(config.teardown_tasks or ())
        self.assertNotIn("nrqeb009.ash6", [task.hostname for task in teardown])
        self.assertEqual("openr_route_action", teardown[0].task_name)
        withdrawal = _json_params(teardown[0].params)
        self.assertEqual("nrqeb008.ash6", withdrawal["hostname"])
        self.assertEqual(100, withdrawal["delete_count"])
        self.assertIs(True, withdrawal["verify_withdrawal"])
        (restore,) = [
            p
            for task in teardown
            if (p := _json_params(task.params)).get("action")
            == "routing_component_restore"
        ]
        self.assertIn(
            (self._STORE, "Openr"),
            [
                (entry.get("destination"), entry.get("stopped_writer_daemon"))
                for entry in restore["file_restores"]
            ],
        )

    def test_opt_in_without_device_guard_is_rejected(self) -> None:
        with self.assertRaisesRegex(
            TopologyValidationError, "with a device state guard namespace"
        ) as raised:
            self._build(EBB_FY26_SCALE, guard=True)
        (issue,) = raised.exception.issues
        self.assertEqual("device_config.guard_openr_persistent_store", issue.path)
        self.assertEqual("invalid_persistent_store_guard_binding", issue.code)

    def test_opt_in_without_standalone_openr_is_rejected(self) -> None:
        with self.assertRaisesRegex(
            TopologyValidationError, "full-scale standalone"
        ) as raised:
            self._build(
                EBB_FY26_SCALE,
                guard=True,
                profile=BgpPlusPlusProfile.BGP_PLUS_PLUS_WITHOUT_OPEN_R,
                topology_override=ebb_topology(
                    scale=replace(
                        EBB_FY26_SCALE, device_state_guard_namespace="ebb_guard_test"
                    ),
                    openr_mode=OpenRMode.NONE,
                    next_hops=EBB_NEXT_HOPS_IXIA03,
                ),
            )
        (issue,) = raised.exception.issues
        self.assertEqual("device_config.guard_openr_persistent_store", issue.path)
        self.assertEqual("invalid_persistent_store_guard_binding", issue.code)


class BindingPrecheckConvergenceBudgetTest(unittest.TestCase):
    """The stall budget is per binding, not per mode.

    nrqeb007 non-UG converged in 70.85s on the same release that stalled
    nrqeb006 and nrqeb009 non-UG, so keying the relaxed verdict on
    ``enable_update_group`` would blind a gate that is working.
    """

    @staticmethod
    def _startup_convergence_params(config) -> list[dict]:
        return [
            json.loads(check.check_params.json_params)
            for playbook in config.playbooks or []
            for check in playbook.prechecks or []
            if check.check_id == "startup_bgp_convergence"
        ]

    def test_stalling_non_ug_bindings_treat_a_late_boot_as_advisory(self):
        from taac.testconfigs.routing import cicd_ebb_int_tc

        for config in (
            cicd_ebb_int_tc.NRQEB006_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG,
            cicd_ebb_int_tc.NRQEB009_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG,
        ):
            with self.subTest(config=config.name):
                payloads = self._startup_convergence_params(config)
                self.assertTrue(payloads)
                for params in payloads:
                    self.assertEqual(600, params["convergence_threshold"])
                    self.assertEqual(1200, params["hard_timeout_seconds"])
                    self.assertFalse(params["fail_on_converged_late"])

    def test_every_other_binding_keeps_todays_verdict(self):
        from taac.testconfigs.routing import cicd_ebb_int_tc

        for config in (
            cicd_ebb_int_tc.NRQEB007_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG,
            cicd_ebb_int_tc.NRQEB008_STAGE1_FULL_SCALE_TEST_CONFIG_NO_UG,
            cicd_ebb_int_tc.NRQEB009_STAGE1_FULL_SCALE_TEST_CONFIG_UG,
        ):
            with self.subTest(config=config.name):
                payloads = self._startup_convergence_params(config)
                self.assertTrue(payloads)
                for params in payloads:
                    self.assertEqual(600, params["convergence_threshold"])
                    self.assertEqual(600, params["hard_timeout_seconds"])
                    self.assertNotIn("fail_on_converged_late", params)
