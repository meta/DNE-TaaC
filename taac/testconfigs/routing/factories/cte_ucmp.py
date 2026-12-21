# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.
# pyre-unsafe
"""CTE UCMP feature testconfig factories.

Wave 2C — moved verbatim from
``testconfigs/routing/test_config_cte_ucmp.py`` and
``testconfigs/routing/test_config_cte_ucmp_stand_alone.py``. Both bodies
retain their private module-level constants; only DUT identity fields are
sourced from ``physical_inventory``. The ``name`` field is a required kwarg so the
lifecycle binding preserves the legacy ``TestConfig.name`` verbatim and the
golden manifest hash stays byte-identical.

See ``fbcode/neteng/test_infra/routing_qualification/docs/taac/TESTCONFIGS.md`` for the factory contract.
"""

import json
import typing as t

from ixia.ixia import types as ixia_types
from taac.abstractions.physical_inventory import PhysicalInventory
from taac.health_checks.healthcheck_definitions import (
    create_core_dumps_snapshot_check,
    create_lldp_check,
    create_port_state_check,
)
from taac.playbooks.playbook_definitions import (
    create_baseline_ecmp_playbook,
    create_cte_perf_playbooks,
    create_extra_weights_added_to_policy,
    create_hw_aware_ucmp_no_fit_playbooks,
    create_hw_aware_ucmp_playbooks,
    create_test_case_10_playbooks,
    create_test_case_12_playbooks,
    create_test_case_13_playbooks,
    create_test_case_14_playbooks,
    create_test_case_1_playbooks,
    create_test_case_3_playbooks,
    create_test_case_4_playbooks,
    create_test_case_6_playbooks,
    create_test_case_7_playbooks,
    create_test_case_8_playbooks,
    create_test_case_9_playbooks,
    create_test_case_fallback_to_ecmp_playbooks,
    create_ucmp_iteration_playbook,
    create_zero_weight_no_flag_playbooks,
    create_zero_weight_playbooks,
    CTE_PERF_ARMS,
    HW_AWARE_ECMP_WIDTH,
    HW_FLAG_OFF_CMD,
)
from taac.task_definitions import (
    create_configure_parallel_bgp_peers_task,
    create_coop_apply_patchers_task,
    create_coop_register_patcher_task,
    create_coop_unregister_patchers_task,
    create_run_commands_on_shell_task,
    create_wait_for_agent_convergence_task,
)
from taac.test_as_a_config import types as taac_types
from taac.test_as_a_config.types import (
    BasicPortConfig,
    BasicTrafficItemConfig,
    BgpConfig,
    DeviceGroupConfig,
    Endpoint,
    IpAddressesConfig,
    Playbook,
    RouteScale,
    RouteScaleSpec,
    TestConfig,
    TrafficEndpoint,
)


__all__ = [
    "create_cte_ucmp_qzd_test_config",
    "create_cte_ucmp_ssw_stand_alone_test_config",
    "create_cte_ucmp_stand_alone_test_config",
]


# =============================================================================
# CTE UCMP QZD — Inter-DC VIP Traffic Balancing (multi-node logical_topology)
# =============================================================================
#
# fa001-du004.qzd1 (DUT) advertises VIP_V6_SOURCE and receives VIP
# advertisements from 3 IXIA-simulated DCs on 3 spine switches. See the docstring
# on ``create_cte_ucmp_qzd_test_config`` for the full spec.

_CTE_UCMP_PRECHECKS = [
    create_lldp_check(),
    create_port_state_check(),
]

_CTE_UCMP_POSTCHECKS = [
    create_lldp_check(),
    create_port_state_check(),
]

_CTE_UCMP_SNAPSHOT_CHECKS = [
    create_core_dumps_snapshot_check(),
]


def _add_checks_to_playbooks(
    playbooks: list[Playbook],
) -> list[Playbook]:
    """Add standard prechecks/postchecks/snapshot_checks to each playbook."""
    return [
        pb(
            prechecks=list(pb.prechecks or []) + _CTE_UCMP_PRECHECKS,
            postchecks=list(pb.postchecks or []) + _CTE_UCMP_POSTCHECKS,
            snapshot_checks=list(pb.snapshot_checks or []) + _CTE_UCMP_SNAPSHOT_CHECKS,
        )
        for pb in playbooks
    ]


# VIP Configuration Constants
_QZD_VIP_V4 = "203.0.113.0/24"
_QZD_VIP_V6 = "2402:db00:1100::/64"  # VIP prefix (matches VIP_V6_SOURCE)
_QZD_VIP_V6_WITHOUT_MASK = "2402:db00:1100"
_QZD_VIP_COMMUNITY = "65441:260"

_QZD_NON_VIP_COMMUNITY = "65441:132"
_QZD_NON_VIP_V6 = "2402:db00:1300::/64"
_QZD_NON_VIP_V6_WITHOUT_MASK = "2402:db00:1300"

# DC Configuration
_QZD_DC1_ASN = 50001
_QZD_DC2_ASN = 50002
_QZD_DC3_ASN = 50003

# UCMP Weights
_QZD_DC1_WEIGHT = 10
_QZD_DC2_WEIGHT = 5
_QZD_DC3_WEIGHT = 2

# Spine endpoints (multi-node, no shared chassis IP — hardcoded here per Wave 2C).
_QZD_SPINE_DC1 = "ssw004.s002.f01.qzd1"
_QZD_SPINE_DC2 = "ssw004.s003.f01.qzd1"
_QZD_SPINE_DC3 = "ssw004.s004.f01.qzd1"
_QZD_DUT_IXIA_PORT = "eth6/16/1"
_QZD_SPINE_IXIA_PORT = "eth8/16/1"


def create_cte_ucmp_qzd_test_config(
    physical_inventory: PhysicalInventory,
    *,
    name: str,
) -> TestConfig:
    """CTE UCMP QZD Lab TestConfig for Inter-DC VIP Traffic Balancing.

    Multi-node logical_topology:
      - DUT (from ``physical_inventory.device_name``, expected ``fa001-du004.qzd1``) —
        advertises VIP_V6_SOURCE with UCMP policy under test.
      - 3 spine switches (hardcoded ``ssw004.s{002,003,004}.f01.qzd1``) —
        simulate 3 DCs advertising the same VIP prefix with AS_PATH prepending.

    See legacy ``test_config_cte_ucmp.py`` docstring for the full spec
    (Test Cases 1/3/4/6/7/8/9/10/12/13/14 + fallback-to-ECMP + extra-weights).

    Also adds ``zw_dc3_zero_no_flag`` (DC3 weight 0 without
    ``allow_zero_weight_pruning``), which must match production bgpd.
    """
    assert physical_inventory.device_name == "fa001-du004.qzd1", (
        f"create_cte_ucmp_qzd_test_config Wave 2C is hardcoded to "
        f"fa001-du004.qzd1; got physical_inventory.device_name={physical_inventory.device_name!r}."
    )
    dut_name = physical_inventory.device_name

    config = TestConfig(
        name=name,
        skip_ixia_protocol_verification=True,
        basset_pool="dne.test",
        log_collection_timeout=180,
        basset_reservation_time_hr=4,
        ignore_down_circuits=True,
        ignore_circuit_fbnet_status=False,
        endpoints=[
            # fa-du device is the DUT where we configure UCMP policy
            Endpoint(
                name=dut_name,
                dut=True,
                ixia_ports=[_QZD_DUT_IXIA_PORT],
            ),
            # Spine switches are part of network topology (non-DUTs)
            Endpoint(
                name=_QZD_SPINE_DC1,
                dut=False,
                ixia_ports=[_QZD_SPINE_IXIA_PORT],
            ),
            Endpoint(
                name=_QZD_SPINE_DC2,
                dut=False,
                ixia_ports=[_QZD_SPINE_IXIA_PORT],
            ),
            Endpoint(
                name=_QZD_SPINE_DC3,
                dut=False,
                ixia_ports=[_QZD_SPINE_IXIA_PORT],
            ),
        ],
        # Deprecated - define at playbook level
        # prechecks - moved to playbook level
        # postchecks - moved to playbook level
        # snapshot_checks - moved to playbook level
        basic_port_configs=[
            BasicPortConfig(
                endpoint=f"{dut_name}:{_QZD_DUT_IXIA_PORT}",
                device_group_configs=[
                    DeviceGroupConfig(
                        device_group_index=0,
                        multiplier=1,
                        v6_addresses_config=IpAddressesConfig(
                            starting_ip="2401:db00:e50f:3:6::2",
                            gateway_starting_ip="2401:db00:e50f:3:6::1",
                        ),
                        v6_bgp_config=BgpConfig(
                            local_as_4_bytes=64903,  # AS for fa001-du004
                            enable_4_byte_local_as=True,
                            bgp_capabilities=[ixia_types.BgpCapability.IpV6Unicast],
                            enable_graceful_restart=True,
                            graceful_restart_timer=120,
                            advertise_end_of_rib=True,
                            route_scales=[
                                RouteScaleSpec(
                                    network_group_index=0,
                                    multiplier=1,
                                    v6_route_scale=RouteScale(
                                        prefix_name="VIP_V6_SOURCE",
                                        starting_prefixes="2402:db00:1200::",
                                        prefix_length=64,
                                        multiplier=1,
                                        prefix_count=1000,
                                        ip_address_family=ixia_types.IpAddressFamily.IPV6,
                                        bgp_communities=["65441:260"],
                                    ),
                                ),
                            ],
                        ),
                    ),
                ],
            ),
            BasicPortConfig(
                endpoint=f"{_QZD_SPINE_DC1}:{_QZD_SPINE_IXIA_PORT}",
                device_group_configs=[
                    DeviceGroupConfig(
                        device_group_index=0,
                        multiplier=1,
                        enable=False,  # Start disabled, enabled by playbook when DC1 comes online
                        device_group_name="IXIA_DC1_ADVERTISER",  # Single device group for DC1
                        v6_addresses_config=IpAddressesConfig(
                            starting_ip="2401:db00:e50d:311:8::2",
                            gateway_starting_ip="2401:db00:e50d:311:8::1",
                        ),
                        v6_bgp_config=BgpConfig(
                            local_as_4_bytes=65403,  # All spines share same AS
                            enable_4_byte_local_as=True,
                            bgp_capabilities=[ixia_types.BgpCapability.IpV6Unicast],
                            enable_graceful_restart=True,
                            graceful_restart_timer=120,
                            advertise_end_of_rib=True,
                            route_scales=[
                                # Network Group 0: VIP routes (UCMP)
                                RouteScaleSpec(
                                    network_group_index=0,
                                    multiplier=1,
                                    v6_route_scale=RouteScale(
                                        prefix_name="VIP_V6_DC1",
                                        starting_prefixes="2402:db00:1100::",
                                        prefix_length=64,
                                        multiplier=1,
                                        prefix_count=1000,
                                        ip_address_family=ixia_types.IpAddressFamily.IPV6,
                                        bgp_communities=["65441:259"],
                                        as_path_prepend_numbers=[
                                            [_QZD_DC1_ASN]
                                        ],  # Prepend DC1 ASN to differentiate
                                    ),
                                ),
                                # Network Group 1: Non-VIP routes (ECMP)
                                RouteScaleSpec(
                                    network_group_index=1,
                                    multiplier=1,
                                    v6_route_scale=RouteScale(
                                        prefix_name="NON_VIP_V6_DC1",
                                        starting_prefixes=_QZD_NON_VIP_V6_WITHOUT_MASK
                                        + "::",
                                        prefix_length=64,
                                        multiplier=1,
                                        prefix_count=1000,
                                        ip_address_family=ixia_types.IpAddressFamily.IPV6,
                                        bgp_communities=[
                                            "65529:34814",
                                            "65441:131",
                                        ],
                                        as_path_prepend_numbers=[
                                            [_QZD_DC1_ASN]
                                        ],  # Same AS_PATH as VIP routes
                                    ),
                                ),
                            ],
                        ),
                    ),
                ],
            ),
            BasicPortConfig(
                endpoint=f"{_QZD_SPINE_DC2}:{_QZD_SPINE_IXIA_PORT}",
                device_group_configs=[
                    DeviceGroupConfig(
                        device_group_index=0,
                        multiplier=1,
                        enable=False,  # Start disabled, enabled by playbook when DC2 comes online
                        device_group_name="IXIA_DC2_ADVERTISER",  # Single device group for DC2
                        v6_addresses_config=IpAddressesConfig(
                            starting_ip="2401:db00:e50d:321:8::2",
                            gateway_starting_ip="2401:db00:e50d:321:8::1",
                        ),
                        v6_bgp_config=BgpConfig(
                            local_as_4_bytes=65403,  # All spines share same AS
                            enable_4_byte_local_as=True,
                            bgp_capabilities=[ixia_types.BgpCapability.IpV6Unicast],
                            enable_graceful_restart=True,
                            graceful_restart_timer=120,
                            advertise_end_of_rib=True,
                            route_scales=[
                                # Network Group 0: VIP routes (UCMP)
                                RouteScaleSpec(
                                    network_group_index=0,
                                    multiplier=1,
                                    v6_route_scale=RouteScale(
                                        prefix_name="VIP_V6_DC2",
                                        starting_prefixes="2402:db00:1100::",
                                        prefix_length=64,
                                        multiplier=1,
                                        prefix_count=1000,
                                        ip_address_family=ixia_types.IpAddressFamily.IPV6,
                                        bgp_communities=["65441:259"],
                                        as_path_prepend_numbers=[
                                            [_QZD_DC2_ASN]
                                        ],  # Prepend DC2 ASN to differentiate
                                    ),
                                ),
                                # Network Group 1: Non-VIP routes (ECMP)
                                RouteScaleSpec(
                                    network_group_index=1,
                                    multiplier=1,
                                    v6_route_scale=RouteScale(
                                        prefix_name="NON_VIP_V6_DC2",
                                        starting_prefixes=_QZD_NON_VIP_V6_WITHOUT_MASK
                                        + "::",
                                        prefix_length=64,
                                        multiplier=1,
                                        prefix_count=1000,
                                        ip_address_family=ixia_types.IpAddressFamily.IPV6,
                                        bgp_communities=[
                                            "65529:34814",
                                            "65441:131",
                                        ],
                                        as_path_prepend_numbers=[
                                            [_QZD_DC2_ASN]
                                        ],  # Same AS_PATH as VIP routes
                                    ),
                                ),
                            ],
                        ),
                    ),
                ],
            ),
            BasicPortConfig(
                endpoint=f"{_QZD_SPINE_DC3}:{_QZD_SPINE_IXIA_PORT}",
                device_group_configs=[
                    DeviceGroupConfig(
                        device_group_index=0,
                        multiplier=1,
                        enable=False,  # Start disabled, enabled by playbook when DC3 comes online
                        device_group_name="IXIA_DC3_ADVERTISER",  # Single device group for DC3
                        v6_addresses_config=IpAddressesConfig(
                            starting_ip="2401:db00:e50d:331:8::2",
                            gateway_starting_ip="2401:db00:e50d:331:8::1",
                        ),
                        v6_bgp_config=BgpConfig(
                            local_as_4_bytes=65403,  # All spines share same AS
                            enable_4_byte_local_as=True,
                            bgp_capabilities=[ixia_types.BgpCapability.IpV6Unicast],
                            enable_graceful_restart=True,
                            graceful_restart_timer=120,
                            advertise_end_of_rib=True,
                            route_scales=[
                                # Network Group 0: VIP routes (UCMP)
                                RouteScaleSpec(
                                    network_group_index=0,
                                    multiplier=1,
                                    v6_route_scale=RouteScale(
                                        prefix_name="VIP_V6_DC3",
                                        starting_prefixes="2402:db00:1100::",
                                        prefix_length=64,
                                        multiplier=1,
                                        prefix_count=1000,
                                        ip_address_family=ixia_types.IpAddressFamily.IPV6,
                                        bgp_communities=["65441:259"],
                                        as_path_prepend_numbers=[
                                            [_QZD_DC3_ASN]
                                        ],  # Prepend DC3 ASN to differentiate
                                    ),
                                ),
                                # Network Group 1: Non-VIP routes (ECMP)
                                RouteScaleSpec(
                                    network_group_index=1,
                                    multiplier=1,
                                    v6_route_scale=RouteScale(
                                        prefix_name="NON_VIP_V6_DC3",
                                        starting_prefixes=_QZD_NON_VIP_V6_WITHOUT_MASK
                                        + "::",
                                        prefix_length=64,
                                        multiplier=1,
                                        prefix_count=1000,
                                        ip_address_family=ixia_types.IpAddressFamily.IPV6,
                                        bgp_communities=[
                                            "65529:34814",
                                            "65441:131",
                                        ],
                                        as_path_prepend_numbers=[
                                            [_QZD_DC3_ASN]
                                        ],  # Same AS_PATH as VIP routes
                                    ),
                                ),
                            ],
                        ),
                    ),
                ],
            ),
        ],
        # Traffic configuration - fa-du sends traffic to all 3 DC spines
        basic_traffic_item_configs=[
            BasicTrafficItemConfig(
                src_endpoints=[
                    TrafficEndpoint(
                        name=f"{dut_name}:{_QZD_DUT_IXIA_PORT}",
                        network_group_index=0,
                        device_group_index=0,
                    ),
                ],
                dest_endpoints=[
                    TrafficEndpoint(
                        name=f"{_QZD_SPINE_DC1}:{_QZD_SPINE_IXIA_PORT}",
                        network_group_index=0,
                        device_group_index=0,
                    ),
                    TrafficEndpoint(
                        name=f"{_QZD_SPINE_DC2}:{_QZD_SPINE_IXIA_PORT}",
                        network_group_index=0,
                        device_group_index=0,
                    ),
                    TrafficEndpoint(
                        name=f"{_QZD_SPINE_DC3}:{_QZD_SPINE_IXIA_PORT}",
                        network_group_index=0,
                        device_group_index=0,
                    ),
                ],
                name="UCMP_TEST_TRAFFIC",
                line_rate_type=ixia_types.RateType.PERCENT_LINE_RATE,
                line_rate=10,
                traffic_type=ixia_types.TrafficType.IPV6,
                src_dest_mesh=ixia_types.SrcDestMeshType.MANY_TO_MANY,
                merge_destinations=True,
                bidirectional=False,
            ),
            # TC6: Non-VIP traffic stream (ECMP)
            BasicTrafficItemConfig(
                src_endpoints=[
                    TrafficEndpoint(
                        name=f"{dut_name}:{_QZD_DUT_IXIA_PORT}",
                        network_group_index=0,
                        device_group_index=0,
                    ),
                ],
                dest_endpoints=[
                    TrafficEndpoint(
                        name=f"{_QZD_SPINE_DC1}:{_QZD_SPINE_IXIA_PORT}",
                        network_group_index=1,  # Network group 1 (non-VIP routes)
                        device_group_index=0,
                    ),
                    TrafficEndpoint(
                        name=f"{_QZD_SPINE_DC2}:{_QZD_SPINE_IXIA_PORT}",
                        network_group_index=1,  # Network group 1 (non-VIP routes)
                        device_group_index=0,
                    ),
                    TrafficEndpoint(
                        name=f"{_QZD_SPINE_DC3}:{_QZD_SPINE_IXIA_PORT}",
                        network_group_index=1,  # Network group 1 (non-VIP routes)
                        device_group_index=0,
                    ),
                ],
                name="NON_VIP_TEST_TRAFFIC",
                line_rate_type=ixia_types.RateType.PERCENT_LINE_RATE,
                line_rate=10,  # Lower rate for non-VIP traffic
                traffic_type=ixia_types.TrafficType.IPV6,
                src_dest_mesh=ixia_types.SrcDestMeshType.MANY_TO_MANY,
                merge_destinations=True,
                bidirectional=False,
            ),
        ],
        # Playbooks for Test Case 1 (Progressive DC Bring-up), Test Case 3 (ECMP to UCMP Transition),
        # Test Case 4 (DC Withdrawal), and Test Case 6 (Policy Isolation)
        playbooks=_add_checks_to_playbooks(
            create_test_case_1_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,  # Use full prefix notation (2402:db00:1100::/64)
                dc1_asn=_QZD_DC1_ASN,
                dc2_asn=_QZD_DC2_ASN,
                dc3_asn=_QZD_DC3_ASN,
                dc1_weight=_QZD_DC1_WEIGHT,
                dc2_weight=_QZD_DC2_WEIGHT,
                dc3_weight=_QZD_DC3_WEIGHT,
            )
            + create_test_case_3_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc1_asn=_QZD_DC1_ASN,
                dc2_asn=_QZD_DC2_ASN,
                dc3_asn=_QZD_DC3_ASN,
                dc1_weight=_QZD_DC1_WEIGHT,
                dc2_weight=_QZD_DC2_WEIGHT,
                dc3_weight=_QZD_DC3_WEIGHT,
            )
            + create_test_case_4_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc1_asn=_QZD_DC1_ASN,
                dc2_asn=_QZD_DC2_ASN,
                dc3_asn=_QZD_DC3_ASN,
                dc1_weight=_QZD_DC1_WEIGHT,
                dc2_weight=_QZD_DC2_WEIGHT,
                dc3_weight=_QZD_DC3_WEIGHT,
            )
            + create_test_case_6_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                non_vip_community=_QZD_NON_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                non_vip_v6=_QZD_NON_VIP_V6,
                dc1_asn=_QZD_DC1_ASN,
                dc2_asn=_QZD_DC2_ASN,
                dc3_asn=_QZD_DC3_ASN,
                dc1_weight=_QZD_DC1_WEIGHT,
                dc2_weight=_QZD_DC2_WEIGHT,
                dc3_weight=_QZD_DC3_WEIGHT,
            )
            + create_test_case_7_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc1_asn=_QZD_DC1_ASN,
                dc2_asn=_QZD_DC2_ASN,
                dc3_asn=_QZD_DC3_ASN,
                dc1_weight=_QZD_DC1_WEIGHT,
                dc2_weight=_QZD_DC2_WEIGHT,
                dc3_weight=_QZD_DC3_WEIGHT,
                dc1_neighbor_hostname=_QZD_SPINE_DC1,  # DC1 spine for link failure simulation
                num_interfaces_to_flap=2,  # Shut down 2 of 4 links (50% link failure)
            )
            + create_test_case_8_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc1_asn=_QZD_DC1_ASN,
                dc2_asn=_QZD_DC2_ASN,
                dc3_asn=_QZD_DC3_ASN,
                dc1_weight=_QZD_DC1_WEIGHT,
                dc2_weight=_QZD_DC2_WEIGHT,
                dc3_weight=_QZD_DC3_WEIGHT,
                dc1_neighbor_hostname=_QZD_SPINE_DC1,  # DC1 spine for link failure simulation
            )
            + create_test_case_9_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc1_asn=_QZD_DC1_ASN,
                dc2_asn=_QZD_DC2_ASN,
                dc3_asn=_QZD_DC3_ASN,
                dc1_weight=_QZD_DC1_WEIGHT,
                dc2_weight=_QZD_DC2_WEIGHT,
                dc3_weight=_QZD_DC3_WEIGHT,
            )
            + create_test_case_10_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc1_asn=_QZD_DC1_ASN,
                dc2_asn=_QZD_DC2_ASN,
                dc3_asn=_QZD_DC3_ASN,
                dc1_weight=_QZD_DC1_WEIGHT,
                dc2_weight=_QZD_DC2_WEIGHT,
                dc3_weight=_QZD_DC3_WEIGHT,
            )
            + create_test_case_14_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc1_asn=_QZD_DC1_ASN,
                dc2_asn=_QZD_DC2_ASN,
                dc3_asn=_QZD_DC3_ASN,
                dc1_weight=_QZD_DC1_WEIGHT,
                dc2_weight=_QZD_DC2_WEIGHT,
                dc3_weight=_QZD_DC3_WEIGHT,
                dc1_device_name=_QZD_SPINE_DC1,  # DC1 spine for drain testing
            )
            + create_test_case_12_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc1_asn=_QZD_DC1_ASN,
                dc2_asn=_QZD_DC2_ASN,
                dc3_asn=_QZD_DC3_ASN,
                dc1_weight=_QZD_DC1_WEIGHT,
                dc2_weight=_QZD_DC2_WEIGHT,
                dc3_weight=_QZD_DC3_WEIGHT,
                iter=5,
            )
            + create_test_case_13_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc1_asn=_QZD_DC1_ASN,
                dc2_asn=_QZD_DC2_ASN,
                dc3_asn=_QZD_DC3_ASN,
                dc1_weight=_QZD_DC1_WEIGHT,
                dc2_weight=_QZD_DC2_WEIGHT,
                dc3_weight=_QZD_DC3_WEIGHT,
                iter=5,
            )
            + create_extra_weights_added_to_policy(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc1_asn=_QZD_DC1_ASN,
                dc2_asn=_QZD_DC2_ASN,
                dc3_asn=_QZD_DC3_ASN,
                dc1_weight=_QZD_DC1_WEIGHT,
                dc2_weight=_QZD_DC2_WEIGHT,
                dc3_weight=_QZD_DC3_WEIGHT,
            )
            + create_test_case_fallback_to_ecmp_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc1_asn=_QZD_DC1_ASN,
                dc2_asn=_QZD_DC2_ASN,
                dc3_asn=_QZD_DC3_ASN,
                dc1_weight=_QZD_DC1_WEIGHT,
                dc2_weight=_QZD_DC2_WEIGHT,
                dc3_weight=_QZD_DC3_WEIGHT,
            )
        ),
    )
    return config(
        playbooks=list(config.playbooks)
        + _add_checks_to_playbooks(
            create_zero_weight_no_flag_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc_asns=[_QZD_DC1_ASN, _QZD_DC2_ASN, _QZD_DC3_ASN],
                dc_weights=[_QZD_DC1_WEIGHT, _QZD_DC2_WEIGHT, _QZD_DC3_WEIGHT],
            )
        )
    )


# =============================================================================
# CTE UCMP STAND ALONE — thrift-API-driven UCMP weight changes (single-node)
# =============================================================================
#
# DUT hosts 1 uplink eBGP peer + 12 downlink confed peers across 3 DCs.
# See legacy ``test_config_cte_ucmp_stand_alone.py`` docstring for the spec.

# BGP peer groups and route maps
_STAND_PEERGROUP_UPLINK_V6 = "PEERGROUP_FSW_SSW_V6"
_STAND_PEERGROUP_DOWNLINK_V6 = "PEERGROUP_FSW_RSW_V6"

# IP addressing
_STAND_IXIA_UPLINK_IC_PARENT_NETWORK_V6 = "2401:db00:e50d:11:9"
_STAND_IXIA_DOWNLINK_IC_PARENT_NETWORK_V6 = "2401:db00:e50d:11:8"

# AS numbers
_STAND_REMOTE_UPLINK_AS = 65000
_STAND_REMOTE_DOWNLINK_AS = 2000
_STAND_IS_UPLINK_PEER_CONFED = "False"
_STAND_IS_DOWNLINK_PEER_CONFED = "True"

# Communities
_STAND_IXIA_UPLINK_COMMUNITIES = [
    "65441:196",
    "65441:9001",
    "65441:9002",
    "65441:9003",
    "65441:9004",
    "65441:9005",
]
_STAND_IXIA_DOWNLINK_COMMUNITIES = [
    "65441:194",
    "65441:260",  # VIP community — required for UCMP policy matching
    "65441:9001",
    "65441:9002",
    "65441:9003",
    "65441:9004",
    "65441:9005",
]

# UCMP Test Constants
_STAND_VIP_V6_PREFIX = "2402:db00:1100"

_STAND_DC1_ASN = 50001
_STAND_DC2_ASN = 50002
_STAND_DC3_ASN = 50003
_STAND_DC_ASNS = [_STAND_DC1_ASN, _STAND_DC2_ASN, _STAND_DC3_ASN]

_STAND_PEERS_PER_DC = 4
_STAND_TOTAL_DOWNLINK_PEERS = _STAND_PEERS_PER_DC * len(_STAND_DC_ASNS)  # 12

_STAND_PER_PEER_MAX_ROUTE_LIMIT = "10000"
_STAND_PREFIX_COUNT_V6 = 1000


def _stand_alone_downlink_device_groups() -> list[taac_types.DeviceGroupConfig]:
    """Create 3 downlink DGs, each with 4 peers, advertising same VIP prefix."""
    dgs = []
    for i, dc_asn in enumerate(_STAND_DC_ASNS):
        # Each DG gets a separate IP range on the downlink subnet
        # DG0: starts at ::11, DG1: starts at ::19, DG2: starts at ::21
        ixia_start = 0x11 + i * (_STAND_PEERS_PER_DC * 2)
        gw_start = 0x10 + i * (_STAND_PEERS_PER_DC * 2)

        dgs.append(
            taac_types.DeviceGroupConfig(
                device_group_index=i,
                device_group_name=f"IXIA_DC{i + 1}_ADVERTISER",
                multiplier=_STAND_PEERS_PER_DC,
                v6_addresses_config=taac_types.IpAddressesConfig(
                    starting_ip=f"{_STAND_IXIA_DOWNLINK_IC_PARENT_NETWORK_V6}::{ixia_start:x}",
                    increment_ip="0:0:0:0::2",
                    gateway_starting_ip=f"{_STAND_IXIA_DOWNLINK_IC_PARENT_NETWORK_V6}::{gw_start:x}",
                    gateway_increment_ip="0:0:0:0::2",
                    mask=127,
                ),
                v6_bgp_config=taac_types.BgpConfig(
                    local_as_4_bytes=_STAND_REMOTE_DOWNLINK_AS
                    + i * _STAND_PEERS_PER_DC,
                    local_as_increment=1,
                    enable_4_byte_local_as=True,
                    is_confed=True,
                    bgp_capabilities=[ixia_types.BgpCapability.IpV6Unicast],
                    route_scales=[
                        taac_types.RouteScaleSpec(
                            network_group_index=0,
                            multiplier=1,
                            v6_route_scale=taac_types.RouteScale(
                                prefix_name=f"VIP_V6_DC{i + 1}",
                                starting_prefixes=f"{_STAND_VIP_V6_PREFIX}::",
                                prefix_length=64,
                                multiplier=1,
                                prefix_count=_STAND_PREFIX_COUNT_V6,
                                prefix_step="0:0:0:0::",
                                ip_address_family=ixia_types.IpAddressFamily.IPV6,
                                bgp_communities=_STAND_IXIA_DOWNLINK_COMMUNITIES,
                                as_path_prepend_numbers=[[dc_asn]],
                            ),
                        ),
                    ],
                ),
            )
        )
    return dgs


def create_cte_ucmp_stand_alone_test_config(
    physical_inventory: PhysicalInventory, *, name: str
) -> TestConfig:
    """CTE UCMP Stand-Alone TestConfig for thrift-API-driven UCMP weight changes.

    Single-DUT topology on ``physical_inventory.device_name`` (expected
    ``fsw003.p003.f01.qzd1``):
      - Uplink port (from ``physical_inventory.ixia_ports[0]``): 1 eBGP peer traffic source.
      - Downlink port (from ``physical_inventory.ixia_ports[1]``): 12 confed peers across
        3 DCs, all advertising the same VIP prefix pool.
    """
    assert physical_inventory.device_name == "fsw003.p003.f01.qzd1", (
        f"create_cte_ucmp_stand_alone_test_config Wave 2C is hardcoded to "
        f"fsw003.p003.f01.qzd1; got physical_inventory.device_name={physical_inventory.device_name!r}."
    )
    assert physical_inventory.mac_address is not None, (
        "PhysicalInventory must have mac_address set (used as DUT MAC in Endpoint)"
    )
    assert len(physical_inventory.ixia_ports) >= 2, (
        "PhysicalInventory must have >= 2 IXIA ports (uplink + downlink)"
    )

    device_name = physical_inventory.device_name
    ixia_chassis_ip = physical_inventory.ixia_chassis_ip
    uplink_iface, uplink_chassis_port = physical_inventory.ixia_ports[0]
    downlink_iface, downlink_chassis_port = physical_inventory.ixia_ports[1]

    direct_ixia_connections = [
        taac_types.DirectIxiaConnection(
            interface=uplink_iface,
            ixia_chassis_ip=ixia_chassis_ip,
            ixia_port=uplink_chassis_port,
        ),
        taac_types.DirectIxiaConnection(
            interface=downlink_iface,
            ixia_chassis_ip=ixia_chassis_ip,
            ixia_port=downlink_chassis_port,
        ),
    ]

    return TestConfig(
        name=name,
        skip_ixia_protocol_verification=True,
        basset_pool="dne.test",
        basset_reservation_time_hr=4,
        log_collection_timeout=180,
        endpoints=[
            taac_types.Endpoint(
                name=device_name,
                ixia_ports=[uplink_iface, downlink_iface],
                dut=True,
                mac_address=physical_inventory.mac_address,
                direct_ixia_connections=direct_ixia_connections,
            ),
        ],
        # Deprecated - define at playbook level
        # prechecks - moved to playbook level
        # postchecks - moved to playbook level
        # snapshot_checks - moved to playbook level
        # ================================================================
        # Setup Tasks (COOP patchers from best_path_eval)
        # ================================================================
        setup_tasks=[
            # ---- Step 1: Clean slate ----
            create_coop_unregister_patchers_task(device_name),
            create_coop_apply_patchers_task(hostnames=[device_name]),
            create_wait_for_agent_convergence_task([device_name]),
            # ---- Step 2: Remove existing BGP peers ----
            create_coop_register_patcher_task(
                hostname=device_name,
                config_name="bgpcpp",
                patcher_name="a_remove_bgp_peers",
                task_name="coop_register_patcher",
                patcher_args={"delete_all": "True"},
                py_func_name="remove_bgp_peers",
            ),
            # ---- Step 3: Enable IXIA ports ----
            create_coop_register_patcher_task(
                hostname=device_name,
                config_name="agent",
                patcher_name="enable_port_all_ixia_ports",
                task_name="coop_register_patcher",
                patcher_args={
                    uplink_iface: "enable",
                    downlink_iface: "enable",
                },
                py_func_name="change_port_admin_state",
            ),
            # ---- Step 4: Update peer groups ----
            create_coop_register_patcher_task(
                hostname=device_name,
                config_name="bgpcpp",
                patcher_name="update_peer_group_patcher_V6_Downlink",
                task_name="coop_register_patcher",
                patcher_args={
                    "name": _STAND_PEERGROUP_DOWNLINK_V6,
                    "attributes_to_update_json": json.dumps(
                        {
                            "disable_ipv4_afi": "True",
                            "v4_over_v6_nexthop": "False",
                            "is_passive": "False",
                            "is_confed_peer": _STAND_IS_DOWNLINK_PEER_CONFED,
                            "max_routes": _STAND_PER_PEER_MAX_ROUTE_LIMIT,
                        }
                    ),
                },
                py_func_name="configure_bgp_peer_group",
            ),
            create_coop_register_patcher_task(
                hostname=device_name,
                config_name="bgpcpp",
                patcher_name=f"update_peer_group_patcher_{_STAND_PEERGROUP_UPLINK_V6}_Uplink",
                task_name="coop_register_patcher",
                patcher_args={
                    "name": _STAND_PEERGROUP_UPLINK_V6,
                    "attributes_to_update_json": json.dumps(
                        {
                            "disable_ipv4_afi": "True",
                            "v4_over_v6_nexthop": "False",
                            "is_passive": "False",
                            "is_confed_peer": _STAND_IS_UPLINK_PEER_CONFED,
                            "max_routes": _STAND_PER_PEER_MAX_ROUTE_LIMIT,
                        }
                    ),
                },
                py_func_name="configure_bgp_peer_group",
            ),
            # ---- Step 5: Configure DUT VLANs and BGP peers ----
            # Uplink: 1 eBGP peer
            create_configure_parallel_bgp_peers_task(
                hostname=device_name,
                configure_vlans_patcher_name="configure_vlans_patcher_uplink",
                add_bgp_peers_patcher_name="add_bgp_peers_patcher_uplink",
                config_json=json.dumps(
                    {
                        uplink_iface: [
                            {
                                "starting_ip": f"{_STAND_IXIA_UPLINK_IC_PARENT_NETWORK_V6}::10",
                                "increment_ip": "0:0:0:0::2",
                                "prefix_length": 127,
                                "description": "Uplink IPv6 Peer (EBGP)",
                                "peer_group_name": _STAND_PEERGROUP_UPLINK_V6,
                                "num_sessions": 1,
                                "remote_as_4_byte": _STAND_REMOTE_UPLINK_AS,
                                "remote_as_4_byte_step": 1,
                                "gateway_starting_ip": f"{_STAND_IXIA_UPLINK_IC_PARENT_NETWORK_V6}::11",
                                "gateway_increment_ip": "0:0:0:0::2",
                            },
                        ],
                    }
                ),
            ),
            # Downlink: 12 confed peers (3 DCs × 4 peers)
            create_configure_parallel_bgp_peers_task(
                hostname=device_name,
                configure_vlans_patcher_name="configure_vlans_patcher_downlink",
                add_bgp_peers_patcher_name="add_bgp_peers_patcher_downlink",
                config_json=json.dumps(
                    {
                        downlink_iface: [
                            {
                                "starting_ip": f"{_STAND_IXIA_DOWNLINK_IC_PARENT_NETWORK_V6}::10",
                                "increment_ip": "0:0:0:0::2",
                                "prefix_length": 127,
                                "description": "Downlink IPv6 Peers (Confed, 3 DCs × 4 links)",
                                "peer_group_name": _STAND_PEERGROUP_DOWNLINK_V6,
                                "num_sessions": _STAND_TOTAL_DOWNLINK_PEERS,
                                "remote_as_4_byte": _STAND_REMOTE_DOWNLINK_AS,
                                "remote_as_4_byte_step": 1,
                                "gateway_starting_ip": f"{_STAND_IXIA_DOWNLINK_IC_PARENT_NETWORK_V6}::11",
                                "gateway_increment_ip": "0:0:0:0::2",
                            },
                        ],
                    }
                ),
            ),
            # ---- Step 6: Apply all registered patchers ----
            create_coop_apply_patchers_task(hostnames=[device_name]),
            create_wait_for_agent_convergence_task([device_name]),
        ],
        teardown_tasks=[create_coop_unregister_patchers_task(device_name)],
        # ================================================================
        # IXIA Port Configs
        # ================================================================
        basic_port_configs=[
            # ---- UPLINK PORT: Traffic source ----
            taac_types.BasicPortConfig(
                endpoint=f"{device_name}:{uplink_iface}",
                device_group_configs=[
                    taac_types.DeviceGroupConfig(
                        device_group_index=0,
                        multiplier=1,
                        v6_addresses_config=taac_types.IpAddressesConfig(
                            starting_ip=f"{_STAND_IXIA_UPLINK_IC_PARENT_NETWORK_V6}::11",
                            increment_ip="0:0:0:0::2",
                            gateway_starting_ip=f"{_STAND_IXIA_UPLINK_IC_PARENT_NETWORK_V6}::10",
                            gateway_increment_ip="0:0:0:0::2",
                            mask=127,
                        ),
                        v6_bgp_config=taac_types.BgpConfig(
                            local_as_4_bytes=_STAND_REMOTE_UPLINK_AS,
                            local_as_increment=1,
                            enable_4_byte_local_as=True,
                            is_confed=False,
                            bgp_capabilities=[ixia_types.BgpCapability.IpV6Unicast],
                            route_scales=[
                                taac_types.RouteScaleSpec(
                                    network_group_index=0,
                                    multiplier=1,
                                    v6_route_scale=taac_types.RouteScale(
                                        prefix_name="SOURCE_V6_UPLINK",
                                        starting_prefixes="2402:db00:1200::",
                                        prefix_length=64,
                                        multiplier=1,
                                        prefix_count=_STAND_PREFIX_COUNT_V6,
                                        ip_address_family=ixia_types.IpAddressFamily.IPV6,
                                        bgp_communities=_STAND_IXIA_UPLINK_COMMUNITIES,
                                    ),
                                ),
                            ],
                        ),
                    ),
                ],
            ),
            # ---- DOWNLINK PORT: 3 DCs × 4 peers ----
            taac_types.BasicPortConfig(
                endpoint=f"{device_name}:{downlink_iface}",
                device_group_configs=_stand_alone_downlink_device_groups(),
            ),
        ],
        # ================================================================
        # Traffic Items
        # ================================================================
        basic_traffic_item_configs=[
            taac_types.BasicTrafficItemConfig(
                name="UCMP_STAND_ALONE_TRAFFIC",
                bidirectional=False,
                merge_destinations=True,
                line_rate=10,
                src_dest_mesh=ixia_types.SrcDestMeshType.MANY_TO_MANY,
                src_endpoints=[
                    taac_types.TrafficEndpoint(
                        name=f"{device_name}:{uplink_iface}",
                        device_group_index=0,
                        network_group_index=0,
                    ),
                ],
                dest_endpoints=[
                    taac_types.TrafficEndpoint(
                        name=f"{device_name}:{downlink_iface}",
                        device_group_index=0,
                        network_group_index=0,
                    ),
                    taac_types.TrafficEndpoint(
                        name=f"{device_name}:{downlink_iface}",
                        device_group_index=1,
                        network_group_index=0,
                    ),
                    taac_types.TrafficEndpoint(
                        name=f"{device_name}:{downlink_iface}",
                        device_group_index=2,
                        network_group_index=0,
                    ),
                ],
                traffic_type=ixia_types.TrafficType.IPV6,
                tracking_types=[ixia_types.TrafficStatsTrackingType.TRAFFIC_ITEM],
            ),
        ],
        # ================================================================
        # Playbooks
        # ================================================================
        playbooks=[
            create_baseline_ecmp_playbook(),
            create_ucmp_iteration_playbook(),
        ],
    )


# =============================================================================
# CTE UCMP SSW STAND ALONE — stand-alone topology on an SSW with 3 IXIA ports
# =============================================================================
#
# Same IXIA roles as CTE UCMP STAND ALONE, on an SSW (no confederation): an
# uplink traffic source, DC1 + DC2 advertisers on one port and DC3 on its own
# port, so a pruned DC3 must leave its port idle. The DUT's own BGP peers are
# removed; the test peers sit in dedicated permit-all peer groups.

_SSW_PEERGROUP_UPLINK_V6 = "PEERGROUP_CTE_ZW_UPLINK_V6"
_SSW_PEERGROUP_DOWNLINK_V6 = "PEERGROUP_CTE_ZW_DOWNLINK_V6"
_SSW_BGP_CONFIG_NAMES = ["bgpcpp", "bgpcpp_drain", "bgpcpp_softdrain"]
# COOP BGP configs of an RSW, which has no drain or softdrain config.
RSW_BGP_CONFIG_NAMES = ["bgpcpp"]
# rsw004 IXIA ports carry CWDM4 optics; its default profile there is copper.
RSW_IXIA_PORT_SPEED_PROFILE = ("HUNDREDG", "PROFILE_100G_4_NRZ_CL91_OPTICAL")
# Agent `ecmpWidth` of rsw004 (Tomahawk).
RSW_HW_ECMP_WIDTH = 64
_SSW_PERMIT_ALL_POLICY_TERM = {
    "name": "PERMIT_ALL",
    "description": "",
    "action": {"type": 1},
    "match": {
        "name": "ALWAYS",
        "description": "",
        "match_logic_type": 1,
        "match_entries": [{"type": 20, "match_logic_type": 0}],
    },
}

# Interconnect networks, one per IXIA port (/127 per BGP session).
_SSW_UPLINK_NETWORK_V6 = "2401:db00:e50d:111:7"
_SSW_DC12_NETWORK_V6 = "2401:db00:e50d:111:8"
_SSW_DC3_NETWORK_V6 = "2401:db00:e50d:111:9"

_SSW_TRAFFIC_ITEM = "UCMP_STAND_ALONE_TRAFFIC"
_SSW_DC_WEIGHTS = [10, 5, 2]

# Production FADU scale for the perf_* playbooks: an ATN FADU holds about
# 39k prefixes with about 10 paths each (ODS, December 2026). Each of the 12
# IXIA DC peers advertises this many VIP prefixes, about 470k paths in all.
_PERF_DC_PREFIX_COUNT = 39000
# Above the 39k VIP plus 1k uplink prefixes; ssw002's default limit is 17.5k.
_PERF_SWITCH_PREFIX_LIMIT = 60000
# VIP prefixes per DC peer on a DUT whose hardware cannot hold production
# scale. rsw004 (wedge100s) has about 12.3k free IPv6 LPM entries; 9k VIP plus
# 1k uplink prefixes leaves about 18% free.
RSW_PERF_DC_PREFIX_COUNT = 9000
# Playbooks that run at production scale; they cannot share a TestConfig with
# the other playbooks.
_PERF_PLAYBOOK_NAMES = frozenset(f"perf_{arm}" for arm in CTE_PERF_ARMS)


def _ssw_peer_group_tasks(
    device_name: str,
    peer_group: str,
    description: str,
    max_routes: str = _STAND_PER_PEER_MAX_ROUTE_LIMIT,
    bgp_config_names: t.Sequence[str] = _SSW_BGP_CONFIG_NAMES,
) -> list[taac_types.Task]:
    """Create `peer_group` with permit-all ingress and egress policies.

    bgpd drops the routes a peer sends beyond `max_routes`.

    The policies are registered before the peer group: COOP regenerates the
    bgpd config after every registration, and a peer group that names a
    missing policy makes bgpd abort on reload.
    """
    policy = f"PROPAGATE_EVERYTHING_{peer_group}"
    policy_tasks = [
        create_coop_register_patcher_task(
            hostname=device_name,
            config_names=list(bgp_config_names),
            patcher_name=f"a_add_bgp_policy_statement_{policy}_{direction}",
            task_name="coop_register_patcher",
            patcher_args={
                "name": f"{policy}_{direction}",
                "description": f"CTE zero-weight IXIA {direction}",
                "policy_entries": json.dumps([_SSW_PERMIT_ALL_POLICY_TERM]),
            },
            py_func_name="add_bgp_policy_statement",
        )
        for direction in ("IN", "OUT")
    ]
    return policy_tasks + [
        create_coop_register_patcher_task(
            hostname=device_name,
            config_names=list(bgp_config_names),
            patcher_name=f"add_peer_group_patcher_{peer_group}",
            task_name="add_peer_group_patcher",
            patcher_args={
                "name": peer_group,
                "description": description,
                "disable_ipv4_afi": "True",
                "disable_ipv6_afi": "False",
                "ingress_policy_name": f"{policy}_IN",
                "egress_policy_name": f"{policy}_OUT",
                "bgp_peer_timers_hold_time_seconds": "30",
                "bgp_peer_timers_keep_alive_seconds": "10",
                "bgp_peer_timers_out_delay_seconds": "0",
                "bgp_peer_timers_withdraw_unprog_delay_seconds": "0",
                "peer_tag": "IXIA",
                "max_routes": max_routes,
                "warning_only": "True",
                "warning_limit": "0",
                "next_hop_self": "False",
                "is_confed_peer": "False",
                "is_passive": "False",
                "v4_over_v6_nexthop": "False",
                "link_bandwidth_bps": "auto",
            },
            py_func_name="add_peer_group_patcher",
        ),
    ]


def _ssw_peers_task(
    device_name: str,
    interface: str,
    network: str,
    peer_group: str,
    num_sessions: int,
    remote_as: int,
    description: str,
    patcher_suffix: str,
) -> taac_types.Task:
    """Configure `num_sessions` eBGP peers on /127s of `network`.

    The DUT takes the even address of each /127 from `<network>::10`, the
    IXIA peer the odd one from `::11`. Peer ASNs count up from `remote_as`.
    """
    return create_configure_parallel_bgp_peers_task(
        hostname=device_name,
        configure_vlans_patcher_name=f"configure_vlans_patcher_{patcher_suffix}",
        add_bgp_peers_patcher_name=f"add_bgp_peers_patcher_{patcher_suffix}",
        config_json=json.dumps(
            {
                interface: [
                    {
                        "starting_ip": f"{network}::10",
                        "increment_ip": "0:0:0:0::2",
                        "prefix_length": 127,
                        "description": description,
                        "peer_group_name": peer_group,
                        "num_sessions": num_sessions,
                        "remote_as_4_byte": remote_as,
                        "remote_as_4_byte_step": 1,
                        "gateway_starting_ip": f"{network}::11",
                        "gateway_increment_ip": "0:0:0:0::2",
                    },
                ],
            }
        ),
    )


def _ssw_dc_device_group(
    index: int,
    dc: int,
    network: str,
    ixia_offset: int,
    prefix_count: int = _STAND_PREFIX_COUNT_V6,
) -> DeviceGroupConfig:
    """Return the IXIA device group for DC `dc` (1-based): 4 peers, one DC ASN.

    `ixia_offset` is the peer's position among the sessions on its port.
    Each peer advertises `prefix_count` VIP prefixes.
    """
    ixia_start = 0x11 + ixia_offset * 2
    return DeviceGroupConfig(
        device_group_index=index,
        device_group_name=f"IXIA_DC{dc}_ADVERTISER",
        multiplier=_STAND_PEERS_PER_DC,
        v6_addresses_config=IpAddressesConfig(
            starting_ip=f"{network}::{ixia_start:x}",
            increment_ip="0:0:0:0::2",
            gateway_starting_ip=f"{network}::{ixia_start - 1:x}",
            gateway_increment_ip="0:0:0:0::2",
            mask=127,
        ),
        v6_bgp_config=BgpConfig(
            local_as_4_bytes=_STAND_REMOTE_DOWNLINK_AS + (dc - 1) * _STAND_PEERS_PER_DC,
            local_as_increment=1,
            enable_4_byte_local_as=True,
            is_confed=False,
            bgp_capabilities=[ixia_types.BgpCapability.IpV6Unicast],
            route_scales=[
                RouteScaleSpec(
                    network_group_index=0,
                    multiplier=1,
                    v6_route_scale=RouteScale(
                        prefix_name=f"VIP_V6_DC{dc}",
                        starting_prefixes=f"{_STAND_VIP_V6_PREFIX}::",
                        prefix_length=64,
                        multiplier=1,
                        prefix_count=prefix_count,
                        prefix_step="0:0:0:0::",
                        ip_address_family=ixia_types.IpAddressFamily.IPV6,
                        bgp_communities=_STAND_IXIA_DOWNLINK_COMMUNITIES,
                        as_path_prepend_numbers=[[_STAND_DC_ASNS[dc - 1]]],
                    ),
                ),
            ],
        ),
    )


def create_cte_ucmp_ssw_stand_alone_test_config(
    physical_inventory: PhysicalInventory,
    *,
    name: str,
    playbooks_selected: t.Optional[t.Sequence[str]] = None,
    hw_ecmp_width: int = HW_AWARE_ECMP_WIDTH,
    bgp_config_names: t.Sequence[str] = _SSW_BGP_CONFIG_NAMES,
    ixia_port_speed_profile: t.Optional[t.Tuple[str, str]] = None,
    perf_dc_prefix_count: int = _PERF_DC_PREFIX_COUNT,
) -> TestConfig:
    """CTE UCMP stand-alone TestConfig on an SSW (or RSW) with 3 IXIA ports.

    ``physical_inventory.ixia_ports`` lists, in order, the uplink (1 eBGP
    traffic source), the DC1 + DC2 port (8 eBGP peers) and the DC3 port
    (4 eBGP peers). Every DC advertises the same VIP pool.

    Every CTE UCMP case is a Playbook of this one factory:
    baseline_ecmp_verification, ucmp_random_weight_iterations, the zw_*
    zero-weight playbooks, the hw_* hardware ECMP fit playbooks (each sets
    bgpd's `--read_hw_ecmp_width` itself) and the perf_* playbooks.

    Args:
        physical_inventory: DUT and its 3 IXIA-facing interfaces.
        name: TestConfig name.
        playbooks_selected: Playbook names to run. None runs every playbook
            except perf_*. Selecting perf_* playbooks sets up production
            scale (`perf_dc_prefix_count` VIP prefixes per DC peer and a
            raised switch prefix limit), so they cannot be mixed with the
            others. An unknown name raises ValueError.
        hw_ecmp_width: The DUT's hardware ECMP width, which sets the fitted
            weights the hw_* and perf_fit playbooks expect.
        bgp_config_names: COOP BGP configs to patch. An RSW has only
            `RSW_BGP_CONFIG_NAMES`.
        ixia_port_speed_profile: If set, a (PortSpeed, PortProfileID) name
            pair the 3 IXIA ports are set to, for a DUT whose default port
            profile does not match the IXIA-facing optics.
        perf_dc_prefix_count: VIP prefixes each DC peer advertises for the
            perf_* playbooks. Use `RSW_PERF_DC_PREFIX_COUNT` on a DUT with a
            smaller route table.
    """
    assert len(physical_inventory.ixia_ports) == 3, (
        "PhysicalInventory must list 3 IXIA ports: uplink, DC1+DC2, DC3"
    )
    device_name = physical_inventory.device_name
    uplink_iface, dc12_iface, dc3_iface = (
        iface for iface, _ in physical_inventory.ixia_ports
    )
    peers_per_dc = _STAND_PEERS_PER_DC
    selected = set(playbooks_selected or ())
    perf = bool(selected & _PERF_PLAYBOOK_NAMES)
    if perf and selected - _PERF_PLAYBOOK_NAMES:
        raise ValueError(
            "perf_* playbooks run at production scale and cannot be selected "
            f"with {sorted(selected - _PERF_PLAYBOOK_NAMES)}"
        )
    dc_prefix_count = perf_dc_prefix_count if perf else _STAND_PREFIX_COUNT_V6
    switch_prefix_limit = _PERF_SWITCH_PREFIX_LIMIT if perf else None

    config = TestConfig(
        name=name,
        skip_ixia_protocol_verification=True,
        basset_pool=physical_inventory.basset_pool,
        basset_reservation_time_hr=4,
        log_collection_timeout=180,
        endpoints=[
            Endpoint(
                name=device_name,
                ixia_ports=[uplink_iface, dc12_iface, dc3_iface],
                dut=True,
                # With a chassis IP, use the declared IXIA ports and skip the
                # LLDP and optical switch discovery.
                direct_ixia_connections=(
                    [
                        taac_types.DirectIxiaConnection(
                            interface=iface,
                            ixia_chassis_ip=physical_inventory.primary_ixia_chassis_ip,
                            ixia_port=ixia_port,
                        )
                        for iface, ixia_port in physical_inventory.ixia_ports
                    ]
                    if physical_inventory.primary_ixia_chassis_ip
                    else None
                ),
            ),
        ],
        setup_tasks=[
            create_coop_unregister_patchers_task(device_name),
            create_coop_apply_patchers_task(hostnames=[device_name]),
            create_wait_for_agent_convergence_task([device_name]),
            create_coop_register_patcher_task(
                hostname=device_name,
                config_name="bgpcpp",
                patcher_name="a_remove_bgp_peers",
                task_name="coop_register_patcher",
                patcher_args={"delete_all": "True"},
                py_func_name="remove_bgp_peers",
            ),
            create_coop_register_patcher_task(
                hostname=device_name,
                config_name="agent",
                patcher_name="enable_port_all_ixia_ports",
                task_name="coop_register_patcher",
                patcher_args={
                    uplink_iface: "enable",
                    dc12_iface: "enable",
                    dc3_iface: "enable",
                },
                py_func_name="change_port_admin_state",
            ),
            *(
                [
                    create_coop_register_patcher_task(
                        hostname=device_name,
                        config_name="agent",
                        patcher_name="set_ixia_port_profile",
                        task_name="coop_register_patcher",
                        patcher_args={
                            "intfs": f"{uplink_iface},{dc12_iface},{dc3_iface}",
                            "speed": ixia_port_speed_profile[0],
                            "profile_id": ixia_port_speed_profile[1],
                        },
                        py_func_name="change_speed",
                    )
                ]
                if ixia_port_speed_profile is not None
                else []
            ),
            *(
                [
                    create_coop_register_patcher_task(
                        hostname=device_name,
                        config_names=list(bgp_config_names),
                        patcher_name="configure_bgp_switch_limit",
                        task_name="configure_bgp_switch_limit",
                        patcher_args={"prefix_limit": str(switch_prefix_limit)},
                        py_func_name="configure_bgp_switch_limit",
                    )
                ]
                if switch_prefix_limit is not None
                else []
            ),
            *_ssw_peer_group_tasks(
                device_name,
                _SSW_PEERGROUP_UPLINK_V6,
                "CTE zero-weight IXIA uplink",
                bgp_config_names=bgp_config_names,
            ),
            *_ssw_peer_group_tasks(
                device_name,
                _SSW_PEERGROUP_DOWNLINK_V6,
                "CTE zero-weight IXIA DC advertisers",
                # bgpd drops routes over the limit even with warning_only.
                (
                    _STAND_PER_PEER_MAX_ROUTE_LIMIT
                    if dc_prefix_count <= int(_STAND_PER_PEER_MAX_ROUTE_LIMIT)
                    else str(dc_prefix_count + 11000)
                ),
                bgp_config_names=bgp_config_names,
            ),
            _ssw_peers_task(
                device_name,
                uplink_iface,
                _SSW_UPLINK_NETWORK_V6,
                _SSW_PEERGROUP_UPLINK_V6,
                num_sessions=1,
                remote_as=_STAND_REMOTE_UPLINK_AS,
                description="Uplink IPv6 peer (traffic source)",
                patcher_suffix="uplink",
            ),
            _ssw_peers_task(
                device_name,
                dc12_iface,
                _SSW_DC12_NETWORK_V6,
                _SSW_PEERGROUP_DOWNLINK_V6,
                num_sessions=2 * peers_per_dc,
                remote_as=_STAND_REMOTE_DOWNLINK_AS,
                description="DC1 and DC2 IPv6 peers",
                patcher_suffix="dc12",
            ),
            _ssw_peers_task(
                device_name,
                dc3_iface,
                _SSW_DC3_NETWORK_V6,
                _SSW_PEERGROUP_DOWNLINK_V6,
                num_sessions=peers_per_dc,
                remote_as=_STAND_REMOTE_DOWNLINK_AS + 2 * peers_per_dc,
                description="DC3 IPv6 peers",
                patcher_suffix="dc3",
            ),
            create_coop_apply_patchers_task(hostnames=[device_name]),
            create_wait_for_agent_convergence_task([device_name]),
        ],
        teardown_tasks=[
            create_coop_unregister_patchers_task(device_name),
            # The hw_* and perf_fit playbooks add bgpd's flag; remove it even
            # if a playbook failed before its own cleanup.
            create_run_commands_on_shell_task(
                device_name, [HW_FLAG_OFF_CMD], validate_output=True
            ),
        ],
        basic_port_configs=[
            BasicPortConfig(
                endpoint=f"{device_name}:{uplink_iface}",
                device_group_configs=[
                    DeviceGroupConfig(
                        device_group_index=0,
                        multiplier=1,
                        v6_addresses_config=IpAddressesConfig(
                            starting_ip=f"{_SSW_UPLINK_NETWORK_V6}::11",
                            increment_ip="0:0:0:0::2",
                            gateway_starting_ip=f"{_SSW_UPLINK_NETWORK_V6}::10",
                            gateway_increment_ip="0:0:0:0::2",
                            mask=127,
                        ),
                        v6_bgp_config=BgpConfig(
                            local_as_4_bytes=_STAND_REMOTE_UPLINK_AS,
                            local_as_increment=1,
                            enable_4_byte_local_as=True,
                            is_confed=False,
                            bgp_capabilities=[ixia_types.BgpCapability.IpV6Unicast],
                            route_scales=[
                                RouteScaleSpec(
                                    network_group_index=0,
                                    multiplier=1,
                                    v6_route_scale=RouteScale(
                                        prefix_name="SOURCE_V6_UPLINK",
                                        starting_prefixes="2402:db00:1200::",
                                        prefix_length=64,
                                        multiplier=1,
                                        prefix_count=_STAND_PREFIX_COUNT_V6,
                                        ip_address_family=ixia_types.IpAddressFamily.IPV6,
                                        bgp_communities=_STAND_IXIA_UPLINK_COMMUNITIES,
                                    ),
                                ),
                            ],
                        ),
                    ),
                ],
            ),
            BasicPortConfig(
                endpoint=f"{device_name}:{dc12_iface}",
                device_group_configs=[
                    _ssw_dc_device_group(
                        0, 1, _SSW_DC12_NETWORK_V6, 0, dc_prefix_count
                    ),
                    _ssw_dc_device_group(
                        1, 2, _SSW_DC12_NETWORK_V6, peers_per_dc, dc_prefix_count
                    ),
                ],
            ),
            BasicPortConfig(
                endpoint=f"{device_name}:{dc3_iface}",
                device_group_configs=[
                    _ssw_dc_device_group(0, 3, _SSW_DC3_NETWORK_V6, 0, dc_prefix_count),
                ],
            ),
        ],
        basic_traffic_item_configs=[
            BasicTrafficItemConfig(
                name=_SSW_TRAFFIC_ITEM,
                bidirectional=False,
                merge_destinations=True,
                line_rate=10,
                src_dest_mesh=ixia_types.SrcDestMeshType.MANY_TO_MANY,
                src_endpoints=[
                    TrafficEndpoint(
                        name=f"{device_name}:{uplink_iface}",
                        device_group_index=0,
                        network_group_index=0,
                    ),
                ],
                dest_endpoints=[
                    TrafficEndpoint(
                        name=f"{device_name}:{iface}",
                        device_group_index=index,
                        network_group_index=0,
                    )
                    for iface, index in (
                        (dc12_iface, 0),
                        (dc12_iface, 1),
                        (dc3_iface, 0),
                    )
                ],
                traffic_type=ixia_types.TrafficType.IPV6,
                tracking_types=[ixia_types.TrafficStatsTrackingType.TRAFFIC_ITEM],
            ),
        ],
        playbooks=[
            create_baseline_ecmp_playbook(),
            create_ucmp_iteration_playbook(),
        ],
    )
    dc_interfaces = [[dc12_iface], [dc12_iface], [dc3_iface]]
    if perf:
        playbooks = create_cte_perf_playbooks(
            vip_community=_QZD_VIP_COMMUNITY,
            vip_v6=_QZD_VIP_V6,
            dc_asns=_STAND_DC_ASNS,
            device_name=device_name,
            hw_ecmp_width=hw_ecmp_width,
        )
    else:
        playbooks = list(config.playbooks) + _add_checks_to_playbooks(
            create_zero_weight_no_flag_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc_asns=_STAND_DC_ASNS,
                dc_weights=_SSW_DC_WEIGHTS,
                aggregate_by_port=True,
                traffic_item=_SSW_TRAFFIC_ITEM,
            )
            + create_zero_weight_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc_asns=_STAND_DC_ASNS,
                dc_weights=_SSW_DC_WEIGHTS,
                dc_interfaces=dc_interfaces,
                traffic_item=_SSW_TRAFFIC_ITEM,
            )
            + create_hw_aware_ucmp_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc_asns=_STAND_DC_ASNS,
                device_name=device_name,
                traffic_item=_SSW_TRAFFIC_ITEM,
                hw_ecmp_width=hw_ecmp_width,
            )
            + create_hw_aware_ucmp_no_fit_playbooks(
                vip_community=_QZD_VIP_COMMUNITY,
                vip_v6=_QZD_VIP_V6,
                dc_asns=_STAND_DC_ASNS,
                device_name=device_name,
                traffic_item=_SSW_TRAFFIC_ITEM,
                hw_ecmp_width=hw_ecmp_width,
            )
        )
    if selected:
        unknown = selected - {playbook.name for playbook in playbooks}
        if unknown:
            raise ValueError(f"Unknown CTE UCMP playbooks: {sorted(unknown)}")
        playbooks = [playbook for playbook in playbooks if playbook.name in selected]
    return config(playbooks=playbooks)
