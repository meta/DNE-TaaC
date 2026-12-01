# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe
"""Kodiak3X NPI vendor-qualification TestConfigs.

One TestConfig per class of tests in the Kodiak3X test plan, each built from
an existing shared TAAC factory. Every device-specific value comes from
`kodiak3x_constants.py`. The suite runs in the vendor's lab without Basset
reservation (run with --skip-basset-reservation).

Classes of tests:
    - Snake tests (SNAK_002..019)                  <-- implemented below
    - Interface flaps (INTF_001..006)              <-- implemented below
    - Process restart & crash simulation (PRCS)    <-- implemented below
    - L2/NDP/ARP hardening (LNAR)                  <-- implemented below
    - Thrift hardening (THRF)                      <-- implemented below
    - CPU queue: Generic FE + BE (CPUQ)            <-- implemented below
    - BGP hardening (BGPH)                         <-- implemented below
    - DLB and ECMP hardening (DLEH)                <-- implemented below
    - LAG (LAG_001..021)                           <-- implemented below
"""

from ixia.ixia import types as ixia_types
from taac.health_checks.healthcheck_definitions import (
    create_bgp_session_establish_check,
    create_port_state_check,
)
from taac.playbooks.dlb_ecmp_platform_constants import EcmpAsic
from taac.playbooks.playbook_definitions import (
    BGP_RESTART_SERVICE_CHECK,
    create_gtsw_service_restart_nbr_uplink_flap_playbook,
    create_gtsw_warmboot_nbr_uplink_flap_playbook,
    get_critical_services_single_box_playbooks,
    QSFP_SERVICE_RESTART_SERVICE_CHECK,
)
from taac.testconfigs.fboss_solution_tests.fboss_bgp_and_platform_hardening_conveyor import (
    test_config_for_bgp_and_fboss_platform_hardening_in_conveyor,
)
from taac.testconfigs.fboss_solution_tests.portchannel_test_config import (
    IxiaPortSpec,
    test_config_for_portchannel,
)
from taac.testconfigs.fboss_solution_tests.test_config_for_2_ixia_bgp_and_fboss_platform_hardening_in_conveyor import (
    test_config_for_2_ixia_bgp_and_fboss_platform_hardening_in_conveyor,
)
from taac.testconfigs.npi import (  # oss-rewrite-touch
    kodiak3x_constants as kodiak3x,
)
from taac.testconfigs.npi.cpu_queue_test_config import (
    create_npi_cpu_queue_test_config,
)
from taac.testconfigs.npi.ecmp_csvs.ecmp_nh_pools import (
    KODIAK3X_MAIN_ECMP_POOL,
)
from taac.testconfigs.npi.ecmp_only_resource_testing_config import (
    test_config_for_ecmp_only_resource_testing,
)
from taac.testconfigs.npi.thrift_hardening_test_config import (
    create_npi_thrift_hardening_test_config,
)
from taac.testconfigs.routing.factories.bgp_dc_chronos_node import (
    build_bgp_dc_test_config,
)
from taac.testconfigs.snake.test_test_config import (
    gen_snake_test_config,
)
from taac.test_as_a_config import types as taac_types


# OSS mode (the vendor lab) only uses explicitly listed IXIA connections.
def _kodiak3x_direct_ixia(
    *interfaces: str,
) -> list[taac_types.DirectIxiaConnection]:
    return [
        taac_types.DirectIxiaConnection(
            interface=interface,
            ixia_port=kodiak3x.KODIAK3X_DUT1_IXIA_CHASSIS_PORTS[interface],
            ixia_chassis_ip=kodiak3x.KODIAK3X_IXIA_CHASSIS_IP,
        )
        for interface in interfaces
    ]


# ===========================================================================
# Snake tests (SNAK_002..019)
# ===========================================================================
# The default gen_snake_playbooks suite covers SNAK_002..018 (1min / 10min /
# 1hr / 72hr longevity, thrift and qsfp_util interface toggles, qsfp reset,
# agent warmboot / coldboot / crash, qsfp_service restart / crash, BMC and
# microserver reboots); include_link_flap_longevity adds SNAK_019.
def _kodiak3x_snake_test_config(
    name: str,
    loops: list[tuple[str, str, str, str]],
    traffic_item_name: str,
) -> taac_types.TestConfig:
    hostname = kodiak3x.KODIAK3X_SNAKE_DEVICE_NAME
    return gen_snake_test_config(
        name=name,
        hostname=hostname,
        basset_pool=kodiak3x.KODIAK3X_STANDALONE_BASSET_POOL,
        snake_configs=[
            taac_types.SnakeConfig(
                source=f"{hostname}:{source_interface}",
                destination=f"{hostname}:{destination_interface}",
                source_ip=source_ip,
                destination_ip=destination_ip,
            )
            for source_interface, destination_interface, source_ip, destination_ip in loops
        ],
        line_rate=kodiak3x.KODIAK3X_SNAKE_LINE_RATE,
        traffic_item_name=traffic_item_name,
        frame_size_settings=ixia_types.FrameSize(
            type=ixia_types.FrameSizeType.CUSTOM_IMIX,
            imix_weight=kodiak3x.KODIAK3X_SNAKE_IMIX_WEIGHT,
        ),
        iteration=kodiak3x.KODIAK3X_SNAKE_ITERATION,
        include_link_flap_longevity=True,
        direct_ixia_connections=_kodiak3x_direct_ixia(
            *dict.fromkeys(interface for loop in loops for interface in loop[:2])
        ),
    )


KODIAK3X_SNAKE_800G_TEST_CONFIG = _kodiak3x_snake_test_config(
    name="KODIAK3X_SNAKE_800G_TEST_CONFIG",
    loops=kodiak3x.KODIAK3X_SNAKE_800G_LOOPS,
    traffic_item_name="KODIAK3X_800G_IMIX",
)

KODIAK3X_SNAKE_400G_TEST_CONFIG = _kodiak3x_snake_test_config(
    name="KODIAK3X_SNAKE_400G_TEST_CONFIG",
    loops=kodiak3x.KODIAK3X_SNAKE_400G_LOOPS,
    traffic_item_name="KODIAK3X_400G_IMIX",
)


# ===========================================================================
# Shared hardening device scaffolding
# ===========================================================================
# The DUT1 parameters every BGP + platform-hardening conveyor factory requires,
# kept once so a device value cannot drift between classes. `basset_pool` is
# deliberately absent: the factories default it to unset.
_KODIAK3X_HARDENING_PARAMS = {
    "device_name": kodiak3x.KODIAK3X_DUT1_DEVICE_NAME,
    "local_mac_address": kodiak3x.KODIAK3X_DUT1_LOCAL_MAC_ADDRESS,
    "ixia_downlink_interface": kodiak3x.KODIAK3X_IXIA_DOWNLINK_INTERFACE,
    "ixia_uplink_interface": kodiak3x.KODIAK3X_IXIA_UPLINK_INTERFACE,
    "peergroup_uplink_mimic_v6": kodiak3x.KODIAK3X_PEERGROUP_UPLINK_MIMIC_V6,
    "peergroup_uplink_mimic_v4": kodiak3x.KODIAK3X_PEERGROUP_UPLINK_MIMIC_V4,
    "peergroup_downlink_mimic_v6": kodiak3x.KODIAK3X_PEERGROUP_DOWNLINK_MIMIC_V6,
    "peergroup_downlink_mimic_v4": kodiak3x.KODIAK3X_PEERGROUP_DOWNLINK_MIMIC_V4,
    "peergroup_rogue_mimic_v6": kodiak3x.KODIAK3X_PEERGROUP_ROGUE_MIMIC_V6,
    "peergroup_rogue_mimic_v4": kodiak3x.KODIAK3X_PEERGROUP_ROGUE_MIMIC_V4,
    "route_map_uplink_ingress": kodiak3x.KODIAK3X_ROUTE_MAP_UPLINK_INGRESS,
    "route_map_uplink_egress": kodiak3x.KODIAK3X_ROUTE_MAP_UPLINK_EGRESS,
    "route_map_downlink_ingress": kodiak3x.KODIAK3X_ROUTE_MAP_DOWNLINK_INGRESS,
    "route_map_downlink_egress": kodiak3x.KODIAK3X_ROUTE_MAP_DOWNLINK_EGRESS,
    "route_map_rogue_ingress": kodiak3x.KODIAK3X_ROUTE_MAP_ROGUE_INGRESS,
    "route_map_rogue_egress": kodiak3x.KODIAK3X_ROUTE_MAP_ROGUE_EGRESS,
    "ixia_downlink_ic_parent_network_v6": kodiak3x.KODIAK3X_IXIA_DOWNLINK_IC_PARENT_NETWORK_V6,
    "ixia_uplink_ic_parent_network_v6": kodiak3x.KODIAK3X_IXIA_UPLINK_IC_PARENT_NETWORK_V6,
    "ixia_rogue_ic_parent_network_v6": kodiak3x.KODIAK3X_IXIA_ROGUE_IC_PARENT_NETWORK_V6,
    "ixia_downlink_ic_parent_network_v4": kodiak3x.KODIAK3X_IXIA_DOWNLINK_IC_PARENT_NETWORK_V4,
    "ixia_uplink_ic_parent_network_v4": kodiak3x.KODIAK3X_IXIA_UPLINK_IC_PARENT_NETWORK_V4,
    "ixia_rogue_ic_parent_network_v4": kodiak3x.KODIAK3X_IXIA_ROGUE_IC_PARENT_NETWORK_V4,
    "good_ndp_entry_network_v6": kodiak3x.KODIAK3X_GOOD_NDP_ENTRY_NETWORK_V6,
    "rogue_ndp_entry_network_v6": kodiak3x.KODIAK3X_ROGUE_NDP_ENTRY_NETWORK_V6,
    "good_arp_entry_network_v4": kodiak3x.KODIAK3X_GOOD_ARP_ENTRY_NETWORK_V4,
    "rogue_arp_entry_network_v4": kodiak3x.KODIAK3X_ROGUE_ARP_ENTRY_NETWORK_V4,
    "prefix_limit": kodiak3x.KODIAK3X_BGP_PREFIX_LIMIT,
    "per_peer_max_route_limit": kodiak3x.KODIAK3X_PER_PEER_MAX_ROUTE_LIMIT,
    "downlink_peer_count": kodiak3x.KODIAK3X_DOWNLINK_PEER_COUNT,
    "uplink_peer_count": kodiak3x.KODIAK3X_UPLINK_PEER_COUNT,
    "rogue_peer_count": kodiak3x.KODIAK3X_ROGUE_PEER_COUNT,
    "remote_downlink_as_4byte": kodiak3x.KODIAK3X_REMOTE_DOWNLINK_AS_4BYTE,
    "remote_uplink_as_4byte": kodiak3x.KODIAK3X_REMOTE_UPLINK_AS_4BYTE,
    "remote_rogue_as_4byte": kodiak3x.KODIAK3X_REMOTE_ROGUE_AS_4BYTE,
    "is_uplink_peer_confed": kodiak3x.KODIAK3X_IS_UPLINK_PEER_CONFED,
    "is_downlink_peer_confed": kodiak3x.KODIAK3X_IS_DOWNLINK_PEER_CONFED,
    "is_rogue_peer_confed": kodiak3x.KODIAK3X_IS_ROGUE_PEER_CONFED,
    "ixia_downlink_prefix_count_v6": kodiak3x.KODIAK3X_IXIA_DOWNLINK_PREFIX_COUNT_V6,
    "ixia_uplink_prefix_count_v6": kodiak3x.KODIAK3X_IXIA_UPLINK_PREFIX_COUNT_V6,
    "ixia_rogue_prefix_count_v6": kodiak3x.KODIAK3X_IXIA_ROGUE_PREFIX_COUNT_V6,
    "ixia_downlink_prefix_count_v4": kodiak3x.KODIAK3X_IXIA_DOWNLINK_PREFIX_COUNT_V4,
    "ixia_uplink_prefix_count_v4": kodiak3x.KODIAK3X_IXIA_UPLINK_PREFIX_COUNT_V4,
    "ixia_rogue_prefix_count_v4": kodiak3x.KODIAK3X_IXIA_ROGUE_PREFIX_COUNT_V4,
    "ixia_downlink_communities": kodiak3x.KODIAK3X_IXIA_DOWNLINK_COMMUNITIES,
    "ixia_uplink_communities": kodiak3x.KODIAK3X_IXIA_UPLINK_COMMUNITIES,
    "uplink_peer_tag": kodiak3x.KODIAK3X_UPLINK_PEER_TAG,
    "downlink_peer_tag": kodiak3x.KODIAK3X_DOWNLINK_PEER_TAG,
    "ecmp_group_limit": kodiak3x.KODIAK3X_ECMP_GROUP_LIMIT,
    "ecmp_member_limit": kodiak3x.KODIAK3X_ECMP_MEMBER_LIMIT,
    "good_ndp_entries_uplink": kodiak3x.KODIAK3X_GOOD_NDP_ENTRIES_UPLINK,
    "good_ndp_entries_downlink": kodiak3x.KODIAK3X_GOOD_NDP_ENTRIES_DOWNLINK,
    "rogue_ndp_entries": kodiak3x.KODIAK3X_ROGUE_NDP_ENTRIES,
    "good_arp_entries": kodiak3x.KODIAK3X_GOOD_ARP_ENTRIES,
    "rogue_arp_entries": kodiak3x.KODIAK3X_ROGUE_ARP_ENTRIES,
    "good_mac_entry_count": kodiak3x.KODIAK3X_GOOD_MAC_ENTRY_COUNT,
    "rogue_mac_entry_count": kodiak3x.KODIAK3X_ROGUE_MAC_ENTRY_COUNT,
    "bgp_induced_ecmp_group_count": kodiak3x.KODIAK3X_BGP_INDUCED_ECMP_GROUP_COUNT,
    "ixia_uplink_good_ndp_network": kodiak3x.KODIAK3X_IXIA_UPLINK_GOOD_NDP_NETWORK,
    "ixia_downlink_good_ndp_network": kodiak3x.KODIAK3X_IXIA_DOWNLINK_GOOD_NDP_NETWORK,
    "direct_ixia_connections": _kodiak3x_direct_ixia(
        kodiak3x.KODIAK3X_IXIA_DOWNLINK_INTERFACE,
        kodiak3x.KODIAK3X_IXIA_UPLINK_INTERFACE,
    ),
}

# The 2-IXIA factory takes no rogue v4 peer group.
_KODIAK3X_2_IXIA_HARDENING_PARAMS = {
    key: value
    for key, value in _KODIAK3X_HARDENING_PARAMS.items()
    if key != "peergroup_rogue_mimic_v4"
}


# ===========================================================================
# Interface flaps (INTF_001..006)
# ===========================================================================
# DUT1 + neighbour DUT2: 50 thrift flaps at an 8s interval on 1 / N/2 / N-1
# uplinks, N/2 on DUT1 with the other N/2 flapped from DUT2, and N-1 via
# qsfp low-power and tx-disable.
KODIAK3X_INTERFACE_FLAP_TEST_CONFIG = (
    test_config_for_2_ixia_bgp_and_fboss_platform_hardening_in_conveyor(
        test_config_name="KODIAK3X_INTERFACE_FLAP_TEST_CONFIG",
        **_KODIAK3X_2_IXIA_HARDENING_PARAMS,
        uplink_interfaces_to_flap=kodiak3x.KODIAK3X_UPLINK_FLAP_PORTS,
        neighbor_dut_name=kodiak3x.KODIAK3X_NBR_FLAP_DEVICE_NAME,
        neighbor_dut_interfaces_to_flap=kodiak3x.KODIAK3X_UPLINK_FLAP_PORTS,
        neighbor_interfaces_to_flap=kodiak3x.KODIAK3X_NBR_FLAP_PORTS,
        uplink_flap_iterations=kodiak3x.KODIAK3X_UPLINK_FLAP_ITERATIONS,
        uplink_flap_interval_s=kodiak3x.KODIAK3X_UPLINK_FLAP_INTERVAL_S,
        playbooks_selected=[
            "test_flap_1_uplink_port",
            "test_flap_half_uplink_ports",
            "test_flap_n_minus_1_uplink_ports",
            "test_flap_half_uplinks_dut_and_half_nbr",
            "test_flap_n_minus_1_uplink_ports_qsfp_low_power",
            "test_flap_n_minus_1_uplink_ports_qsfp_tx_disable",
        ],
    )
)


# ===========================================================================
# Process restart & crash simulation (PRCS)
# ===========================================================================
# Single-DUT service lifecycle cases from the critical-services builder, so
# every case runs its own iteration count and all are enabled: 15x agent /
# hw_agent coldboot and agent / sw_agent / hw_agent crash (PRCS_008..012), 25x
# for the remaining restarts, crashes, paired restarts and qsfp_service
# warmboot combinations. Open/R cases (PRCS_007 / 016) are not applicable.
# PRCS_011 is the fboss_sw_agent crash and PRCS_022 the qsfp_service + agent
# warmboot. The induced-ECMP-2 peers are only used by the ECMP overload
# playbooks; left configured they would never establish and hold bgpd to the
# full EoR timer after every ungraceful restart.
_KODIAK3X_PRCS_15X_PLAYBOOKS = {
    "test_agent_coldboot",
    "test_fboss_hw_agent_0_coldboot",
    "test_agent_crash",
    "test_fboss_sw_agent_crash",
    "test_fboss_hw_agent_0_crash",
}
_KODIAK3X_PRCS_25X_PLAYBOOKS = {
    "test_agent_warmboot",
    "test_fboss_sw_agent_warmboot",
    "test_agent_warmboot_wedge_and_sw_agent",
    "test_bgpd_restart",
    "test_qsfp_service_restart",
    "test_fsdb_restart",
    "test_bgpd_crash",
    "test_qsfp_service_crash",
    "test_fsdb_crash",
    "test_qsfp_service_warmboot_and_agent_coldboot",
    "test_qsfp_service_and_agent_warmboot",
    "test_qsfp_service_warmboot_and_tx_flap",
    "test_qsfp_service_warmboot_and_reset",
    "test_bgpd_and_fsdb_restart",
    "test_agent_and_fsdb_restart",
    "test_agent_and_qsfp_service_restart",
}


def _kodiak3x_prcs_playbooks(
    iteration: int, names: set[str]
) -> list[taac_types.Playbook]:
    return [
        playbook
        for playbook in get_critical_services_single_box_playbooks(
            iteration=iteration,
            ixia_rogue_ic_parent_network_v6=kodiak3x.KODIAK3X_IXIA_ROGUE_IC_PARENT_NETWORK_V6,
            ixia_rogue_ic_parent_network_v4=kodiak3x.KODIAK3X_IXIA_ROGUE_IC_PARENT_NETWORK_V4,
        )
        if playbook.name in names
    ]


KODIAK3X_PROCESS_RESTART_TEST_CONFIG = (
    test_config_for_bgp_and_fboss_platform_hardening_in_conveyor(
        test_config_name="KODIAK3X_PROCESS_RESTART_TEST_CONFIG",
        **_KODIAK3X_HARDENING_PARAMS,
        configure_induced_ecmp_2_peers=False,
        playbooks=_kodiak3x_prcs_playbooks(25, _KODIAK3X_PRCS_25X_PLAYBOOKS)
        + _kodiak3x_prcs_playbooks(15, _KODIAK3X_PRCS_15X_PLAYBOOKS),
    )
)


# PRCS_017..020 / 025: DUT1 warmboot / qsfp_service restart / bgpd restart while
# neighbour DUT2 rapid-flaps its links toward DUT1. The 72B and 9000B variants
# pin the conveyor's L3 traffic items to one frame size; every playbook sets an
# override because they share one IXIA session.
_KODIAK3X_L3_TRAFFIC_ITEMS = [
    f"{kodiak3x.KODIAK3X_DUT1_DEVICE_NAME.upper()}_{suffix}"
    for suffix in (
        "V6_LAYER3_TRAFFIC_DOWNLINK_AND_UPLINK",
        "V6_DIRECTIONAL_TRAFFIC_BETWEEN_DOWNLINK_AND_UPLINK",
        "V4_DIRECTIONAL_TRAFFIC_BETWEEN_DOWNLINK_AND_UPLINK",
    )
]
_FRAME_SIZE_72_TO_9000 = ixia_types.FrameSize(
    type=ixia_types.FrameSizeType.RANDOM,
    random_min=72,
    random_max=9000,
)


def _kodiak3x_frame_size_override(
    frame_size: ixia_types.FrameSize,
) -> dict[str, taac_types.TrafficItemSettings]:
    return {
        name: taac_types.TrafficItemSettings(frame_size_settings=frame_size)
        for name in _KODIAK3X_L3_TRAFFIC_ITEMS
    }


_KODIAK3X_NBR_FLAP_ARGS = {
    "nbr_device_name": kodiak3x.KODIAK3X_NBR_FLAP_DEVICE_NAME,
    "iteration": kodiak3x.KODIAK3X_NBR_FLAP_PLAYBOOK_ITERATIONS,
    "nbr_uplink_neighbor_pattern": kodiak3x.KODIAK3X_NBR_UPLINK_NEIGHBOR_PATTERN,
    "per_iteration_flap_sec": kodiak3x.KODIAK3X_NBR_FLAP_PER_ITERATION_SEC,
    "longevity_sec": kodiak3x.KODIAK3X_NBR_FLAP_LONGEVITY_SEC,
}

_KODIAK3X_PROCESS_RESTART_NBR_FLAP_BASE = (
    test_config_for_bgp_and_fboss_platform_hardening_in_conveyor(
        test_config_name="KODIAK3X_PROCESS_RESTART_NBR_FLAP_TEST_CONFIG",
        **_KODIAK3X_HARDENING_PARAMS,
        configure_induced_ecmp_2_peers=False,
        playbooks=[
            *(
                create_gtsw_warmboot_nbr_uplink_flap_playbook(
                    **_KODIAK3X_NBR_FLAP_ARGS,
                    playbook_name=playbook_name,
                    traffic_items_to_configure=_kodiak3x_frame_size_override(
                        frame_size
                    ),
                )
                for playbook_name, frame_size in (
                    ("test_warmboot_nbr_uplink_flap", _FRAME_SIZE_72_TO_9000),
                    (
                        "test_warmboot_nbr_uplink_flap_72b",
                        ixia_types.FrameSize(
                            type=ixia_types.FrameSizeType.FIXED, fixed_size=72
                        ),
                    ),
                    (
                        "test_warmboot_nbr_uplink_flap_9000b",
                        ixia_types.FrameSize(
                            type=ixia_types.FrameSizeType.FIXED, fixed_size=9000
                        ),
                    ),
                )
            ),
            create_gtsw_service_restart_nbr_uplink_flap_playbook(
                **_KODIAK3X_NBR_FLAP_ARGS,
                playbook_name="test_qsfp_restart_nbr_uplink_flap",
                service=taac_types.Service.QSFP_SERVICE,
                restart_service_check=QSFP_SERVICE_RESTART_SERVICE_CHECK,
                convergence_services=[
                    taac_types.Service.QSFP_SERVICE,
                    taac_types.Service.AGENT,
                    taac_types.Service.BGP,
                ],
                service_label="qsfp_service",
                extra_post_flap_checks=[create_port_state_check()],
                traffic_items_to_configure=_kodiak3x_frame_size_override(
                    _FRAME_SIZE_72_TO_9000
                ),
            ),
            create_gtsw_service_restart_nbr_uplink_flap_playbook(
                **_KODIAK3X_NBR_FLAP_ARGS,
                playbook_name="test_bgp_restart_nbr_uplink_flap",
                service=taac_types.Service.BGP,
                restart_service_check=BGP_RESTART_SERVICE_CHECK,
                convergence_services=[taac_types.Service.BGP, taac_types.Service.AGENT],
                service_label="bgpd",
                extra_post_flap_checks=[create_bgp_session_establish_check()],
                traffic_items_to_configure=_kodiak3x_frame_size_override(
                    _FRAME_SIZE_72_TO_9000
                ),
            ),
        ],
    )
)
# DUT2 joins as a non-DUT endpoint: it is flapped and health-checked, but the
# runner only iterates DUT endpoints, so the playbooks run once against DUT1.
KODIAK3X_PROCESS_RESTART_NBR_FLAP_TEST_CONFIG = _KODIAK3X_PROCESS_RESTART_NBR_FLAP_BASE(
    endpoints=[
        *_KODIAK3X_PROCESS_RESTART_NBR_FLAP_BASE.endpoints,
        taac_types.Endpoint(name=kodiak3x.KODIAK3X_NBR_FLAP_DEVICE_NAME, dut=False),
    ]
)


# ===========================================================================
# L2/NDP/ARP hardening (LNAR)
# ===========================================================================
# Neighbour-table overload on DUT1: ARP and MAC floods beyond the soft limit,
# and NDP / ARP / MAC overload extended with wedge_agent churn or 10x table
# clears. LNAR_007 (clear MAC table) is not applicable: FBOSS exposes no MAC
# flush API. The induced-ECMP-2 peers stay off for the same reason as PRCS.
KODIAK3X_L2_NDP_ARP_HARDENING_TEST_CONFIG = (
    test_config_for_bgp_and_fboss_platform_hardening_in_conveyor(
        test_config_name="KODIAK3X_L2_NDP_ARP_HARDENING_TEST_CONFIG",
        **_KODIAK3X_HARDENING_PARAMS,
        configure_induced_ecmp_2_peers=False,
        playbooks_selected=[
            "test_hardening_of_arp_overload_entries",
            "test_hardening_of_mac_overload_entries",
            "test_hardening_of_ndp_overload_with_agent_churn",
            "test_hardening_of_ndp_overload_10x_with_table_clear",
            "test_hardening_of_arp_overload_with_agent_churn",
            "test_hardening_of_arp_overload_10x_with_table_clear",
            "test_hardening_of_mac_overload_with_agent_churn",
        ],
    )
)


# ===========================================================================
# Thrift hardening (THRF_001..006)
# ===========================================================================
# DUT1: kitchen-sink thrift get/set for 1hr, a 4hr thrift-stress + qsfp flap
# baseline, and 1hr wedge_agent / bgpd / qsfp_service / fsdb restart variants
# at a 5 minute cadence. The factory falls back to the dne.test pool for an
# empty `basset_pool`, so the pool is cleared on the built config. The live
# netwhoami platform assertion is skipped until DUT1 is in inventory.
KODIAK3X_THRIFT_HARDENING_TEST_CONFIG = create_npi_thrift_hardening_test_config(
    test_config_name="KODIAK3X_THRIFT_HARDENING_TEST_CONFIG",
    device_name=kodiak3x.KODIAK3X_DUT1_DEVICE_NAME,
    local_mac_address=kodiak3x.KODIAK3X_DUT1_LOCAL_MAC_ADDRESS,
    ixia_downlink_interface=kodiak3x.KODIAK3X_IXIA_DOWNLINK_INTERFACE,
    ixia_uplink_interface=kodiak3x.KODIAK3X_IXIA_UPLINK_INTERFACE,
    peergroup_uplink_mimic_v6=kodiak3x.KODIAK3X_PEERGROUP_UPLINK_MIMIC_V6,
    peergroup_uplink_mimic_v4=kodiak3x.KODIAK3X_PEERGROUP_UPLINK_MIMIC_V4,
    peergroup_downlink_mimic_v6=kodiak3x.KODIAK3X_PEERGROUP_DOWNLINK_MIMIC_V6,
    peergroup_downlink_mimic_v4=kodiak3x.KODIAK3X_PEERGROUP_DOWNLINK_MIMIC_V4,
    route_map_uplink_ingress=kodiak3x.KODIAK3X_ROUTE_MAP_UPLINK_INGRESS,
    route_map_uplink_egress=kodiak3x.KODIAK3X_ROUTE_MAP_UPLINK_EGRESS,
    route_map_downlink_ingress=kodiak3x.KODIAK3X_ROUTE_MAP_DOWNLINK_INGRESS,
    route_map_downlink_egress=kodiak3x.KODIAK3X_ROUTE_MAP_DOWNLINK_EGRESS,
    ixia_downlink_ic_parent_network_v6=kodiak3x.KODIAK3X_IXIA_DOWNLINK_IC_PARENT_NETWORK_V6,
    ixia_uplink_ic_parent_network_v6=kodiak3x.KODIAK3X_IXIA_UPLINK_IC_PARENT_NETWORK_V6,
    ixia_downlink_ic_parent_network_v4=kodiak3x.KODIAK3X_IXIA_DOWNLINK_IC_PARENT_NETWORK_V4,
    ixia_uplink_ic_parent_network_v4=kodiak3x.KODIAK3X_IXIA_UPLINK_IC_PARENT_NETWORK_V4,
    unique_prefix_limit=kodiak3x.KODIAK3X_BGP_PREFIX_LIMIT,
    per_peer_max_route_limit=kodiak3x.KODIAK3X_PER_PEER_MAX_ROUTE_LIMIT,
    downlink_peer_count=kodiak3x.KODIAK3X_DOWNLINK_PEER_COUNT,
    uplink_peer_count=kodiak3x.KODIAK3X_UPLINK_PEER_COUNT,
    remote_uplink_as_4byte=kodiak3x.KODIAK3X_REMOTE_UPLINK_AS_4BYTE,
    remote_downlink_as_4byte=kodiak3x.KODIAK3X_REMOTE_DOWNLINK_AS_4BYTE,
    remote_as_4_byte_step=kodiak3x.KODIAK3X_REMOTE_AS_4_BYTE_STEP,
    is_uplink_peer_confed=kodiak3x.KODIAK3X_IS_UPLINK_PEER_CONFED,
    is_downlink_peer_confed=kodiak3x.KODIAK3X_IS_DOWNLINK_PEER_CONFED,
    ixia_downlink_prefix_count_v6=kodiak3x.KODIAK3X_IXIA_DOWNLINK_PREFIX_COUNT_V6,
    ixia_uplink_prefix_count_v6=kodiak3x.KODIAK3X_IXIA_UPLINK_PREFIX_COUNT_V6,
    ixia_downlink_prefix_count_v4=kodiak3x.KODIAK3X_IXIA_DOWNLINK_PREFIX_COUNT_V4,
    ixia_uplink_prefix_count_v4=kodiak3x.KODIAK3X_IXIA_UPLINK_PREFIX_COUNT_V4,
    ixia_downlink_communities=kodiak3x.KODIAK3X_IXIA_DOWNLINK_COMMUNITIES,
    ixia_uplink_communities=kodiak3x.KODIAK3X_IXIA_UPLINK_COMMUNITIES,
    uplink_peer_tag=kodiak3x.KODIAK3X_UPLINK_PEER_TAG,
    downlink_peer_tag=kodiak3x.KODIAK3X_DOWNLINK_PEER_TAG,
    test_duration_s=4 * 60 * 60,
    restart_test_duration_s=60 * 60,
    restart_period_s=300,
    include_kitchen_sink=True,
    kitchen_sink_test_duration_s=60 * 60,
    service_restart_services=kodiak3x.KODIAK3X_SERVICE_RESTART_SERVICES,
    skip_platform_assert=True,
    direct_ixia_connections=_KODIAK3X_HARDENING_PARAMS["direct_ixia_connections"],
)(basset_pool="")


# ===========================================================================
# CPU queue: Generic FE + BE (CPUQ_001..038)
# ===========================================================================
# DUT1 with uplink / downlink / rogue IXIA peers. The 37 playbooks the test
# plan lists (CPUQ_018 and CPUQ_022 are the same NDP NS link-local case), in
# playbook-number order; the factory rejects any unknown name. The factory
# falls back to the dne.test pool, so the pool is cleared on the built config.
KODIAK3X_CPU_QUEUE_TEST_CONFIG = create_npi_cpu_queue_test_config(
    test_config_name="KODIAK3X_CPU_QUEUE_TEST_CONFIG",
    device_name=kodiak3x.KODIAK3X_DUT1_DEVICE_NAME,
    local_mac_address=kodiak3x.KODIAK3X_DUT1_LOCAL_MAC_ADDRESS,
    ixia_downlink_interface=kodiak3x.KODIAK3X_IXIA_DOWNLINK_INTERFACE,
    ixia_uplink_interface=kodiak3x.KODIAK3X_IXIA_UPLINK_INTERFACE,
    ixia_rogue_interface=kodiak3x.KODIAK3X_IXIA_ROGUE_INTERFACE,
    peergroup_uplink_mimic_v6=kodiak3x.KODIAK3X_PEERGROUP_UPLINK_MIMIC_V6,
    peergroup_downlink_mimic_v6=kodiak3x.KODIAK3X_PEERGROUP_DOWNLINK_MIMIC_V6,
    peergroup_uplink_mimic_v4=kodiak3x.KODIAK3X_PEERGROUP_UPLINK_MIMIC_V4,
    peergroup_downlink_mimic_v4=kodiak3x.KODIAK3X_PEERGROUP_DOWNLINK_MIMIC_V4,
    peergroup_rogue_mimic_v6=kodiak3x.KODIAK3X_PEERGROUP_ROGUE_MIMIC_V6,
    peergroup_rogue_mimic_v4=kodiak3x.KODIAK3X_PEERGROUP_ROGUE_MIMIC_V4,
    route_map_uplink_ingress=kodiak3x.KODIAK3X_ROUTE_MAP_UPLINK_INGRESS,
    route_map_uplink_egress=kodiak3x.KODIAK3X_ROUTE_MAP_UPLINK_EGRESS,
    route_map_downlink_ingress=kodiak3x.KODIAK3X_ROUTE_MAP_DOWNLINK_INGRESS,
    route_map_downlink_egress=kodiak3x.KODIAK3X_ROUTE_MAP_DOWNLINK_EGRESS,
    route_map_rogue_ingress=kodiak3x.KODIAK3X_ROUTE_MAP_ROGUE_INGRESS,
    route_map_rogue_egress=kodiak3x.KODIAK3X_ROUTE_MAP_ROGUE_EGRESS,
    ixia_downlink_ic_parent_network_v6=kodiak3x.KODIAK3X_IXIA_DOWNLINK_IC_PARENT_NETWORK_V6,
    ixia_uplink_ic_parent_network_v6=kodiak3x.KODIAK3X_IXIA_UPLINK_IC_PARENT_NETWORK_V6,
    ixia_rogue_ic_parent_network_v6=kodiak3x.KODIAK3X_IXIA_ROGUE_IC_PARENT_NETWORK_V6,
    ixia_downlink_ic_parent_network_v4=kodiak3x.KODIAK3X_IXIA_DOWNLINK_IC_PARENT_NETWORK_V4,
    ixia_uplink_ic_parent_network_v4=kodiak3x.KODIAK3X_IXIA_UPLINK_IC_PARENT_NETWORK_V4,
    ixia_rogue_ic_parent_network_v4=kodiak3x.KODIAK3X_IXIA_ROGUE_IC_PARENT_NETWORK_V4,
    unique_prefix_limit=kodiak3x.KODIAK3X_BGP_PREFIX_LIMIT,
    per_peer_max_route_limit=kodiak3x.KODIAK3X_PER_PEER_MAX_ROUTE_LIMIT,
    downlink_peer_count=kodiak3x.KODIAK3X_DOWNLINK_PEER_COUNT,
    uplink_peer_count=kodiak3x.KODIAK3X_UPLINK_PEER_COUNT,
    rogue_peer_count=kodiak3x.KODIAK3X_ROGUE_PEER_COUNT,
    remote_uplink_as_4byte=kodiak3x.KODIAK3X_REMOTE_UPLINK_AS_4BYTE,
    remote_downlink_as_4byte=kodiak3x.KODIAK3X_REMOTE_DOWNLINK_AS_4BYTE,
    remote_as_4_byte_step=kodiak3x.KODIAK3X_REMOTE_AS_4_BYTE_STEP,
    remote_rogue_as_4byte=kodiak3x.KODIAK3X_REMOTE_ROGUE_AS_4BYTE,
    is_uplink_peer_confed=kodiak3x.KODIAK3X_IS_UPLINK_PEER_CONFED,
    is_downlink_peer_confed=kodiak3x.KODIAK3X_IS_DOWNLINK_PEER_CONFED,
    is_rogue_peer_confed=kodiak3x.KODIAK3X_IS_ROGUE_PEER_CONFED,
    ixia_downlink_prefix_count_v6=kodiak3x.KODIAK3X_IXIA_DOWNLINK_PREFIX_COUNT_V6,
    ixia_uplink_prefix_count_v6=kodiak3x.KODIAK3X_IXIA_UPLINK_PREFIX_COUNT_V6,
    ixia_rogue_prefix_count_v6=kodiak3x.KODIAK3X_IXIA_ROGUE_PREFIX_COUNT_V6,
    ixia_downlink_prefix_count_v4=kodiak3x.KODIAK3X_IXIA_DOWNLINK_PREFIX_COUNT_V4,
    ixia_uplink_prefix_count_v4=kodiak3x.KODIAK3X_IXIA_UPLINK_PREFIX_COUNT_V4,
    ixia_rogue_prefix_count_v4=kodiak3x.KODIAK3X_IXIA_ROGUE_PREFIX_COUNT_V4,
    ixia_downlink_communities=kodiak3x.KODIAK3X_IXIA_DOWNLINK_COMMUNITIES,
    ixia_uplink_communities=kodiak3x.KODIAK3X_IXIA_UPLINK_COMMUNITIES,
    uplink_peer_tag=kodiak3x.KODIAK3X_UPLINK_PEER_TAG,
    downlink_peer_tag=kodiak3x.KODIAK3X_DOWNLINK_PEER_TAG,
    bgpd_restart_no_of_interations=kodiak3x.KODIAK3X_BGPD_RESTART_ITERATIONS,
    wedge_agent_restart_no_of_interations=kodiak3x.KODIAK3X_WEDGE_AGENT_RESTART_ITERATIONS,
    service_restart_services=kodiak3x.KODIAK3X_SERVICE_RESTART_SERVICES,
    low_queue=kodiak3x.KODIAK3X_CPU_LOW_QUEUE,
    mid_queue=kodiak3x.KODIAK3X_CPU_MID_QUEUE,
    high_queue=kodiak3x.KODIAK3X_CPU_HIGH_QUEUE,
    direct_ixia_connections=_KODIAK3X_HARDENING_PARAMS["direct_ixia_connections"],
    playbooks_selected=[
        "npi_cpu_001_lldp_mcast_to_mid_queue",
        "npi_cpu_002_bgp_cp_v6_global_dscp48_to_high_queue",
        "npi_cpu_003_bgp_cp_v6_link_local_dscp48_to_high_queue",
        "npi_cpu_004_bgp_cp_v6_link_local_dscp0_to_high_queue",
        "npi_cpu_005_bgp_cp_v4_def_gw_dscp48_to_high_queue",
        "npi_cpu_006_bgp_cp_v4_def_gw_dscp0_to_high_queue",
        "npi_cpu_007_dhcp_v6_global_dscp48_to_mid_queue",
        "npi_cpu_008_dhcp_v6_global_dscp0_to_mid_queue",
        "npi_cpu_009_dhcp_v6_ll_dscp48_to_mid_queue",
        "npi_cpu_010_dhcp_v4_discover_bcast_to_mid_queue",
        "npi_cpu_011_dhcp_v4_discover_ucast_to_mid_queue",
        "npi_cpu_012_icmp_v4_echo_req_to_mid_queue",
        "npi_cpu_013_icmp_v4_echo_reply_to_mid_queue",
        "npi_cpu_014_icmp_v4_dest_unreach_to_mid_queue",
        "npi_cpu_015_icmp_v4_time_exceeded_to_mid_queue",
        "npi_cpu_016_icmp_v6_echo_req_ll_to_mid_queue",
        "npi_cpu_017_arp_request_bcast_to_high_queue",
        "npi_cpu_018_arp_response_to_high_queue",
        "npi_cpu_019_arp_response_bcast_to_high_queue",
        "npi_cpu_020_ndp_ns_global_dscp48_to_high_queue",
        "npi_cpu_021_ndp_ns_ll_dscp48_to_high_queue",
        "npi_cpu_033_ndp_na_ll_to_high_queue",
        "npi_cpu_034_ndp_rs_mcast_to_high_queue",
        "npi_cpu_035_ndp_ra_ll_to_high_queue",
        "npi_cpu_036_unh_dir_conn_host_to_low_queue",
        "npi_cpu_037_unh_remote_subnet_to_low_queue",
        "npi_cpu_038_unh_remote_host_route_to_low_queue",
        "npi_cpu_039_mtu_exceed_to_low_queue",
        "npi_cpu_040_lacp_mcast_to_high_queue",
        "npi_cpu_041_queue_prioritization_high_no_drops",
        "npi_cpu_042_hop_limit_1_to_low_queue",
        "npi_cpu_043_hop_limit_0_not_punted",
        "npi_cpu_044_ttl_1_ipv4_to_low_queue",
        "npi_cpu_045_ttl_0_ipv4_not_punted",
        "npi_cpu_046_martian_sip_not_punted",
        "npi_cpu_047_dscp_48_to_switch_global_to_mid_queue",
        "npi_cpu_048_dscp_48_to_switch_ll_to_mid_queue",
    ],
)(basset_pool="")


# ===========================================================================
# BGP hardening (BGPH_001..013)
# ===========================================================================
# DUT1 BGP-DC longevity suite at the default NPI timing profile: the ten
# chronos longevity playbooks plus the extended local-pref churn, bgpd crash
# and NDP device-group toggle cases.
KODIAK3X_BGP_HARDENING_TEST_CONFIG = build_bgp_dc_test_config(
    test_config_name="KODIAK3X_BGP_HARDENING_TEST_CONFIG",
    **_KODIAK3X_HARDENING_PARAMS,
    ixia_rogue_interface=kodiak3x.KODIAK3X_IXIA_ROGUE_INTERFACE,
    basset_pool="",
    include_extended_bgp_hardening_playbooks=True,
    playbooks_selected=[
        "test_longevity_prefix_flap_all_prefixes",
        "test_longevity_activate_deactivate_all_prefixes",
        "test_bgp_longevity_local_pref_churn",
        "test_longevity_session_flap_all_prefixes",
        "test_longevity_prefix_flap_all_prefixes_plus_bgp_restart",
        "test_longevity_session_flap_all_prefixes_plus_bgp_restart",
        "test_longevity_rogue_prefix_session_enable",
        "test_longevity_no_prefix_no_session_flap",
        "test_longevity_continuous_toggle_device_group",
        "test_longevity_frequent_best_path_computation",
        "test_longevity_cold_start_with_prefix_and_session_oscillations",
        "test_bgp_longevity_bgpd_crash",
        "test_bgp_longevity_ndp_device_group_toggle",
    ],
)


# ===========================================================================
# DLB and ECMP hardening (DLEH)
# ===========================================================================
# G200 has no DLB, so the class runs as ECMP-only resource testing on DUT1:
# GROUP and MEMBER table full utilization and overcommit, each also across
# warmboot / bgpd restart / coldboot (DLEH_001..016), plus NDP-flap and
# cold-start longevity (DLEH_018 / 020). DLEH_017 (DLB spillover) has no
# ECMP-only equivalent and DLEH_019 is not applicable. Table sizing comes from
# ECMP_RESOURCE_PROFILES[EcmpAsic.G200]; KODIAK3X_MAIN_ECMP_POOL.nh_network must
# equal the rogue port's parent network.
KODIAK3X_ECMP_ONLY_RESOURCE_TEST_CONFIG = test_config_for_ecmp_only_resource_testing(
    test_config_name="KODIAK3X_ECMP_ONLY_RESOURCE_TEST_CONFIG",
    device_name=kodiak3x.KODIAK3X_DUT1_DEVICE_NAME,
    ixia_source_interface=kodiak3x.KODIAK3X_IXIA_UPLINK_INTERFACE,
    ixia_rogue_interface=kodiak3x.KODIAK3X_IXIA_ROGUE_INTERFACE,
    # The factory creates this peer group, so it is dedicated rather than one
    # of the mimic peer groups the hardening classes reuse.
    peergroup_uplink_mimic_v6="PEERGROUP_KODIAK3X_IXIA_V6",
    peer_group_description="eBGP peering from Kodiak3X to IXIA, IPv6 sessions",
    configure_vlans_patcher_name="configure_kodiak3x_ixia_rif_ips",
    ixia_source_ic_parent_network_v6=kodiak3x.KODIAK3X_IXIA_UPLINK_IC_PARENT_NETWORK_V6,
    ixia_rogue_ic_parent_network_v6=kodiak3x.KODIAK3X_IXIA_ROGUE_IC_PARENT_NETWORK_V6,
    # ::a is the DUT RIF on the rogue port; the NDP-supporting next-hop pool
    # starts at ::a001, matching KODIAK3X_MAIN_ECMP_POOL.nh_host_start.
    ixia_nexthop_supporting_ndp_network=f"{kodiak3x.KODIAK3X_IXIA_ROGUE_IC_PARENT_NETWORK_V6}::a001",
    ixia_nexthop_supporting_ndp_gateway=f"{kodiak3x.KODIAK3X_IXIA_ROGUE_IC_PARENT_NETWORK_V6}::a",
    remote_uplink_as_4byte=kodiak3x.KODIAK3X_REMOTE_UPLINK_AS_4BYTE,
    is_uplink_peer_confed=kodiak3x.KODIAK3X_IS_UPLINK_PEER_CONFED,
    prefix_limit=kodiak3x.KODIAK3X_BGP_PREFIX_LIMIT,
    asic=EcmpAsic.G200,
    pool=KODIAK3X_MAIN_ECMP_POOL,
    direct_ixia_connections=_kodiak3x_direct_ixia(
        kodiak3x.KODIAK3X_IXIA_UPLINK_INTERFACE,
        kodiak3x.KODIAK3X_IXIA_ROGUE_INTERFACE,
    ),
)


# ===========================================================================
# LAG (LAG_001..021)
# ===========================================================================
# The automated port-channel suite on DUT1 (DUT) and DUT2 (remote): variable
# minlink baselines, 1hr longevity, 100% / below / at / above-minimum member
# flaps under warmboot, coldboot and plain stress, cross flaps, and mismatched
# minlink. LAG_022..042 are pending automation. IXIA addressing follows the
# Kodiak3 LAG reference.
KODIAK3X_LAG_TEST_CONFIG = test_config_for_portchannel(
    test_config_name="KODIAK3X_LAG_TEST_CONFIG",
    ixia_chassis_ip=kodiak3x.KODIAK3X_LAG_IXIA_CHASSIS_IP,
    uplink_device=kodiak3x.KODIAK3X_LAG_UPLINK_DEVICE_NAME,
    uplink_role=kodiak3x.KODIAK3X_LAG_UPLINK_ROLE,
    uplink_ixia_ports=[
        IxiaPortSpec(
            interface=kodiak3x.KODIAK3X_LAG_UPLINK_IXIA_INTERFACE,
            chassis_port=kodiak3x.KODIAK3X_LAG_UPLINK_IXIA_CHASSIS_PORT,
            v6_session_count=8,
            v4_session_count=8,
            bgp_v6_starting_ip="2401:db00:e50d:11:8::0",
            bgp_v6_gateway_ip="2401:db00:e50d:11:8::1",
            bgp_v4_starting_ip="192.168.0.0",
            bgp_v4_gateway_ip="192.168.0.1",
            v6_prefix_count=25000,
            v6_starting_prefixes="5401:db00:1000::",
            v4_prefix_count=25000,
            v4_starting_prefixes="10.1.0.0",
        )
    ],
    downlink_device=kodiak3x.KODIAK3X_LAG_DOWNLINK_DEVICE_NAME,
    downlink_role=kodiak3x.KODIAK3X_LAG_DOWNLINK_ROLE,
    downlink_ixia_ports=[
        IxiaPortSpec(
            interface=kodiak3x.KODIAK3X_LAG_DOWNLINK_IXIA_INTERFACE,
            chassis_port=kodiak3x.KODIAK3X_LAG_DOWNLINK_IXIA_CHASSIS_PORT,
            v6_session_count=48,
            v4_session_count=48,
            bgp_v6_starting_ip="2401:eb00:e50d:11:8::0",
            bgp_v6_gateway_ip="2401:eb00:e50d:11:8::1",
            bgp_v4_starting_ip="192.168.3.0",
            bgp_v4_gateway_ip="192.168.3.1",
            v6_prefix_count=5000,
            v6_starting_prefixes="7401:db00:1001::",
            v4_prefix_count=5000,
            v4_starting_prefixes="20.1.0.0",
        )
    ],
    uplink_portchannel_name=kodiak3x.KODIAK3X_LAG_UPLINK_PORTCHANNEL_NAME,
    downlink_portchannel_name=kodiak3x.KODIAK3X_LAG_DOWNLINK_PORTCHANNEL_NAME,
    uplink_portchannel_links=kodiak3x.KODIAK3X_LAG_UPLINK_PORTCHANNEL_LINKS,
    downlink_portchannel_links=kodiak3x.KODIAK3X_LAG_DOWNLINK_PORTCHANNEL_LINKS,
    min_link_percentage=kodiak3x.KODIAK3X_LAG_MIN_LINK_PERCENTAGE,
    min_link_up_percentage=kodiak3x.KODIAK3X_LAG_MIN_LINK_UP_PERCENTAGE,
    uplink_mismatch_min_link=kodiak3x.KODIAK3X_LAG_DUT_MISMATCH_MIN_LINK,
    uplink_mismatch_min_link_up=kodiak3x.KODIAK3X_LAG_DUT_MISMATCH_MIN_LINK_UP,
    downlink_mismatch_min_link=kodiak3x.KODIAK3X_LAG_REMOTE_MISMATCH_MIN_LINK,
    downlink_mismatch_min_link_up=kodiak3x.KODIAK3X_LAG_REMOTE_MISMATCH_MIN_LINK_UP,
    # BGP_SESSION_FLAP peers cycle 120s up / 15s down, so a postcheck landing in
    # a down window would otherwise fail the session count.
    bgp_parent_prefixes_to_ignore=["192.168.2.0/24"],
    basset_pool="",
)


# ===========================================================================
# Registry
# ===========================================================================
# The one symbol testconfigs/internal imports from this module; append each
# new Kodiak3X TestConfig here.
KODIAK3X_TEST_CONFIGS = [
    KODIAK3X_SNAKE_800G_TEST_CONFIG,
    KODIAK3X_SNAKE_400G_TEST_CONFIG,
    KODIAK3X_INTERFACE_FLAP_TEST_CONFIG,
    KODIAK3X_PROCESS_RESTART_TEST_CONFIG,
    KODIAK3X_PROCESS_RESTART_NBR_FLAP_TEST_CONFIG,
    KODIAK3X_L2_NDP_ARP_HARDENING_TEST_CONFIG,
    KODIAK3X_THRIFT_HARDENING_TEST_CONFIG,
    KODIAK3X_CPU_QUEUE_TEST_CONFIG,
    KODIAK3X_BGP_HARDENING_TEST_CONFIG,
    KODIAK3X_ECMP_ONLY_RESOURCE_TEST_CONFIG,
    KODIAK3X_LAG_TEST_CONFIG,
]
