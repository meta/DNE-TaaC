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
    - Process restart & crash simulation (PRCS)    (TODO)
    - L2/NDP/ARP hardening (LNAR)                  (TODO)
    - Thrift hardening (THRF)                      (TODO)
    - CPU queue: Generic FE + BE (CPUQ)            (TODO)
    - BGP hardening (BGPH)                         (TODO)
    - DLB and ECMP hardening (DLEH)                (TODO)
    - LAG                                          (TODO)
"""

from ixia.ixia import types as ixia_types
from taac.testconfigs.fboss_solution_tests.test_config_for_2_ixia_bgp_and_fboss_platform_hardening_in_conveyor import (
    test_config_for_2_ixia_bgp_and_fboss_platform_hardening_in_conveyor,
)
from taac.testconfigs.npi import (  # oss-rewrite-touch
    kodiak3x_constants as kodiak3x,
)
from taac.testconfigs.snake.test_test_config import (
    gen_snake_test_config,
)
from taac.test_as_a_config import types as taac_types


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
# Registry
# ===========================================================================
# The one symbol testconfigs/internal imports from this module; append each
# new Kodiak3X TestConfig here.
KODIAK3X_TEST_CONFIGS = [
    KODIAK3X_SNAKE_800G_TEST_CONFIG,
    KODIAK3X_SNAKE_400G_TEST_CONFIG,
    KODIAK3X_INTERFACE_FLAP_TEST_CONFIG,
]
