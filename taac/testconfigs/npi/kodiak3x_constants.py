# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe
"""Kodiak3X NPI device and topology constants.

Single source of truth for every device-specific value the Kodiak3X NPI
TestConfigs in `kodiak3x_npi_test_config.py` consume. The lab testbed is not
assigned yet, so values marked `TODO(kodiak3x)` are placeholders kept
syntactically valid so the configs build before the hardware exists. When the DUTs are racked and cabled, this is
the only file that should need device-specific edits.
"""

# ===========================================================================
# Device identity
# ===========================================================================
# DUT1 is the Kodiak3X under test; DUT2 is the neighbour switch the 2-device
# classes (interface flaps, NBR-side flaps, LAG) peer with.
# TODO(kodiak3x): real hostnames and DUT1 router MAC once the testbed is assigned.
KODIAK3X_DUT1_DEVICE_NAME = "kodiak3x001.TODO.example"
KODIAK3X_DUT2_DEVICE_NAME = "kodiak3x002.TODO.example"
KODIAK3X_DUT1_LOCAL_MAC_ADDRESS = "02:00:00:00:03:01"

# ===========================================================================
# Shared BGP / IXIA hardening scaffolding (DUT1)
# ===========================================================================
# Consumed by every class built from the BGP + platform-hardening conveyor
# factories. Policy, peer-group, community and scale values are seeded from the
# Kodiak3 RB reference (FBOSS_BGP_HARDENING_KODIAK3_RB001_01_QXT1); IXIA ports
# and parent networks are placeholders.
# TODO(kodiak3x): confirm against the DUT1 agent/bgpcpp configs once cabled.
KODIAK3X_IXIA_DOWNLINK_INTERFACE = "eth1/33/1"
KODIAK3X_IXIA_UPLINK_INTERFACE = "eth1/33/5"
KODIAK3X_IXIA_ROGUE_INTERFACE = "eth1/34/1"

KODIAK3X_PEERGROUP_UPLINK_MIMIC_V6 = "PEERGROUP_RB_RB_V6"
KODIAK3X_PEERGROUP_UPLINK_MIMIC_V4 = "PEERGROUP_RB_RB_V4"
KODIAK3X_PEERGROUP_DOWNLINK_MIMIC_V6 = "PEERGROUP_RB_XSW_V6"
KODIAK3X_PEERGROUP_DOWNLINK_MIMIC_V4 = "PEERGROUP_RB_XSW_V4"
KODIAK3X_PEERGROUP_ROGUE_MIMIC_V6 = KODIAK3X_PEERGROUP_UPLINK_MIMIC_V6
KODIAK3X_PEERGROUP_ROGUE_MIMIC_V4 = KODIAK3X_PEERGROUP_UPLINK_MIMIC_V4
KODIAK3X_ROUTE_MAP_UPLINK_INGRESS = "PROPAGATE_RB_RB_IN"
KODIAK3X_ROUTE_MAP_UPLINK_EGRESS = "PROPAGATE_RB_RB_OUT"
KODIAK3X_ROUTE_MAP_DOWNLINK_INGRESS = "PROPAGATE_RB_XSW_IN"
KODIAK3X_ROUTE_MAP_DOWNLINK_EGRESS = "PROPAGATE_RB_XSW_OUT"
KODIAK3X_ROUTE_MAP_ROGUE_INGRESS = KODIAK3X_ROUTE_MAP_UPLINK_INGRESS
KODIAK3X_ROUTE_MAP_ROGUE_EGRESS = KODIAK3X_ROUTE_MAP_DOWNLINK_EGRESS

KODIAK3X_IXIA_DOWNLINK_IC_PARENT_NETWORK_V6 = "2001:db8:0:3a00"
KODIAK3X_IXIA_UPLINK_IC_PARENT_NETWORK_V6 = "2001:db8:0:3a01"
KODIAK3X_IXIA_ROGUE_IC_PARENT_NETWORK_V6 = "2001:db8:0:3aff"
KODIAK3X_IXIA_DOWNLINK_IC_PARENT_NETWORK_V4 = "10.163.28"
KODIAK3X_IXIA_UPLINK_IC_PARENT_NETWORK_V4 = "10.164.28"
KODIAK3X_IXIA_ROGUE_IC_PARENT_NETWORK_V4 = "10.165.28"
KODIAK3X_GOOD_NDP_ENTRY_NETWORK_V6 = "2001:db8:0:3b01"
KODIAK3X_ROGUE_NDP_ENTRY_NETWORK_V6 = "2001:db8:0:3bff"
KODIAK3X_GOOD_ARP_ENTRY_NETWORK_V4 = "192.168"
KODIAK3X_ROGUE_ARP_ENTRY_NETWORK_V4 = "193.168"
KODIAK3X_IXIA_UPLINK_GOOD_NDP_NETWORK = "2001:db8:0:3c01"
KODIAK3X_IXIA_DOWNLINK_GOOD_NDP_NETWORK = "2001:db8:0:3c00"

KODIAK3X_BGP_PREFIX_LIMIT = "75000"
KODIAK3X_PER_PEER_MAX_ROUTE_LIMIT = "25000"
KODIAK3X_DOWNLINK_PEER_COUNT = 15
KODIAK3X_UPLINK_PEER_COUNT = 8
KODIAK3X_ROGUE_PEER_COUNT = 8
KODIAK3X_REMOTE_DOWNLINK_AS_4BYTE = 7001
KODIAK3X_REMOTE_UPLINK_AS_4BYTE = 4260310998
KODIAK3X_REMOTE_ROGUE_AS_4BYTE = 2500
KODIAK3X_REMOTE_AS_4_BYTE_STEP = 1
KODIAK3X_IS_UPLINK_PEER_CONFED = "False"
KODIAK3X_IS_DOWNLINK_PEER_CONFED = "False"
KODIAK3X_IS_ROGUE_PEER_CONFED = "False"
KODIAK3X_IXIA_DOWNLINK_PREFIX_COUNT_V6 = 10000
KODIAK3X_IXIA_UPLINK_PREFIX_COUNT_V6 = 20000
KODIAK3X_IXIA_ROGUE_PREFIX_COUNT_V6 = 7500
KODIAK3X_IXIA_DOWNLINK_PREFIX_COUNT_V4 = 7000
KODIAK3X_IXIA_UPLINK_PREFIX_COUNT_V4 = 15000
KODIAK3X_IXIA_ROGUE_PREFIX_COUNT_V4 = 7500
KODIAK3X_IXIA_DOWNLINK_COMMUNITIES = [
    "65441:194",
    "65441:9001",
    "65441:9002",
    "65441:9003",
    "65441:9004",
    "65441:9005",
]
KODIAK3X_IXIA_UPLINK_COMMUNITIES = [
    "65441:196",
    "65441:9001",
    "65441:9002",
    "65441:9003",
    "65441:9004",
    "65441:9005",
]
KODIAK3X_DOWNLINK_PEER_TAG = "XSW"
KODIAK3X_UPLINK_PEER_TAG = "RB"

# Neighbour-table / ECMP scale.
KODIAK3X_ECMP_GROUP_LIMIT = 750
KODIAK3X_ECMP_MEMBER_LIMIT = 13629
KODIAK3X_GOOD_NDP_ENTRIES_UPLINK = 110
KODIAK3X_GOOD_NDP_ENTRIES_DOWNLINK = 10
KODIAK3X_ROGUE_NDP_ENTRIES = 5
KODIAK3X_GOOD_ARP_ENTRIES = 100
KODIAK3X_ROGUE_ARP_ENTRIES = 1500
KODIAK3X_GOOD_MAC_ENTRY_COUNT = 100
KODIAK3X_ROGUE_MAC_ENTRY_COUNT = 200
KODIAK3X_BGP_INDUCED_ECMP_GROUP_COUNT = 50

# ===========================================================================
# Snake tests (SNAK_002..019)
# ===========================================================================
# Single-DUT loopback: each loop is (source_interface, destination_interface,
# source_ip, destination_ip), where source and destination are the IXIA-facing
# head and tail ports of the snake; the jumpered ports in between are
# discovered at run time. One TestConfig per speed grade so a failure names the
# speed it happened at.
# TODO(kodiak3x): real IXIA-facing head/tail ports once the DUT is cabled.
KODIAK3X_SNAKE_DEVICE_NAME = KODIAK3X_DUT1_DEVICE_NAME
# The dne.standalone pool is what puts the runner in standalone mode, which
# builds the topology from the snake loops instead of Skynet circuits. It is
# kept in the vendor lab too; run with --skip-basset-reservation there.
KODIAK3X_STANDALONE_BASSET_POOL = "dne.standalone"
KODIAK3X_SNAKE_800G_LOOPS = [
    ("eth1/1/1", "eth1/64/1", "5000:1::1/64", "5000:1::2/64"),
]
KODIAK3X_SNAKE_400G_LOOPS = [
    ("eth1/1/1", "eth1/64/5", "5000:1::1/64", "5000:1::2/64"),
]

# 99% rather than 100%: IXIA overspeed rounding reports false loss at line
# rate (T227297634).
KODIAK3X_SNAKE_LINE_RATE = 99
KODIAK3X_SNAKE_ITERATION = 10
KODIAK3X_SNAKE_IMIX_WEIGHT = {
    94: 1,
    96: 18,
    192: 3,
    512: 1,
    1200: 1,
    4600: 76,
    9000: 76,
}

# ===========================================================================
# Interface flaps (INTF_001..006)
# ===========================================================================
# DUT1 <-> DUT2 links. The lists are index-aligned LLDP port pairs: entry i on
# DUT1 is cabled to entry i on DUT2. Four links so the half (2) and N-1 (3)
# cases flap distinct subsets. IXIA-facing ports must not appear here, since
# flapping them breaks the BGP_SESSION_ESTABLISH precheck.
# TODO(kodiak3x): real DUT1/DUT2 link ports once the testbed is cabled.
KODIAK3X_UPLINK_FLAP_PORTS = ["eth1/9/1", "eth1/10/1", "eth1/11/1", "eth1/12/1"]
KODIAK3X_NBR_FLAP_DEVICE_NAME = KODIAK3X_DUT2_DEVICE_NAME
KODIAK3X_NBR_FLAP_PORTS = ["eth1/9/1", "eth1/10/1", "eth1/11/1", "eth1/12/1"]
KODIAK3X_UPLINK_FLAP_ITERATIONS = 50
KODIAK3X_UPLINK_FLAP_INTERVAL_S = 8

# ===========================================================================
# Process restart & crash simulation (PRCS)
# ===========================================================================
# PRCS_017..020 / 025: DUT1 disruption followed by DUT2 flapping its links
# toward DUT1, three passes of a 600s flap budget plus a 300s settle. DUT2's
# links are selected at run time from its LLDP table by DUT1's system name.
KODIAK3X_NBR_UPLINK_NEIGHBOR_PATTERN = f"{KODIAK3X_DUT1_DEVICE_NAME.split('.')[0]}*"
KODIAK3X_NBR_FLAP_PLAYBOOK_ITERATIONS = 3
KODIAK3X_NBR_FLAP_PER_ITERATION_SEC = 600 // KODIAK3X_NBR_FLAP_PLAYBOOK_ITERATIONS
KODIAK3X_NBR_FLAP_LONGEVITY_SEC = 300

# ===========================================================================
# Thrift hardening (THRF_001..006)
# ===========================================================================
# Services the postcheck ServiceRestartHealthCheck monitors. Open/R is not run
# on this platform (PRCS_007 / 016 are not applicable).
# TODO(kodiak3x): confirm against the services the Kodiak3X image runs.
KODIAK3X_SERVICE_RESTART_SERVICES = [
    "bgpd",
    "fboss_hw_agent@0",
    "fboss_sw_agent",
    "fsdb",
    "qsfp_service",
    "wedge_agent",
]

# ===========================================================================
# CPU queue: Generic FE + BE (CPUQ_001..038)
# ===========================================================================
# CPU queue indices (low / mid / high), passed explicitly so the factory skips
# its live netwhoami lookup. Kodiak3 (MORGAN800CC) uses 0 / 2 / 7.
# TODO(kodiak3x): confirm against the Kodiak3X CPU queue configuration.
KODIAK3X_CPU_LOW_QUEUE = 0
KODIAK3X_CPU_MID_QUEUE = 2
KODIAK3X_CPU_HIGH_QUEUE = 7
KODIAK3X_BGPD_RESTART_ITERATIONS = 5
KODIAK3X_WEDGE_AGENT_RESTART_ITERATIONS = 5

# ===========================================================================
# IXIA chassis wiring
# ===========================================================================
# The vendor lab runs TAAC in OSS mode, which has no LLDP / optical-switch
# discovery and requires every IXIA-facing endpoint port to be listed with its
# chassis port. Covers every DUT1 port that any Kodiak3X config uses as an
# IXIA endpoint.
# TODO(kodiak3x): real chassis address and chassis ports once cabled.
KODIAK3X_IXIA_CHASSIS_IP = "2001:db8::3001"
KODIAK3X_DUT1_IXIA_CHASSIS_PORTS = {
    KODIAK3X_IXIA_DOWNLINK_INTERFACE: "1/1",
    KODIAK3X_IXIA_UPLINK_INTERFACE: "1/2",
    KODIAK3X_IXIA_ROGUE_INTERFACE: "1/3",
    # Snake head / tail ports.
    "eth1/1/1": "1/4",
    "eth1/64/1": "1/5",
    "eth1/64/5": "1/6",
}

# ===========================================================================
# LAG (LAG_001..021)
# ===========================================================================
# DUT1 (the DUT, uplink side) and DUT2 (remote, downlink side) joined by an
# 8-member port-channel, each with one IXIA port. Minlink (4, 6) of 8 is
# (0.5, 0.75); the mismatched-minlink cases use DUT 4/7 and remote 5/6.
# Roles name the port-channel peer groups and policies; the Kodiak3 LAG
# reference (KODIAK3_CI_CD_LAG_TEST_CONFIG) uses FAUU / FADU.
# TODO(kodiak3x): real IXIA chassis/ports, roles and member links once cabled.
KODIAK3X_LAG_IXIA_CHASSIS_IP = KODIAK3X_IXIA_CHASSIS_IP
KODIAK3X_LAG_UPLINK_DEVICE_NAME = KODIAK3X_DUT1_DEVICE_NAME
KODIAK3X_LAG_DOWNLINK_DEVICE_NAME = KODIAK3X_DUT2_DEVICE_NAME
KODIAK3X_LAG_UPLINK_ROLE = "FAUU"
KODIAK3X_LAG_DOWNLINK_ROLE = "FADU"
KODIAK3X_LAG_UPLINK_IXIA_INTERFACE = KODIAK3X_IXIA_DOWNLINK_INTERFACE
KODIAK3X_LAG_DOWNLINK_IXIA_INTERFACE = "eth1/33/1"
KODIAK3X_LAG_UPLINK_IXIA_CHASSIS_PORT = KODIAK3X_DUT1_IXIA_CHASSIS_PORTS[
    KODIAK3X_LAG_UPLINK_IXIA_INTERFACE
]
KODIAK3X_LAG_DOWNLINK_IXIA_CHASSIS_PORT = "1/7"
KODIAK3X_LAG_UPLINK_PORTCHANNEL_NAME = "Port-Channel1"
KODIAK3X_LAG_DOWNLINK_PORTCHANNEL_NAME = "Port-Channel2"
# 1-1: KODIAK3X_LAG_DOWNLINK_PORTCHANNEL_LINKS[i] connects to the uplink's [i].
KODIAK3X_LAG_UPLINK_PORTCHANNEL_LINKS = [f"eth1/{port}/1" for port in range(17, 25)]
KODIAK3X_LAG_DOWNLINK_PORTCHANNEL_LINKS = [f"eth1/{port}/1" for port in range(17, 25)]
KODIAK3X_LAG_MIN_LINK_PERCENTAGE = 4 / 8
KODIAK3X_LAG_MIN_LINK_UP_PERCENTAGE = 6 / 8
KODIAK3X_LAG_DUT_MISMATCH_MIN_LINK = 4 / 8
KODIAK3X_LAG_DUT_MISMATCH_MIN_LINK_UP = 7 / 8
KODIAK3X_LAG_REMOTE_MISMATCH_MIN_LINK = 5 / 8
KODIAK3X_LAG_REMOTE_MISMATCH_MIN_LINK_UP = 6 / 8
