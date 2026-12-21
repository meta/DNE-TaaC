# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.
# pyre-unsafe
"""Physical inventories for routing CTE testbeds."""

from taac.abstractions.physical_inventory.physical_inventory import (
    PhysicalInventory,
)


# ─── CTE UCMP physical inventories ────────────────────────────────────────────────────
# Wave 2C — CTE UCMP feature testconfigs (moved from testconfigs/routing/
# test_config_cte_ucmp{,_stand_alone}.py). The multi-node QZD topology
# (4 endpoints, no shared chassis IP) does not fit the flat PhysicalInventory dataclass;
# only the DUT identity is captured here and the spine + IXIA-port layout
# stays as private module-level constants inside factories/cte_ucmp.py.

CTE_UCMP_QZD_PHYSICAL_INVENTORY = PhysicalInventory(
    usage=frozenset({"adhoc"}),
    device_name="fa001-du004.qzd1",
    # No shared IXIA chassis IP: the QZD test config uses per-endpoint
    # ``ixia_ports`` strings and does not declare a chassis IP anywhere.
    # ``ixia_ports`` stays empty for the same reason (per-endpoint port lists
    # live on Endpoint objects built inside the factory).
    primary_ixia_chassis_ip="",
)

CTE_UCMP_STAND_ALONE_PHYSICAL_INVENTORY = PhysicalInventory(
    device_name="fsw003.p003.f01.qzd1",
    usage=frozenset({"adhoc"}),
    primary_ixia_chassis_ip="2401:db00:0116:303b:0000:0000:0000:0100",
    ixia_ports=[
        ("eth7/16/1", "6/2"),  # uplink (eBGP)
        ("eth8/16/1", "3/3"),  # downlink (12 confed peers across 3 DCs)
    ],
    mac_address="b6:a9:fc:34:2b:41",
)

# Stand-alone CTE UCMP on an SSW: the only dne.test device with 3 live IXIA
# links (ixia01.netcastle.snc1 5/5, 7/4 and 8/7). No chassis IP is pinned;
# TAAC finds the IXIA ports through the optical switch portmap.
CTE_UCMP_SSW_STAND_ALONE_PHYSICAL_INVENTORY = PhysicalInventory(
    device_name="ssw002.s002.f01.qzd1",
    usage=frozenset({"adhoc"}),
    primary_ixia_chassis_ip="",
    ixia_ports=[
        ("eth7/16/1", "5/5"),  # uplink (traffic source)
        ("eth8/16/1", "7/4"),  # DC1 + DC2 advertisers
        ("eth9/16/1", "8/7"),  # DC3 advertisers
    ],
)

# Stand-alone CTE UCMP on a second SSW (fuji, ECMP width 128), with 3 IXIA
# links through calient03.ash6 to ixia11.netcastle.ash6. TAAC finds the IXIA
# ports through the optical switch portmap.
CTE_UCMP_SSW_QZR_STAND_ALONE_PHYSICAL_INVENTORY = PhysicalInventory(
    device_name="ssw004.s001.m001.qzr1",
    usage=frozenset({"adhoc"}),
    primary_ixia_chassis_ip="",
    ixia_ports=[
        ("eth9/14/1", "3/8"),  # uplink (traffic source)
        ("eth9/15/1", "4/1"),  # DC1 + DC2 advertisers
        ("eth9/16/1", "4/2"),  # DC3 advertisers
    ],
)

# Stand-alone CTE UCMP on a Wedge100S RSW with 3 live IXIA links
# (ixia01.netcastle.snc1 6/3, 6/6 and 10/1). Used for the performance rounds
# when ssw002.s002.f01.qzd1 is not available.
CTE_UCMP_RSW_STAND_ALONE_PHYSICAL_INVENTORY = PhysicalInventory(
    device_name="rsw004.p003.f01.qzd1",
    usage=frozenset({"adhoc"}),
    # ixia01.netcastle.snc1. rsw004 gets no LLDP from IXIA and its optical
    # switch lookup finds no assets, so the ports are declared directly.
    primary_ixia_chassis_ip="2401:db00:116:3006:21a:c5ff:fe01:314c",
    ixia_ports=[
        ("eth1/1/1", "6/3"),  # uplink (traffic source)
        ("eth1/2/1", "6/6"),  # DC1 + DC2 advertisers
        ("eth1/31/1", "10/1"),  # DC3 advertisers
    ],
)
