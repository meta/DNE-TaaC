# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.
"""Physical inventories for the three ASH6 BBF qualification pods.

IXIA34 serves all three pods. Each row lists the four 100G IXIA lanes in DUT
lane order. LD uses Ethernet3/35 and SP/LC use Ethernet63.

    BBF-LD  nrqeb021 / nrqeb022  -- IXIA34 1/{1..4} / 1/{5..8}
            nrqeb023 / nrqeb024  -- IXIA34 2/{1..4} / 2/{5..8}
    BBF-SP  nrqeb025 / nrqeb026  -- IXIA34 3/{1..4} / 3/{5..8}
            nrqeb027 / nrqeb028  -- IXIA34 4/{1..4} / 4/{5..8}
    BBF-LC  nrqeb029 / nrqeb030  -- IXIA34 5/{1..4} / 5/{5..8}
            nrqeb031 / nrqeb032  -- IXIA34 6/{1..4} / 6/{5..8}

Each row also identifies an Open/R owner/helper pair within its pod. The
first DUT owns the first member and the second DUT owns the second member.
LD uses Ethernet3/1/1 and Ethernet3/2/1 at 400G. SP/LC use Ethernet1/1 and
Ethernet2/1 at 200G. Port-channel 1003NN belongs to nrqeb0NN; use one /31
and one /127 per port-channel. See abstractions/README.md §4 for the
standing-link contract.
"""

from taac.abstractions.physical_interface_semantics import (
    PhysicalInterfaceProfile,
    PhysicalLinkRate,
)
from taac.abstractions.physical_inventory.ixia_chassis import (
    IXIA34,
)
from taac.abstractions.physical_inventory.physical_inventory import (
    PhysicalInventory,
)
from taac.abstractions.topology.model import (
    OpenRStandaloneEndpoint,
    OpenRStandaloneLink,
)


IXIA34_ASH6 = IXIA34.management_address


def _standalone_link(
    *, owner: int, helper: int, member: str, speed: str
) -> OpenRStandaloneLink:
    channel_suffix = 300 + owner

    def endpoint(number: int, side: int) -> OpenRStandaloneEndpoint:
        return OpenRStandaloneEndpoint(
            hostname=f"nrqeb{number:03d}.ash6",
            member_interface=member,
            ipv4_cidr=f"10.217.{owner}.{side}/31",
            ipv6_cidr=f"2620:0:1cff:dead:bef1:100:13:{channel_suffix}{side}/127",
            link_local_cidr=f"fe80::100:{channel_suffix}:{side}/64",
        )

    return OpenRStandaloneLink(
        port_channel_id=100300 + owner,
        owner=endpoint(owner, 0),
        helper=endpoint(helper, 1),
        speed=speed,
    )


def _bbf_pair(
    first: int, *, ixia_card: int, modular_chassis: bool
) -> tuple[PhysicalInventory, PhysicalInventory]:
    second = first + 1
    if modular_chassis:
        first_member, second_member = "Ethernet3/1/1", "Ethernet3/2/1"
        fabric_speed, ixia_interface, lanes = "400g", "Ethernet3/35", 2
    else:
        first_member, second_member = "Ethernet1/1", "Ethernet2/1"
        fabric_speed, ixia_interface, lanes = "200g-1", "Ethernet63", 1

    first_link = _standalone_link(
        owner=first, helper=second, member=first_member, speed=fabric_speed
    )
    second_link = _standalone_link(
        owner=second, helper=first, member=second_member, speed=fabric_speed
    )

    def inventory(
        link: OpenRStandaloneLink, reciprocal: OpenRStandaloneLink, first_port: int
    ) -> PhysicalInventory:
        hostname = link.owner.hostname
        short_name = hostname.removesuffix(".ash6")
        return PhysicalInventory(
            device_name=hostname,
            basset_pool="routing.qual",
            usage=frozenset({"adhoc", "qual"}),
            primary_ixia_chassis_ip=IXIA34_ASH6,
            ixia_ports=[
                (f"{ixia_interface}/{lane + 1}", f"{ixia_card}/{first_port + lane}")
                for lane in range(4)
            ],
            speed=f"100g-{lanes}",
            default_physical_interface_profile=PhysicalInterfaceProfile(
                rate=PhysicalLinkRate(aggregate_gbps=100, lane_count=lanes)
            ),
            openr_configerator_path=f"taac/nrq_standalone_openr/{short_name}_ash6_openr_config",
            openr_standalone_link=link,
            reciprocal_openr_link=reciprocal,
        )

    return inventory(first_link, second_link, 1), inventory(second_link, first_link, 5)


# Data leaves (7808).
NRQEB021_ASH6, NRQEB022_ASH6 = _bbf_pair(21, ixia_card=1, modular_chassis=True)
NRQEB023_ASH6, NRQEB024_ASH6 = _bbf_pair(23, ixia_card=2, modular_chassis=True)

# Spines (7060XE7).
NRQEB025_ASH6, NRQEB026_ASH6 = _bbf_pair(25, ixia_card=3, modular_chassis=False)
NRQEB027_ASH6, NRQEB028_ASH6 = _bbf_pair(27, ixia_card=4, modular_chassis=False)

# Control leaves (7060XE7).
NRQEB029_ASH6, NRQEB030_ASH6 = _bbf_pair(29, ixia_card=5, modular_chassis=False)
NRQEB031_ASH6, NRQEB032_ASH6 = _bbf_pair(31, ixia_card=6, modular_chassis=False)
