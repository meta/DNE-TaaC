# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-strict
"""DICE physical inventory model and concrete testbed inventories."""

from collections.abc import Iterable

from taac.abstractions.physical_interface_semantics import (
    PhysicalInterfaceProfile,
    PhysicalLinkRate,
)
from taac.abstractions.physical_inventory.physical_inventory import (
    PhysicalInventory,
    VALID_USAGES,
)
from taac.abstractions.physical_inventory.routing_bbf_testbed import (
    NRQEB021_ASH6,
    NRQEB022_ASH6,
    NRQEB023_ASH6,
    NRQEB024_ASH6,
    NRQEB025_ASH6,
    NRQEB026_ASH6,
    NRQEB027_ASH6,
    NRQEB028_ASH6,
    NRQEB029_ASH6,
    NRQEB030_ASH6,
    NRQEB031_ASH6,
    NRQEB032_ASH6,
)
from taac.abstractions.physical_inventory.routing_cte_testbed import (
    CTE_UCMP_QZD_PHYSICAL_INVENTORY,
    CTE_UCMP_RSW_STAND_ALONE_PHYSICAL_INVENTORY,
    CTE_UCMP_SSW_QZR_STAND_ALONE_PHYSICAL_INVENTORY,
    CTE_UCMP_SSW_STAND_ALONE_PHYSICAL_INVENTORY,
    CTE_UCMP_STAND_ALONE_PHYSICAL_INVENTORY,
)
from taac.abstractions.physical_inventory.routing_dcn_testbed import (
    FA001_UU001_QZD1,
    FSW001_QZB,
    FSW_FUJI_QZD1,
    FSW_P001_QZD1,
    FSW_P006_QZD1,
    FSW_QZB,
    QZD_FSW002,
    QZD_LAB,
    SSW_ELBERT_QZD1,
)
from taac.abstractions.physical_inventory.routing_ebb_testbed import (
    BAG002_SNC1,
    EB01_LAB_ASH6,
    EB02_LAB_ASH6,
    EB03_LAB_ASH6,
    EB04_LAB_ASH6,
    EB_TEST_DEVICE,
    JSW002_M001_SNC1,
    NRQEB006_ASH6,
    NRQEB007_ASH6,
    NRQEB008_ASH6,
    NRQEB009_ASH6,
    NRQEB010_ASH6,
    NRQEB011_ASH6,
    NRQEB012_ASH6,
    NRQEB013_ASH6,
)
from taac.abstractions.topology.model import OpenRStandaloneLink

__all__ = (
    "BAG002_SNC1",
    "CTE_UCMP_QZD_PHYSICAL_INVENTORY",
    "CTE_UCMP_RSW_STAND_ALONE_PHYSICAL_INVENTORY",
    "CTE_UCMP_SSW_QZR_STAND_ALONE_PHYSICAL_INVENTORY",
    "CTE_UCMP_SSW_STAND_ALONE_PHYSICAL_INVENTORY",
    "CTE_UCMP_STAND_ALONE_PHYSICAL_INVENTORY",
    "EB_TEST_DEVICE",
    "EB01_LAB_ASH6",
    "EB02_LAB_ASH6",
    "EB03_LAB_ASH6",
    "EB04_LAB_ASH6",
    "FA001_UU001_QZD1",
    "FSW_FUJI_QZD1",
    "FSW_P001_QZD1",
    "FSW_P006_QZD1",
    "FSW_QZB",
    "FSW001_QZB",
    "JSW002_M001_SNC1",
    "NRQEB006_ASH6",
    "NRQEB007_ASH6",
    "NRQEB008_ASH6",
    "NRQEB009_ASH6",
    "NRQEB010_ASH6",
    "NRQEB011_ASH6",
    "NRQEB012_ASH6",
    "NRQEB013_ASH6",
    "NRQEB021_ASH6",
    "NRQEB022_ASH6",
    "NRQEB023_ASH6",
    "NRQEB024_ASH6",
    "NRQEB025_ASH6",
    "NRQEB026_ASH6",
    "NRQEB027_ASH6",
    "NRQEB028_ASH6",
    "NRQEB029_ASH6",
    "NRQEB030_ASH6",
    "NRQEB031_ASH6",
    "NRQEB032_ASH6",
    "PhysicalInventory",
    "PhysicalInterfaceProfile",
    "PhysicalLinkRate",
    "QZD_FSW002",
    "QZD_LAB",
    "SSW_ELBERT_QZD1",
    "VALID_USAGES",
)


def openr_standalone_claim_hostname(hostname: str) -> str:
    return (
        hostname.rstrip(".")
        .casefold()
        .removesuffix(".tfbnw.net")
        .removesuffix(".facebook.com")
    )


def build_openr_standalone_interface_claims(
    links: Iterable[OpenRStandaloneLink],
) -> dict[str, frozenset[str]]:
    """Index both ends of every declared link, including helper-only hosts."""
    by_host: dict[str, dict[str, OpenRStandaloneLink]] = {}
    for link in links:
        owner = openr_standalone_claim_hostname(link.owner.hostname)
        helper = openr_standalone_claim_hostname(link.helper.hostname)
        if owner == helper:
            raise ValueError(f"Standing Open/R endpoints alias the same host: {owner}")
        for host, endpoint in ((owner, link.owner), (helper, link.helper)):
            claims = by_host.setdefault(host, {})
            for interface in (endpoint.member_interface, link.interface_name):
                previous = claims.setdefault(interface, link)
                if previous != link:
                    raise ValueError(
                        f"Conflicting standing Open/R claim for {host}:{interface}"
                    )
    return {host: frozenset(interfaces) for host, interfaces in by_host.items()}


def get_openr_standalone_interface_claims(
    bound_inventory: PhysicalInventory | None = None,
) -> dict[str, frozenset[str]]:
    """Project live standing links plus the explicitly bound inventory."""
    # Register only provisioned baselines. An inventory export can describe
    # a candidate link without exempting it from testbed isolation.
    inventories = [NRQEB006_ASH6, NRQEB007_ASH6, NRQEB008_ASH6, NRQEB009_ASH6]
    if bound_inventory is not None:
        inventories.append(bound_inventory)
    return build_openr_standalone_interface_claims(
        link
        for inventory in inventories
        if (link := inventory.openr_standalone_link) is not None
    )
