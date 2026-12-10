# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.
# pyre-unsafe
"""Physical inventories for routing EBB testbeds.

§1 Purpose
==========
Framework-owned inventories for the ASH6 NRQ EBB Conveyor and ad-hoc fleets,
the single-DUT IxANVL conformance rig (``nrqeb010``), ancillary EB0x lab
devices, the historical SNC1 BAG, the per-developer EBB box, and the SNC1
Arista device.

§2 IXIA chassis inventory
========================
IXIA03 is primary for EBB2 and EBB3. Each DUT uses Ethernet3/35/1–4 on
IXIA03 and Ethernet3/36/1–4 on IXIA11, in lane order. IXIA11 also serves
the EB0x lab devices. ``bag002.snc1`` uses the ``ares1-my24520014`` chassis.

§3 Figure A — ASH6 NRQ physical topology
=========================================
::

    Fleet           DUT pair              IXIA03 (primary)          IXIA11 (secondary)
    EBB2 Conveyor   nrqeb006 / nrqeb007    1/81–84 / 1/85–88         9/1–4  / 9/5–8
                    nrqeb008 / nrqeb009    1/89–92 / 1/93–96        10/1–4 / 10/5–8
    EBB3 ad hoc     nrqeb010 / nrqeb011    1/49–52 / 1/53–56         7/1–4  / 7/5–8
                    nrqeb012 / nrqeb013    1/57–60 / 1/61–64         8/1–4  / 8/5–8

IxANVL selects IXIA11 7/2–4 from nrqeb010's secondary profile in DIface order.

§4 Figure B — ownership-pair zoom
=================================
Each pair has two 400G links. The lower-numbered DUT owns Ethernet3/1/1 at
both ends; the higher-numbered DUT owns Ethernet3/2/1 at both ends. In a
standalone run, the owner injects its own synthetic KvStore adjacency state.

§5 Naming convention
====================
``port_channel_id = 1003NN`` maps to the owner whose hostname ends in ``NN``.

§6 See also
==========
See ``abstractions/README.md §4 OpenR standalone mode`` for the framework
contract and this package's ``README.md`` for the inventory authoring rules.
"""

from __future__ import annotations

import json
import typing as t

from taac.abstractions.physical_interface_semantics import (
    PhysicalInterfaceProfile,
    PhysicalLinkRate,
)
from taac.abstractions.physical_inventory.ixia_chassis import (
    IXIA03,
    IXIA11,
)
from taac.abstractions.physical_inventory.physical_inventory import (
    PhysicalInventory,
)
from taac.abstractions.routing_semantics import NetworkRole
from taac.abstractions.topology import (
    OpenRStandaloneEndpoint,
    OpenRStandaloneLink,
)
from taac.utils.lab_device_credentials import (
    get_lab_device_password,
)
from taac.test_as_a_config.types import MockDeviceInfo


def _ebb_peer_groups() -> dict[str, str]:
    return {
        "ibgp_v6": "EB-EB-V6",
        "ebgp_v6": "EB-FA-V6",
        "ibgp_v4": "EB-EB-V4",
        "ebgp_v4": "EB-FA-V4",
    }


# ─── Shared constants ─────────────────────────────────────────────────────

_EBB_BGPCPP_PATH = "taac/ebb_ci_cd_configs/ebb_full_scale_bgpcpp_config"
_EBB_PHYSICAL_INTERFACE_PROFILE = PhysicalInterfaceProfile(
    rate=PhysicalLinkRate(aggregate_gbps=100, lane_count=2)
)
IXIA03_ASH6 = IXIA03.management_address
IXIA11_ASH6 = IXIA11.management_address


# ─── Lab-wiring helpers (used by the ebXX.lab.ash6 + bgp.eb.test.ash6 boxes) ───
# These produce the ``host_driver_args`` / ``oss_mock_device_data`` payloads that
# the retired ``util/bgp_ebb_lab_wiring._lab_device_wiring`` helper used to
# synthesize at factory-call time. Byte-identical outputs preserved: password
# read via ``get_lab_device_password(env_var)`` (env-var lookup runs at
# PhysicalInventory construction/module-import time; TAAC test processes do
# not mutate the password env var after import).


def _lab_host_driver_args(
    device_name: str,
    *,
    password_env: str = "TAAC_EBB_LAB_DEVICE_PASSWORD",
    extra_kwargs: dict[str, t.Any] | None = None,
) -> dict[str, str]:
    driver_kwargs: dict[str, t.Any] = {
        "username": "admin",
        "password": get_lab_device_password(password_env),
    }
    if extra_kwargs:
        driver_kwargs.update(extra_kwargs)
    return {device_name: json.dumps(driver_kwargs)}


def _lab_oss_mock_device_data(
    device_name: str,
    *,
    network_type: str | None = None,
) -> dict[str, MockDeviceInfo]:
    mock_kwargs: dict[str, t.Any] = {
        "name": device_name,
        "hardware": "ARISTA_7516",
        "role": "EB",
        "operating_system": "EOS",
        "dc": "ash6",
        "region": "ash",
        "asset_id": 12345,
        "asic": "JERICHO",
        "routing_protocol": "BGP",
        "dc_type": "ONE",
        "network_area": "BACKBONE",
        "network_area_type": "BACKBONE",
    }
    if network_type is not None:
        mock_kwargs["network_type"] = network_type
    return {device_name: MockDeviceInfo(**mock_kwargs)}


def _nrqeb_openr_link(owner: int, helper: int, member: str) -> OpenRStandaloneLink:
    channel_suffix = 300 + owner

    def endpoint(number: int) -> OpenRStandaloneEndpoint:
        side = number % 2
        return OpenRStandaloneEndpoint(
            hostname=f"nrqeb{number:03d}.ash6",
            member_interface=member,
            ipv4_cidr=f"10.217.{owner}.{number}/31",
            ipv6_cidr=f"2620:0:1cff:dead:bef1:100:13:{channel_suffix}{side}/127",
            link_local_cidr=f"fe80::100:{channel_suffix}:{side}/64",
        )

    return OpenRStandaloneLink(
        port_channel_id=100300 + owner,
        owner=endpoint(owner),
        helper=endpoint(helper),
        speed="400g",
    )


def _nrqeb_pair(
    first: int,
    *,
    ixia03_first_port: int,
    ixia11_card: int,
    usage: frozenset[str],
    openr_config_paths: tuple[str, str],
) -> tuple[PhysicalInventory, PhysicalInventory]:
    if first % 2 != 0:
        raise ValueError("An EBB pair must start at an even DUT number to share a /31")
    second = first + 1
    first_link = _nrqeb_openr_link(first, second, "Ethernet3/1/1")
    second_link = _nrqeb_openr_link(second, first, "Ethernet3/2/1")

    def inventory(
        offset: int, link: OpenRStandaloneLink, reciprocal: OpenRStandaloneLink
    ) -> PhysicalInventory:
        number = first + offset
        ixia03_port = ixia03_first_port + 4 * offset
        ixia11_port = 1 + 4 * offset
        return PhysicalInventory(
            device_name=link.owner.hostname,
            basset_pool="routing.qual",
            network_role=NetworkRole.EB,
            default_physical_interface_profile=_EBB_PHYSICAL_INTERFACE_PROFILE,
            usage=usage,
            primary_ixia_chassis_ip=IXIA03_ASH6,
            secondary_ixia_chassis_ip=IXIA11_ASH6,
            ixia_ports=[
                (f"Ethernet3/35/{lane + 1}", f"1/{ixia03_port + lane}")
                for lane in range(4)
            ],
            secondary_ixia_ports=[
                (f"Ethernet3/36/{lane + 1}", f"{ixia11_card}/{ixia11_port + lane}")
                for lane in range(4)
            ],
            dut_bgp_as=65000 + number,
            bgpcpp_configerator_path=_EBB_BGPCPP_PATH,
            openr_configerator_path=openr_config_paths[offset],
            openr_standalone_link=link,
            reciprocal_openr_link=reciprocal,
            peer_groups=_ebb_peer_groups(),
        )

    return inventory(0, first_link, second_link), inventory(1, second_link, first_link)


# EBB2 Conveyor pairs.
NRQEB006_ASH6, NRQEB007_ASH6 = _nrqeb_pair(
    6,
    ixia03_first_port=81,
    ixia11_card=9,
    usage=frozenset({"cicd", "qual"}),
    openr_config_paths=(
        "taac/ebb_ci_cd_configs/nrqeb006_ash6_openr_config",
        "taac/ebb_ci_cd_configs/nrqeb007_ash6_openr_config",
    ),
)
NRQEB008_ASH6, NRQEB009_ASH6 = _nrqeb_pair(
    8,
    ixia03_first_port=89,
    ixia11_card=10,
    usage=frozenset({"cicd", "qual"}),
    openr_config_paths=(
        "taac/ebb_ci_cd_configs/nrqeb008_ash6_openr_config",
        "taac/ebb_ci_cd_configs/nrqeb009_ash6_openr_config",
    ),
)

# EBB3 ad hoc pairs.
NRQEB010_ASH6, NRQEB011_ASH6 = _nrqeb_pair(
    10,
    ixia03_first_port=49,
    ixia11_card=7,
    usage=frozenset({"adhoc", "qual"}),
    openr_config_paths=(
        "taac/nrq_standalone_openr/nrqeb010_ash6_openr_config",
        "taac/nrq_standalone_openr/nrqeb011_ash6_openr_config",
    ),
)
NRQEB012_ASH6, NRQEB013_ASH6 = _nrqeb_pair(
    12,
    ixia03_first_port=57,
    ixia11_card=8,
    usage=frozenset({"adhoc", "qual"}),
    openr_config_paths=(
        "taac/nrq_standalone_openr/nrqeb012_ash6_openr_config",
        "taac/nrq_standalone_openr/nrqeb013_ash6_openr_config",
    ),
)


# ─── BAG002_SNC1 — qual-only, no OpenR (openr_standalone_link=None) ───────

BAG002_SNC1 = PhysicalInventory(
    device_name="bag002.snc1",
    network_role=NetworkRole.EB,
    default_physical_interface_profile=_EBB_PHYSICAL_INTERFACE_PROFILE,
    usage=frozenset({"qual"}),
    primary_ixia_chassis_ip="ares1-my24520014",
    ixia_ports=[
        ("Ethernet3/25/1", "1/17"),
        ("Ethernet3/26/1", "1/18"),
        ("Ethernet3/27/1", "1/19"),
    ],
    bgpcpp_configerator_path=_EBB_BGPCPP_PATH,
    peer_groups=_ebb_peer_groups(),
)


# ─── EB0x lab physical inventories (Arista lab boxes in ASH6) ─────────────────────────
# The ebXX.lab.ash6 devices are lab boxes with admin/password auth
# (svc-netcastle_bot is not authorized). ``extras`` carries the shared lab
# credentials plus MockDeviceInfo fields (netwhoami returns ``#INVALID#`` for
# these devices, so ``get_common_setup_tasks`` needs a synthesized record).
EB01_LAB_ASH6 = PhysicalInventory(
    usage=frozenset({"qual"}),
    device_name="eb01.lab.ash6",
    network_role=NetworkRole.EB,
    default_physical_interface_profile=_EBB_PHYSICAL_INTERFACE_PROFILE,
    primary_ixia_chassis_ip=IXIA11_ASH6,
    ixia_ports=[
        ("Ethernet3/1/3", "5/7"),
        ("Ethernet3/1/5", "5/8"),
        ("Ethernet4/36/1", "5/6"),
    ],
    dut_bgp_as=64981,
    bgpcpp_configerator_path=_EBB_BGPCPP_PATH,
    lab_device_password_env_var="TAAC_EBB_LAB_DEVICE_PASSWORD",
    ssh_user="admin",
    host_driver_args=_lab_host_driver_args("eb01.lab.ash6"),
    oss_mock_device_data=_lab_oss_mock_device_data("eb01.lab.ash6", network_type="EBB"),
    peer_groups=_ebb_peer_groups(),
    extras={
        # Retained for ``factories/bgp_update_group.py`` which still reads
        # these keys inline (Wave 2 candidate: fold into the promoted
        # ``host_driver_args`` / ``oss_mock_device_data`` fields).
        "lab_admin_username": "admin",
        "mock_device_hardware": "ARISTA_7516",
        "mock_device_role": "EB",
        "mock_device_asic": "JERICHO",
        "mock_device_dc": "ash6",
        "mock_device_region": "ash",
        "mock_device_asset_id": 12345,
        "mock_device_network_area": "BACKBONE",
        "mock_device_network_type": "EBB",
    },
)

EB02_LAB_ASH6 = PhysicalInventory(
    usage=frozenset({"qual"}),
    device_name="eb02.lab.ash6",
    network_role=NetworkRole.EB,
    default_physical_interface_profile=_EBB_PHYSICAL_INTERFACE_PROFILE,
    primary_ixia_chassis_ip=IXIA11_ASH6,
    ixia_ports=[
        ("Ethernet3/1/3", "6/2"),
        ("Ethernet3/1/5", "6/3"),
    ],
    dut_bgp_as=64981,
    bgpcpp_configerator_path=_EBB_BGPCPP_PATH,
    lab_device_password_env_var="TAAC_EBB_LAB_DEVICE_PASSWORD",
    ssh_user="admin",
    host_driver_args=_lab_host_driver_args("eb02.lab.ash6"),
    oss_mock_device_data=_lab_oss_mock_device_data("eb02.lab.ash6", network_type="EBB"),
    peer_groups=_ebb_peer_groups(),
    extras={
        # Retained for ``factories/bgp_update_group.py`` which still reads
        # these keys inline (Wave 2 candidate: fold into the promoted
        # ``host_driver_args`` / ``oss_mock_device_data`` fields).
        "lab_admin_username": "admin",
        "mock_device_hardware": "ARISTA_7516",
        "mock_device_role": "EB",
        "mock_device_asic": "JERICHO",
        "mock_device_dc": "ash6",
        "mock_device_region": "ash",
        "mock_device_asset_id": 12345,
        "mock_device_network_area": "BACKBONE",
        "mock_device_network_type": "EBB",
    },
)

EB03_LAB_ASH6 = PhysicalInventory(
    usage=frozenset({"qual"}),
    device_name="eb03.lab.ash6",
    network_role=NetworkRole.EB,
    default_physical_interface_profile=_EBB_PHYSICAL_INTERFACE_PROFILE,
    primary_ixia_chassis_ip=IXIA11_ASH6,
    ixia_ports=[
        ("Ethernet3/1/2", "6/5"),
        ("Ethernet3/36/3", "11/2"),
        ("Ethernet3/36/1", "11/1"),
    ],
    dut_bgp_as=64981,
    bgpcpp_configerator_path=_EBB_BGPCPP_PATH,
    lab_device_password_env_var="TAAC_EBB_LAB_DEVICE_PASSWORD",
    ssh_user="admin",
    host_driver_args=_lab_host_driver_args("eb03.lab.ash6"),
    oss_mock_device_data=_lab_oss_mock_device_data("eb03.lab.ash6", network_type="EBB"),
    peer_groups=_ebb_peer_groups(),
    extras={
        # Retained for ``factories/bgp_update_group.py`` which still reads
        # these keys inline (Wave 2 candidate: fold into the promoted
        # ``host_driver_args`` / ``oss_mock_device_data`` fields).
        "lab_admin_username": "admin",
        "mock_device_hardware": "ARISTA_7516",
        "mock_device_role": "EB",
        "mock_device_asic": "JERICHO",
        "mock_device_dc": "ash6",
        "mock_device_region": "ash",
        "mock_device_asset_id": 12345,
        "mock_device_network_area": "BACKBONE",
        "mock_device_network_type": "EBB",
    },
)

EB04_LAB_ASH6 = PhysicalInventory(
    usage=frozenset({"qual"}),
    device_name="eb04.lab.ash6",
    network_role=NetworkRole.EB,
    default_physical_interface_profile=_EBB_PHYSICAL_INTERFACE_PROFILE,
    primary_ixia_chassis_ip=IXIA11_ASH6,
    ixia_ports=[
        ("Ethernet3/1/1", "6/7"),
        ("Ethernet3/1/3", "6/8"),
    ],
    dut_bgp_as=64981,
    bgpcpp_configerator_path=_EBB_BGPCPP_PATH,
    lab_device_password_env_var="TAAC_EBB_LAB_DEVICE_PASSWORD",
    ssh_user="admin",
    host_driver_args=_lab_host_driver_args("eb04.lab.ash6"),
    # NOTE: legacy eb04 source omits ``network_type`` on MockDeviceInfo,
    # unlike eb01/eb03 which set ``network_type="EBB"``. Preserved verbatim.
    oss_mock_device_data=_lab_oss_mock_device_data("eb04.lab.ash6"),
    peer_groups=_ebb_peer_groups(),
    extras={
        # Retained for ``factories/bgp_update_group.py`` which still reads
        # these keys inline (Wave 2 candidate: fold into the promoted
        # ``host_driver_args`` / ``oss_mock_device_data`` fields).
        "lab_admin_username": "admin",
        "mock_device_hardware": "ARISTA_7516",
        "mock_device_role": "EB",
        "mock_device_asic": "JERICHO",
        "mock_device_dc": "ash6",
        "mock_device_region": "ash",
        "mock_device_asset_id": 12345,
        "mock_device_network_area": "BACKBONE",
    },
)


# ─── Dev-only EB test device ──────────────────────────────────────────────
# ``bgp.eb.test.ash6`` is a per-developer BGP++ test switch — a lab box like
# the eb0x boxes above, but with IPv6 endpoint overrides because its regular
# loopback is not reachable from devservers. Only used by the queue-memory
# monitor testconfig.
EB_TEST_DEVICE = PhysicalInventory(
    usage=frozenset({"qual"}),
    device_name="bgp.eb.test.ash6",
    network_role=NetworkRole.EB,
    default_physical_interface_profile=_EBB_PHYSICAL_INTERFACE_PROFILE,
    primary_ixia_chassis_ip=IXIA11_ASH6,
    ixia_ports=[
        ("Ethernet3/1/5", "5/3"),
        ("Ethernet3/1/3", "5/2"),
    ],
    dut_bgp_as=64981,
    bgpcpp_configerator_path=_EBB_BGPCPP_PATH,
    lab_device_password_env_var="TAAC_EBB_LAB_DEVICE_PASSWORD",
    ssh_user="admin",
    # Extra host-driver JSON kwarg beyond the standard username/password
    # pair — routes the BGP++ thrift RPC to a specific IPv6 address on
    # the dev physical_inventory (device's regular loopback is not reachable from
    # devservers).
    host_driver_args=_lab_host_driver_args(
        "bgp.eb.test.ash6",
        extra_kwargs={"bgp_ip": "2401:db00:2066:304a::1001"},
    ),
    oss_mock_device_data=_lab_oss_mock_device_data(
        "bgp.eb.test.ash6", network_type="EBB"
    ),
    peer_groups=_ebb_peer_groups(),
    extras={
        "eapi_endpoint": "2401:db00:2066:304a::1001",
        # Retained for ``factories/bgp_update_group.py`` which still reads
        # these keys inline (Wave 2 candidate: fold into the promoted
        # ``host_driver_args`` / ``oss_mock_device_data`` fields).
        "lab_admin_username": "admin",
        "host_driver_extra_kwargs": {
            "bgp_ip": "2401:db00:2066:304a::1001",
        },
        "mock_device_hardware": "ARISTA_7516",
        "mock_device_role": "EB",
        "mock_device_asic": "JERICHO",
        "mock_device_dc": "ash6",
        "mock_device_region": "ash",
        "mock_device_asset_id": 12345,
        "mock_device_network_area": "BACKBONE",
        "mock_device_network_type": "EBB",
    },
)


# ─── Production Arista EB in SNC1 ─────────────────────────────────────────
# ``jsw002.m001.snc1`` is a production EB Arista used by the non-lab
# ARISTA_MIMIC_EBB_TEST_FULL_SCALE testconfig. The legacy source declares no
# ``direct_ixia_connections`` (topology is discovered at runtime), so the
# chassis + port map is intentionally left empty here — Wave 5B will surface
# the discovered ports if/when the factory needs them.
JSW002_M001_SNC1 = PhysicalInventory(
    usage=frozenset({"adhoc"}),
    device_name="jsw002.m001.snc1",
    network_role=NetworkRole.EB,
    default_physical_interface_profile=_EBB_PHYSICAL_INTERFACE_PROFILE,
    primary_ixia_chassis_ip="",
    dut_bgp_as=64981,
    bgpcpp_configerator_path=_EBB_BGPCPP_PATH,
    peer_groups=_ebb_peer_groups(),
    extras={
        # Reference DUT interfaces from the legacy source, kept here so Wave
        # 5B factories can wire up ixia setup without re-parsing the legacy
        # testconfig files.
        "dut_iface_ebgp": "Ethernet3/8/1",
        "dut_iface_ibgp": "Ethernet3/8/5",
        "dut_iface_bgp_mon": "Ethernet3/9/1",
    },
)
