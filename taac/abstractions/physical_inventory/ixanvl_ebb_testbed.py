# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.
# pyre-unsafe
"""IxANVL BGP conformance rigs, resolved from the EBB physical inventory.

──────────────────────────────────────────────────────────────────────────
 §1  Purpose
──────────────────────────────────────────────────────────────────────────
Bind an ``(IXIA chassis, DUT)`` pair to the physical facts the IxANVL BGP
conformance runner needs, so the runner can be invoked as

    bgpconf run 1.1 --ixia ixia11.netcastle.ash6 --dut eb03.lab.ash6

The physical inventory supplies the cabling and lab credentials. Each rig selects a chassis and the DUT interfaces in DIface order. Per-test DUT and tester IP addresses remain in `dut.json` and `anvl.json`.

──────────────────────────────────────────────────────────────────────────
 §2  IXIA chassis inventory
──────────────────────────────────────────────────────────────────────────
Each chassis has TWO addresses and they are not interchangeable:

    Handle             Address                      Who uses it
    ─────────────────  ───────────────────────────  ──────────────────────
    IXIA11_ASH6        2401:db00:2066:303b::3001    Netcastle / DICE, as
                                                    the routable management
                                                    address of the chassis
    knc_chassis        192.168.124.1                The KNC application, as
                                                    the chassis handle
                                                    inside a
                                                    "chassis;card;port"
                                                    port string
    knc_host           ixia11.netcastle.ash6        The KNC web app host,
                                                    which is what --ixia
                                                    names

The same physical chassis. Use ``knc_chassis`` in KNC port keys and the
management address to select the inventory's primary or secondary profile.

──────────────────────────────────────────────────────────────────────────
 §3  Figure A — IxANVL conformance rig (ASH6)
──────────────────────────────────────────────────────────────────────────
Three links, and the ORDER below is load-bearing: it is what makes a port
``Network Interface 1`` / ``2`` / ``3`` on the tester side, and therefore
which link a test's ``<DIface-N>`` resolves to.

    IXIA11_ASH6 (knc_chassis 192.168.124.1)          eb03.lab.ash6
    ───────────────────────────────────────          ─────────────
      card 6 port 5  ●────────────────────────────●  Ethernet3/1/2    DIface-0
      card 11 port 2 ●────────────────────────────●  Ethernet3/36/3   DIface-1
      card 11 port 1 ●────────────────────────────●  Ethernet3/36/1   DIface-2

    IXIA11_ASH6 (knc_chassis 192.168.124.1)          nrqeb010.ash6
    ───────────────────────────────────────          ─────────────
      card 7 port 2  ●────────────────────────────●  Ethernet3/36/2   DIface-0
      card 7 port 3  ●────────────────────────────●  Ethernet3/36/3   DIface-1
      card 7 port 4  ●────────────────────────────●  Ethernet3/36/4   DIface-2

eb01, eb02 and eb04 sit on the same chassis on different ports and are not
part of the conformance rig; see ``routing_ebb_testbed.py``.

──────────────────────────────────────────────────────────────────────────
 §6  See also
──────────────────────────────────────────────────────────────────────────
- ``routing_ebb_testbed.py`` declares the cabling for ``EB03_LAB_ASH6`` and
  ``NRQEB010_ASH6``. This rig selects three interfaces from the NRQEB010
  secondary profile in DIface order.
- ``README.md`` — the ``<domain>_<testbed>_testbed.py`` file shape, and the
  rule that a DICE consumer adds its own module rather than pushing domain
  policy into the ``PhysicalInventory`` schema. This module follows that:
  it adds no fields to the schema.
- ``neteng/test_infra/routing_qualification/bgp_conformance/docs/RULEBOOK.md §2.0b`` — why interface
  ORDER is a whole-mapping replace and never a merge.
"""

from __future__ import annotations

from dataclasses import dataclass

from taac.abstractions.physical_inventory.physical_inventory import (
    PhysicalInventory,
)
from taac.abstractions.physical_inventory.routing_ebb_testbed import (
    EB03_LAB_ASH6,
    IXIA11_ASH6,
    NRQEB010_ASH6,
)


@dataclass(frozen=True)
class IxanvlChassis:
    """One IXIA chassis, under all three of the names it answers to."""

    # What ``--ixia`` names: the KNC web application host.
    knc_host: str
    # The chassis handle the KNC app expects inside a port string.
    knc_chassis: str
    # The routable management address DICE binds as
    # ``PhysicalInventory.primary_ixia_chassis_ip``.
    management_address: str


IXIA11 = IxanvlChassis(
    knc_host="ixia11.netcastle.ash6",
    knc_chassis="192.168.124.1",
    management_address=IXIA11_ASH6,
)


@dataclass(frozen=True)
class IxanvlRig:
    """An ``(IXIA chassis, DUT)`` pair the conformance runner can be pointed at."""

    chassis: IxanvlChassis
    inventory: PhysicalInventory
    dut_interfaces: tuple[str, ...] = ()
    bgp_as_override: int | None = None

    def __post_init__(self) -> None:
        ports = self._chassis_ports()
        if not ports:
            raise ValueError(
                f"IxanvlRig {self.device_name}: no cabling on {self.chassis.knc_host}"
            )
        available = {interface for interface, _ in ports}
        missing = set(self.dut_interfaces) - available
        if missing:
            raise ValueError(
                f"IxanvlRig {self.device_name}: uncabled interfaces {sorted(missing)}"
            )
        if len(set(self.dut_interfaces)) != len(self.dut_interfaces):
            raise ValueError(
                f"IxanvlRig {self.device_name}: duplicate DIface interfaces"
            )

    def _chassis_ports(self) -> list[tuple[str, str]]:
        address = self.chassis.management_address
        if address == self.inventory.primary_ixia_chassis_ip:
            return self.inventory.ixia_ports
        if address == self.inventory.secondary_ixia_chassis_ip:
            return self.inventory.secondary_ixia_ports
        raise ValueError(
            f"IxanvlRig {self.device_name}: no inventory profile for "
            f"{self.chassis.knc_host} ({address})"
        )

    @property
    def device_name(self) -> str:
        """What ``--dut`` names."""
        return self.inventory.device_name

    @property
    def interconnects(self) -> list[tuple[str, str]]:
        """``(dut_interface, "chassis;card;port")`` per link, IN ORDER.

        Order is the tester's ``Network Interface`` numbering. Use the
        explicit DIface selection when one is supplied; otherwise preserve
        the order of the inventory profile for this chassis.
        """
        ports = self._chassis_ports()
        if self.dut_interfaces:
            by_interface = dict(ports)
            ports = [
                (interface, by_interface[interface])
                for interface in self.dut_interfaces
            ]
        return [(interface, self.port_key(port)) for interface, port in ports]

    def port_key(self, chassis_port: str) -> str:
        """``"6/5"`` -> ``"192.168.124.1;6;5"``, the form KNC expects."""
        card, _, port = chassis_port.partition("/")
        if not card or not port:
            raise ValueError(
                f"IxanvlRig {self.device_name}: chassis port {chassis_port!r} is "
                "not in '<card>/<port>' form"
            )
        return f"{self.chassis.knc_chassis};{card};{port}"

    # ─── Reaching the box ─────────────────────────────────────────────────
    # Taken from the inventory rather than restated, so the conformance
    # runner stops carrying its own copy of the lab credentials.

    @property
    def ssh_user(self) -> str | None:
        return self.inventory.ssh_user

    @property
    def password_env_var(self) -> str | None:
        return self.inventory.lab_device_password_env_var

    @property
    def dut_bgp_as(self) -> int | None:
        if self.bgp_as_override is not None:
            return self.bgp_as_override
        return self.inventory.dut_bgp_as


IXANVL_EB03_ASH6 = IxanvlRig(chassis=IXIA11, inventory=EB03_LAB_ASH6)
IXANVL_NRQEB010_ASH6 = IxanvlRig(
    chassis=IXIA11,
    inventory=NRQEB010_ASH6,
    dut_interfaces=("Ethernet3/36/2", "Ethernet3/36/3", "Ethernet3/36/4"),
    bgp_as_override=64981,
)

# Keyed by the two names the CLI is given. A DUT can appear under more than
# one chassis once a secondary is cabled, which is why the key is the pair
# and not the DUT alone.
IXANVL_RIGS: dict[tuple[str, str], IxanvlRig] = {
    (IXANVL_EB03_ASH6.chassis.knc_host, IXANVL_EB03_ASH6.device_name): (
        IXANVL_EB03_ASH6
    ),
    (
        IXANVL_NRQEB010_ASH6.chassis.knc_host,
        IXANVL_NRQEB010_ASH6.device_name,
    ): IXANVL_NRQEB010_ASH6,
}


def resolve_rig(ixia: str, dut: str) -> IxanvlRig:
    """Look up the rig for ``--ixia``/``--dut``.

    Raises rather than falling back to a default. A conformance run against
    the wrong cabling produces verdicts that describe neither the DUT nor the
    rig, and a wrong default is the failure mode that is hardest to notice.
    """
    try:
        return IXANVL_RIGS[(ixia, dut)]
    except KeyError:
        known = ", ".join(f"--ixia {i} --dut {d}" for i, d in sorted(IXANVL_RIGS))
        raise KeyError(
            f"no IxANVL rig for --ixia {ixia!r} --dut {dut!r}. Known rigs: {known}"
        ) from None
