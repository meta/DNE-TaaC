# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

"""Shared chassis identities for the ASH6 routing qualification testbeds."""

from dataclasses import dataclass


@dataclass(frozen=True)
class IxiaChassis:
    hostname: str
    management_address: str
    # The handle in a KNC port key, when KNC is configured for this chassis.
    knc_chassis: str | None = None

    @property
    def supports_knc(self) -> bool:
        return bool(self.knc_chassis)


IXIA03 = IxiaChassis(
    hostname="ixia03.netcastle.ash6",
    management_address="2401:db00:2066:3036::3003",
)
IXIA11 = IxiaChassis(
    hostname="ixia11.netcastle.ash6",
    management_address="2401:db00:2066:303b::3001",
    knc_chassis="192.168.124.1",
)
IXIA34 = IxiaChassis(
    hostname="ixia34.netcastle.ash6",
    management_address="2401:db00:2066:317c:21a:c5ff:fe01:a904",
)
