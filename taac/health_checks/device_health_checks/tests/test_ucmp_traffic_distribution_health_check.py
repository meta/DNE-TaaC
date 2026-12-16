# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

import ipaddress
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from taac.driver.driver_constants import SwitchLldpData
from taac.health_checks.device_health_checks import (
    ucmp_traffic_distribution_health_check as traffic_module,
)

_PREFIX = "2402:db00:1100::/64"
_PREFIX_BIN: bytes = ipaddress.ip_address("2402:db00:1100::").packed
_STATUS = traffic_module.hc_types.HealthCheckStatus

# DC1 (weight 2) and DC2 (weight 1) links are FIB nexthops; DC3 was pruned.
_FIB_TRAFFIC = {"eth1/1/1": 6.6e9, "eth1/2/1": 3.3e9}
_LLDP = {
    "eth1/1/1": SwitchLldpData("ssw004.s002.f01.qzd1", "eth8/1/1"),
    "eth1/2/1": SwitchLldpData("ssw004.s003.f01.qzd1", "eth8/1/1"),
    "eth1/3/1": SwitchLldpData("ssw004.s004.f01.qzd1", "eth8/1/1"),
    "eth1/4/1": SwitchLldpData("ssw004.s004.f01.qzd1", "eth8/2/1"),
}


def _nexthop(interface: str, weight: int) -> MagicMock:
    nexthop = MagicMock()
    nexthop.weight = weight
    nexthop.address.addr = ipaddress.ip_address("fe80::1").packed
    nexthop.address.ifName = interface
    return nexthop


class _TrafficCheckTestBase(unittest.IsolatedAsyncioTestCase):
    async def _run_check(
        self,
        traffic_bps: dict[str, float | None],
        nexthops: list[MagicMock] | None = None,
        vlan_to_port: dict[int, str] | None = None,
        expected_fib_weights: dict[int, int] | None = None,
        **extra_params: object,
    ) -> traffic_module.hc_types.HealthCheckResult:
        fib_route = MagicMock()
        fib_route.dest.ip.addr = _PREFIX_BIN
        fib_route.dest.prefixLength = 64
        fib_route.nextHops = nexthops or [
            _nexthop("eth1/1/1", 2),
            _nexthop("eth1/2/1", 1),
        ]

        health_check = traffic_module.UcmpTrafficDistributionHealthCheck(
            logger=MagicMock()
        )
        health_check.driver = AsyncMock()
        health_check.driver.async_get_route_table_details.return_value = [fib_route]
        health_check.driver.async_get_lldp_neighbors.return_value = _LLDP
        health_check._query_interface_traffic = AsyncMock(
            side_effect=lambda _host, port, _start, _end: traffic_bps.get(port)
        )
        device = MagicMock()
        device.name = "dut1"
        with (
            patch.object(
                traffic_module,
                "_build_vlan_to_port_map",
                AsyncMock(return_value=vlan_to_port or {}),
            ),
            patch.object(
                traffic_module,
                "async_generate_ods_url",
                AsyncMock(return_value="https://ods"),
            ),
        ):
            return await health_check._run(
                device,
                MagicMock(),
                {
                    "target_prefix": _PREFIX,
                    "expected_fib_weights": expected_fib_weights or {2: 1, 1: 1},
                    "tolerance_percent": 5,
                    **extra_params,
                },
            )


class UcmpTrafficZeroLinksTest(_TrafficCheckTestBase):
    async def test_passes_when_pruned_links_carry_no_traffic(self) -> None:
        result = await self._run_check(
            {**_FIB_TRAFFIC, "eth1/3/1": 1e6, "eth1/4/1": 0.0},
            zero_traffic_neighbors=["ssw004.s004.f01.qzd1"],
            max_zero_traffic_percent=1.0,
        )

        self.assertEqual(_STATUS.PASS, result.status)
        self.assertIn("eth1/3/1, eth1/4/1", result.message or "")

    async def test_fails_when_pruned_links_still_carry_traffic(self) -> None:
        result = await self._run_check(
            {**_FIB_TRAFFIC, "eth1/3/1": 1e9, "eth1/4/1": 1e9},
            zero_traffic_neighbors=["ssw004.s004.f01.qzd1"],
        )

        self.assertEqual(_STATUS.FAIL, result.status)
        self.assertIn("Traffic still flows to pruned neighbors", result.message or "")

    async def test_fails_without_lldp_links_to_the_neighbor(self) -> None:
        result = await self._run_check(
            dict(_FIB_TRAFFIC), zero_traffic_neighbors=["ssw009.s009.f01.qzd1"]
        )

        self.assertEqual(_STATUS.FAIL, result.status)
        self.assertIn("No LLDP links found", result.message or "")

    async def test_fails_on_missing_pruned_link_data(self) -> None:
        result = await self._run_check(
            {**_FIB_TRAFFIC, "eth1/3/1": 0.0},
            zero_traffic_neighbors=["ssw004.s004.f01.qzd1"],
        )

        self.assertEqual(_STATUS.FAIL, result.status)
        self.assertIn("No traffic data for eth1/4/1", result.message or "")

    async def test_low_traffic_fails_in_zero_traffic_mode(self) -> None:
        result = await self._run_check(
            {"eth1/1/1": 10.0, "eth1/2/1": 5.0},
            zero_traffic_neighbors=["ssw004.s004.f01.qzd1"],
        )

        self.assertEqual(_STATUS.FAIL, result.status)
        self.assertIn("below minimum threshold", result.message or "")

    async def test_low_traffic_skips_without_zero_traffic_neighbors(self) -> None:
        result = await self._run_check({"eth1/1/1": 10.0, "eth1/2/1": 5.0})

        self.assertEqual(_STATUS.SKIP, result.status)


# Stand-alone SSW: IXIA DC1 and DC2 peers share eth8/16/1 (interface fboss2001),
# DC3 peers are on eth9/16/1 (fboss2002).
_SSW_VLAN_TO_PORT = {2001: "eth8/16/1", 2002: "eth9/16/1"}


def _shared_port_nexthops(weights_by_vlan: dict[int, list[int]]) -> list[MagicMock]:
    return [
        _nexthop(f"fboss{vlan}", weight)
        for vlan, weights in weights_by_vlan.items()
        for weight in weights
    ]


class UcmpTrafficSharedPortTest(_TrafficCheckTestBase):
    async def test_aggregate_by_port_sums_nexthops_on_each_port(self) -> None:
        # DC1 pruned: DC2 (weight 5) on eth8, DC3 (weight 2) on eth9.
        result = await self._run_check(
            {"eth8/16/1": 7.1e9, "eth9/16/1": 2.9e9},
            nexthops=_shared_port_nexthops({2001: [5] * 4, 2002: [2] * 4}),
            vlan_to_port=_SSW_VLAN_TO_PORT,
            expected_fib_weights={5: 4, 2: 4},
            aggregate_by_port=True,
        )

        self.assertEqual(_STATUS.PASS, result.status, result.message)

    async def test_per_nexthop_comparison_fails_on_shared_ports(self) -> None:
        result = await self._run_check(
            {"eth8/16/1": 7.1e9, "eth9/16/1": 2.9e9},
            nexthops=_shared_port_nexthops({2001: [5] * 4, 2002: [2] * 4}),
            vlan_to_port=_SSW_VLAN_TO_PORT,
            expected_fib_weights={5: 4, 2: 4},
        )

        self.assertEqual(_STATUS.FAIL, result.status)

    async def test_aggregate_by_port_fails_on_wrong_split(self) -> None:
        result = await self._run_check(
            {"eth8/16/1": 5e9, "eth9/16/1": 5e9},
            nexthops=_shared_port_nexthops({2001: [5] * 4, 2002: [2] * 4}),
            vlan_to_port=_SSW_VLAN_TO_PORT,
            expected_fib_weights={5: 4, 2: 4},
            aggregate_by_port=True,
        )

        self.assertEqual(_STATUS.FAIL, result.status)

    async def _run_dc3_pruned(
        self, eth9_bps: float | None
    ) -> traffic_module.hc_types.HealthCheckResult:
        traffic: dict[str, float | None] = {"eth8/16/1": 1e10}
        if eth9_bps is not None:
            traffic["eth9/16/1"] = eth9_bps
        return await self._run_check(
            traffic,
            nexthops=_shared_port_nexthops({2001: [2] * 4 + [1] * 4}),
            vlan_to_port=_SSW_VLAN_TO_PORT,
            expected_fib_weights={2: 4, 1: 4},
            aggregate_by_port=True,
            zero_traffic_interfaces=["eth9/16/1"],
        )

    async def test_zero_traffic_interfaces_pass_without_lldp(self) -> None:
        result = await self._run_dc3_pruned(1e6)

        self.assertEqual(_STATUS.PASS, result.status, result.message)
        self.assertIn("eth9/16/1", result.message or "")

    async def test_zero_traffic_interfaces_fail_on_traffic(self) -> None:
        result = await self._run_dc3_pruned(1e9)

        self.assertEqual(_STATUS.FAIL, result.status)
        self.assertIn("Traffic still flows to pruned neighbors", result.message or "")

    async def test_zero_traffic_interfaces_fail_on_missing_data(self) -> None:
        result = await self._run_dc3_pruned(None)

        self.assertEqual(_STATUS.FAIL, result.status)
        self.assertIn("No traffic data for eth9/16/1", result.message or "")


class ExpectedShareByPortTest(unittest.TestCase):
    def test_sums_shares_of_nexthops_on_one_port(self) -> None:
        nexthops = [
            {"physical_interface": "eth8/16/1", "weight": 2},
            {"physical_interface": "eth8/16/1", "weight": 1},
            {"physical_interface": "eth9/16/1", "weight": 1},
        ]

        self.assertEqual(
            {"eth8/16/1": 75.0, "eth9/16/1": 25.0},
            traffic_module._expected_share_by_port(nexthops),
        )

    def test_zero_total_weight_returns_no_shares(self) -> None:
        nexthops = [
            {"physical_interface": "eth8/16/1", "weight": 0},
            {"physical_interface": "eth9/16/1", "weight": 0},
        ]

        self.assertEqual({}, traffic_module._expected_share_by_port(nexthops))
        self.assertEqual({}, traffic_module._expected_share_by_port([]))
