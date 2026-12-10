# Copyright (c) Meta Platforms, Inc. and affiliates.

"""Exercise the existing TAAC BGP session snapshot check with a local peer fixture.

Only the driver reads are simulated. No physical ports or devices are touched.
"""

import argparse
import asyncio
import json
import time
from dataclasses import dataclass
from unittest.mock import MagicMock

from neteng.fboss.bgp_thrift.types import TBgpPeer, TBgpPeerState, TBgpSession
from neteng.netcastle.logger import ConsoleFileLogger
from taac.constants import TestDevice
from taac.health_checks.constants import Snapshot
from taac.health_checks.healthcheck_definitions import (
    create_bgp_session_snapshot_check,
)
from taac.health_checks.snapshot_health_checks.bgp_session_health_check import (
    BgpSessionHealthCheck,
    RuntimeBgpSnapshot,
)
from taac.health_check.health_check import types as hc_types


@dataclass(frozen=True)
class _Scenario:
    name: str
    port_up_before: bool
    port_up_after: bool
    expected: hc_types.HealthCheckStatus


class _FixtureBgpDriver:
    def __init__(self) -> None:
        self.port_up = True

    async def async_get_bgp_sessions(self) -> list[TBgpSession]:
        return [
            TBgpSession(
                my_addr="192.0.2.1",
                peer_addr=f"192.0.2.{peer}",
                peer=TBgpPeer(
                    peer_state=(
                        TBgpPeerState.ESTABLISHED
                        if peer != 5 or self.port_up
                        else TBgpPeerState.IDLE
                    )
                ),
            )
            for peer in range(2, 6)
        ]


def _peer_addresses(snapshot: Snapshot) -> list[str]:
    data = snapshot.data
    peers = data.established if isinstance(data, RuntimeBgpSnapshot) else data
    return sorted(f"{peer.my_addr} -> {peer.peer_addr}" for peer in peers)


async def _verify(scenario: _Scenario, *, runtime_baseline: bool) -> dict[str, object]:
    if runtime_baseline:
        definition = create_bgp_session_snapshot_check(
            runtime_baseline=True,
            stable_window_sec=0.05,
            poll_interval_sec=0.025,
            baseline_timeout_sec=1,
            recovery_timeout_sec=1,
        )
    else:
        definition = create_bgp_session_snapshot_check(
            skip_flap_check=True, skip_uptime_check=True
        )
    assert definition.check_params is not None
    assert definition.check_params.json_params is not None
    check_params = json.loads(definition.check_params.json_params)
    device = MagicMock(spec=TestDevice)
    device.name = "bgp-snapshot-fixture"
    check_input = hc_types.BaseHealthCheckIn()
    check = BgpSessionHealthCheck(
        obj=device,
        input=check_input,
        pre_snapshot_checkpoint_id="pre",
        post_snapshot_checkpoint_id="post",
        check_params=check_params,
        logger=MagicMock(spec=ConsoleFileLogger),
    )
    driver = _FixtureBgpDriver()
    check.driver = MagicMock(
        spec=_FixtureBgpDriver,
        async_get_bgp_sessions=driver.async_get_bgp_sessions,
    )

    driver.port_up = scenario.port_up_before
    before = await check.capture_pre_snapshot(
        device, check_input, check_params, int(time.time())
    )
    check._pre_snapshot = before
    driver.port_up = scenario.port_up_after
    if not runtime_baseline:
        await asyncio.sleep(1)
    after = await check.capture_post_snapshot(
        device, check_input, check_params, int(time.time())
    )
    result = await check.compare_snapshots(
        device, check_input, check_params, before, after
    )

    return {
        "scenario": scenario.name,
        "pre_timestamp_epoch_s": before.timestamp,
        "post_timestamp_epoch_s": after.timestamp,
        "pre_established": _peer_addresses(before),
        "post_established": _peer_addresses(after),
        "expected": scenario.expected.name,
        "actual": result.status.name,
        "message": result.message,
        "matched_expected": result.status == scenario.expected,
    }


async def _run(*, runtime_baseline: bool) -> int:
    status = hc_types.HealthCheckStatus
    scenarios = (
        _Scenario("unchanged", True, True, status.PASS),
        _Scenario("baseline_peer_goes_down", True, False, status.FAIL),
        _Scenario("initially_idle_peer_comes_up", False, True, status.PASS),
    )
    results = [
        await _verify(scenario, runtime_baseline=runtime_baseline)
        for scenario in scenarios
    ]
    print(json.dumps({"fixture": True, "results": results}, indent=2))
    return 0 if all(result["matched_expected"] for result in results) else 1


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--runtime", action="store_true", help="Exercise Thrift's runtime baseline mode"
    )
    args = parser.parse_args()
    raise SystemExit(asyncio.run(_run(runtime_baseline=args.runtime)))
