# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

from __future__ import annotations

from unittest.mock import MagicMock

from later.unittest import TestCase
from taac.constants import TestDevice
from taac.health_checks.constants import Snapshot
from taac.health_checks.snapshot_health_checks.bgp_peers_health_check import (
    BgpPeerData,
    BgpPeersHealthCheck,
    BgpSummaryData,
)
from taac.utils.oss_taac_lib_utils import ConsoleFileLogger
from pyre_extensions import none_throws
from taac.health_check.health_check import types as hc_types
from taac.test_as_a_config.types import SwitchAttributes


def _summary(peers: dict[str, tuple[int, int]]) -> BgpSummaryData:
    peer_data = {
        peer: BgpPeerData(prefixes_sent=sent, prefixes_received=received)
        for peer, (sent, received) in peers.items()
    }
    return BgpSummaryData(
        total_paths_received=sum(data.prefixes_received for data in peer_data.values()),
        total_paths_sent=sum(data.prefixes_sent for data in peer_data.values()),
        peer_data=peer_data,
    )


class BgpPeersSnapshotCompareTest(TestCase):
    async def _compare(
        self, pre: dict[str, tuple[int, int]], post: dict[str, tuple[int, int]]
    ) -> hc_types.HealthCheckResult:
        device = TestDevice(name="switch.example", attributes=SwitchAttributes())
        check = BgpPeersHealthCheck(
            obj=device,
            input=hc_types.BaseHealthCheckIn(),
            pre_snapshot_checkpoint_id="pre",
            post_snapshot_checkpoint_id="post",
            check_params={},
            logger=MagicMock(spec=ConsoleFileLogger),
        )
        return await check.compare_snapshots(
            obj=device,
            input=hc_types.BaseHealthCheckIn(),
            check_params={},
            pre_snapshot=Snapshot(data=_summary(pre), timestamp=1),
            post_snapshot=Snapshot(data=_summary(post), timestamp=2),
        )

    async def test_paths_and_peers_arriving_after_pre_pass(self) -> None:
        result = await self._compare(
            {"2401::1": (2, 24), "2401::3": (2, 24)},
            {"2401::1": (2, 26), "2401::3": (2, 26), "2401::5": (2, 26)},
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS)
        self.assertIn("Pre: 48 received", none_throws(result.message))
        self.assertIn("Post: 78 received", none_throws(result.message))

    async def test_lost_peer_fails(self) -> None:
        result = await self._compare(
            {"2401::1": (2, 26), "2401::3": (2, 26)}, {"2401::1": (2, 26)}
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn(
            "Peer 2401::3: Established in pre-snapshot, not in post",
            none_throws(result.message),
        )

    async def test_dropped_counts_fail(self) -> None:
        result = await self._compare({"2401::1": (2, 26)}, {"2401::1": (1, 24)})
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn("Prefixes sent dropped from 2 to 1", none_throws(result.message))
        self.assertIn(
            "Prefixes received dropped from 26 to 24", none_throws(result.message)
        )
