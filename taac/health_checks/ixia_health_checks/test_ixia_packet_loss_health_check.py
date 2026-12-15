# Copyright (c) Meta Platforms, Inc. and affiliates.

# pyre-unsafe
"""Unit tests for IxiaPacketLossHealthCheck.

Tests the synchronous verify_packet_loss_threshold() method (pure logic)
and the async _run() method (with mocked IXIA client).
"""

import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from neteng.netcastle.logger import ConsoleFileLogger
from taac.health_checks.ixia_health_checks.ixia_packet_loss_health_check import (
    IxiaPacketLossHealthCheck,
)
from taac.health_check.health_check import types as hc_types


def _make_stat(identifier, duration=0, frame_delta=0, percentage=0.0):
    return {
        "identifier": identifier,
        "packet_loss_duration": duration,
        "frame_delta": frame_delta,
        "packet_loss_percentage": percentage,
    }


class TestVerifyPacketLossThreshold(unittest.TestCase):
    """Tests for the synchronous verify_packet_loss_threshold method."""

    def setUp(self):
        self.logger = MagicMock(spec=ConsoleFileLogger)
        self.health_check = IxiaPacketLossHealthCheck(logger=self.logger)

    def test_no_loss_within_threshold_passes(self):
        """Zero packet loss with threshold=0 should produce no violations."""
        stats = [_make_stat("TRAFFIC_A", duration=0)]
        threshold = hc_types.PacketLossThreshold(
            names=["TRAFFIC_A"],
            str_value="0",
            metric=hc_types.PacketLossMetric.DURATION,
        )
        violations = self.health_check.verify_packet_loss_threshold(stats, threshold)
        self.assertEqual(len(violations), 0)

    def test_loss_exceeding_threshold_fails(self):
        """Packet loss above threshold should produce a violation."""
        stats = [_make_stat("TRAFFIC_A", duration=5.0)]
        threshold = hc_types.PacketLossThreshold(
            names=["TRAFFIC_A"],
            str_value="0",
            metric=hc_types.PacketLossMetric.DURATION,
        )
        violations = self.health_check.verify_packet_loss_threshold(stats, threshold)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].name, "TRAFFIC_A")

    def test_expect_packet_loss_no_loss_is_violation(self):
        """When expect_packet_loss=True, zero loss is a violation."""
        stats = [_make_stat("ROGUE_TRAFFIC", duration=0)]
        threshold = hc_types.PacketLossThreshold(
            names=["ROGUE_TRAFFIC"],
            expect_packet_loss=True,
        )
        violations = self.health_check.verify_packet_loss_threshold(stats, threshold)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].name, "ROGUE_TRAFFIC")

    def test_expect_packet_loss_with_loss_passes(self):
        """When expect_packet_loss=True, non-zero loss should pass."""
        stats = [_make_stat("ROGUE_TRAFFIC", duration=10.0)]
        threshold = hc_types.PacketLossThreshold(
            names=["ROGUE_TRAFFIC"],
            expect_packet_loss=True,
        )
        violations = self.health_check.verify_packet_loss_threshold(stats, threshold)
        self.assertEqual(len(violations), 0)

    def test_unmatched_identifier_ignored(self):
        """Stats for identifiers not in threshold.names should be skipped."""
        stats = [_make_stat("TRAFFIC_B", duration=100.0)]
        threshold = hc_types.PacketLossThreshold(
            names=["TRAFFIC_A"],
            str_value="0",
        )
        violations = self.health_check.verify_packet_loss_threshold(stats, threshold)
        self.assertEqual(len(violations), 0)

    def test_no_names_matches_all(self):
        """When threshold.names is empty, all identifiers should be checked."""
        stats = [
            _make_stat("TRAFFIC_A", duration=5.0),
            _make_stat("TRAFFIC_B", duration=0),
        ]
        threshold = hc_types.PacketLossThreshold(
            str_value="0",
            metric=hc_types.PacketLossMetric.DURATION,
        )
        violations = self.health_check.verify_packet_loss_threshold(stats, threshold)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].name, "TRAFFIC_A")

    def test_missing_metric_key_is_violation(self):
        """A requested metric missing from IXIA stats must fail closed."""
        stats = [
            {"identifier": "TRAFFIC_A"},
        ]
        threshold = hc_types.PacketLossThreshold(
            names=["TRAFFIC_A"],
            str_value="0",
            metric=hc_types.PacketLossMetric.DURATION,
        )
        violations = self.health_check.verify_packet_loss_threshold(stats, threshold)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].name, "TRAFFIC_A")
        self.logger.error.assert_called()

    def test_percentage_metric(self):
        """Test using PERCENTAGE metric instead of DURATION."""
        stats = [_make_stat("TRAFFIC_A", percentage=2.5)]
        threshold = hc_types.PacketLossThreshold(
            names=["TRAFFIC_A"],
            str_value="1",
            metric=hc_types.PacketLossMetric.PERCENTAGE,
        )
        violations = self.health_check.verify_packet_loss_threshold(stats, threshold)
        self.assertEqual(len(violations), 1)

    def test_multiple_thresholds_multiple_stats(self):
        """Test with multiple traffic items, some passing and some failing."""
        stats = [
            _make_stat("GOOD", duration=0),
            _make_stat("BAD", duration=10.0),
        ]
        threshold = hc_types.PacketLossThreshold(
            names=["GOOD", "BAD"],
            str_value="0",
            metric=hc_types.PacketLossMetric.DURATION,
        )
        violations = self.health_check.verify_packet_loss_threshold(stats, threshold)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].name, "BAD")


class TestIxiaPacketLossRun(unittest.IsolatedAsyncioTestCase):
    """Tests for the async _run() method with mocked IXIA."""

    def setUp(self):
        self.logger = MagicMock(spec=ConsoleFileLogger)
        self.health_check = IxiaPacketLossHealthCheck(logger=self.logger)
        self.mock_ixia = MagicMock()

    async def test_no_traffic_items_returns_skip(self):
        """_run should return SKIP when no traffic items exist."""
        self.mock_ixia.has_traffic_items.return_value = False
        input_data = hc_types.IxiaPacketLossHealthCheckIn(
            thresholds=[hc_types.PacketLossThreshold(str_value="0")],
        )
        result = await self.health_check._run(self.mock_ixia, input_data, {})
        self.assertEqual(result.status, hc_types.HealthCheckStatus.SKIP)
        self.assertIn("No traffic items", result.message)

    async def test_tracking_not_enabled_returns_skip(self):
        """_run should return SKIP when traffic tracking is not enabled."""
        self.mock_ixia.has_traffic_items.return_value = True
        mock_item = MagicMock()
        mock_item.Enabled = True
        mock_tracking = MagicMock()
        mock_tracking.find.return_value.TrackBy = []
        mock_item.Tracking = mock_tracking
        self.mock_ixia.get_traffic_items.return_value = [mock_item]

        input_data = hc_types.IxiaPacketLossHealthCheckIn(
            thresholds=[hc_types.PacketLossThreshold(str_value="0")],
        )
        result = await self.health_check._run(self.mock_ixia, input_data, {})
        self.assertEqual(result.status, hc_types.HealthCheckStatus.SKIP)

    @patch(
        "neteng.test_infra.dne.taac.health_checks.ixia_health_checks"
        ".ixia_packet_loss_health_check.async_everpaste_str",
        new_callable=AsyncMock,
        return_value="https://everpaste.test",
    )
    async def test_all_pass_returns_pass(self, mock_everpaste):
        """_run should return PASS when all traffic items are within threshold."""
        self.mock_ixia.has_traffic_items.return_value = True
        self.mock_ixia.get_traffic_start_time.return_value = 0
        self.mock_ixia.get_latest_stats.return_value = [
            _make_stat("TRAFFIC_A", duration=0),
        ]
        mock_item = MagicMock()
        mock_item.Enabled = True
        mock_tracking = MagicMock()
        mock_tracking.find.return_value.TrackBy = ["trackingenabled0"]
        mock_item.Tracking = mock_tracking
        self.mock_ixia.get_traffic_items.return_value = [mock_item]

        input_data = hc_types.IxiaPacketLossHealthCheckIn(
            thresholds=[
                hc_types.PacketLossThreshold(
                    names=["TRAFFIC_A"],
                    str_value="0",
                    metric=hc_types.PacketLossMetric.DURATION,
                )
            ],
            sleep_time=0,
        )
        result = await self.health_check._run(self.mock_ixia, input_data, {})
        self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS)

    @patch(
        "neteng.test_infra.dne.taac.health_checks.ixia_health_checks"
        ".ixia_packet_loss_health_check.async_everpaste_str",
        new_callable=AsyncMock,
        return_value="https://everpaste.test",
    )
    async def test_missing_named_traffic_item_fails(self, mock_everpaste):
        self.mock_ixia.has_traffic_items.return_value = True
        self.mock_ixia.get_traffic_start_time.return_value = 0
        self.mock_ixia.get_latest_stats.return_value = [
            _make_stat("OTHER_TRAFFIC", duration=0),
        ]
        mock_item = MagicMock()
        mock_item.Enabled = True
        mock_tracking = MagicMock()
        mock_tracking.find.return_value.TrackBy = ["trackingenabled0"]
        mock_item.Tracking = mock_tracking
        self.mock_ixia.get_traffic_items.return_value = [mock_item]

        input_data = hc_types.IxiaPacketLossHealthCheckIn(
            thresholds=[
                hc_types.PacketLossThreshold(
                    names=["EXPECTED_TRAFFIC"],
                    str_value="0",
                    metric=hc_types.PacketLossMetric.PERCENTAGE,
                )
            ],
            sleep_time=0,
        )

        result = await self.health_check._run(self.mock_ixia, input_data, {})

        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn("EXPECTED_TRAFFIC", result.message)
        self.assertIn("missing from IXIA statistics", result.message)

    @patch(
        "neteng.test_infra.dne.taac.health_checks.ixia_health_checks"
        ".ixia_packet_loss_health_check.async_everpaste_str",
        new_callable=AsyncMock,
        return_value="https://everpaste.test",
    )
    async def test_failure_reports_all_observed_loss_metrics(self, mock_everpaste):
        self.mock_ixia.has_traffic_items.return_value = True
        self.mock_ixia.get_traffic_start_time.return_value = 0
        self.mock_ixia.get_latest_stats.return_value = [
            _make_stat(
                "TRAFFIC_A",
                duration=125.0,
                frame_delta=42,
                percentage=0.5,
            ),
        ]
        mock_item = MagicMock()
        mock_item.Enabled = True
        mock_tracking = MagicMock()
        mock_tracking.find.return_value.TrackBy = ["trackingenabled0"]
        mock_item.Tracking = mock_tracking
        self.mock_ixia.get_traffic_items.return_value = [mock_item]

        result = await self.health_check._run(
            self.mock_ixia,
            hc_types.IxiaPacketLossHealthCheckIn(
                thresholds=[
                    hc_types.PacketLossThreshold(
                        names=["TRAFFIC_A"],
                        str_value="0",
                        metric=hc_types.PacketLossMetric.FRAME_DELTA,
                    )
                ],
                sleep_time=0,
            ),
            {},
        )

        self.assertEqual(hc_types.HealthCheckStatus.FAIL, result.status)
        self.assertIn("duration=125.0ms", result.message)
        self.assertIn("loss=0.5%", result.message)
        self.assertIn("frame_delta=42", result.message)
        details = mock_everpaste.await_args.args[0]
        self.assertIn("Observed IXIA packet-loss statistics", details)
        self.assertIn("TRAFFIC_A", details)

    @patch(
        "neteng.test_infra.dne.taac.health_checks.ixia_health_checks"
        ".ixia_packet_loss_health_check.async_everpaste_str",
        new_callable=AsyncMock,
        return_value="https://everpaste.test",
    )
    async def test_failure_falls_back_for_unmatched_stat_identifier(
        self,
        mock_everpaste,
    ) -> None:
        result = await self.health_check._failure_result(
            [{"name": "UNMATCHED", "str_value": "42"}],
            [],
            [_make_stat("TRAFFIC_A", frame_delta=42)],
        )

        self.assertEqual(hc_types.HealthCheckStatus.FAIL, result.status)
        self.assertIn("UNMATCHED: observed=42", result.message)
        self.assertNotIn("duration=?ms", result.message)
        self.logger.warning.assert_called_once()
        mock_everpaste.assert_awaited_once()

    @patch(
        "neteng.test_infra.dne.taac.health_checks.ixia_health_checks"
        ".ixia_packet_loss_health_check.async_everpaste_str",
        new_callable=AsyncMock,
        return_value="https://everpaste.test",
    )
    async def test_failure_reports_every_duplicate_identifier_row(
        self,
        mock_everpaste,
    ) -> None:
        result = await self.health_check._failure_result(
            [{"name": "TRAFFIC_A", "str_value": "0.5"}],
            [],
            [
                _make_stat("TRAFFIC_A", duration=10, frame_delta=20),
                _make_stat("TRAFFIC_A", duration=30, frame_delta=40),
            ],
        )

        self.assertEqual(hc_types.HealthCheckStatus.FAIL, result.status)
        self.assertIn("duration=10ms", result.message)
        self.assertIn("frame_delta=20", result.message)
        self.assertIn("duration=30ms", result.message)
        self.assertIn("frame_delta=40", result.message)
        mock_everpaste.assert_awaited_once()

    @patch(
        "neteng.test_infra.dne.taac.health_checks.ixia_health_checks"
        ".ixia_packet_loss_health_check.async_everpaste_str",
        new_callable=AsyncMock,
        return_value="https://everpaste.test",
    )
    async def test_empty_stats_fail_for_unnamed_threshold(self, mock_everpaste):
        self.mock_ixia.has_traffic_items.return_value = True
        self.mock_ixia.get_traffic_start_time.return_value = 0
        self.mock_ixia.get_latest_stats.return_value = []
        mock_item = MagicMock()
        mock_item.Enabled = True
        mock_tracking = MagicMock()
        mock_tracking.find.return_value.TrackBy = ["trackingenabled0"]
        mock_item.Tracking = mock_tracking
        self.mock_ixia.get_traffic_items.return_value = [mock_item]
        input_data = hc_types.IxiaPacketLossHealthCheckIn(
            thresholds=[
                hc_types.PacketLossThreshold(
                    str_value="0",
                    metric=hc_types.PacketLossMetric.PERCENTAGE,
                )
            ],
            sleep_time=0,
        )

        result = await self.health_check._run(self.mock_ixia, input_data, {})

        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn("<all traffic items>", result.message)

    @patch(
        "neteng.test_infra.dne.taac.health_checks.ixia_health_checks"
        ".ixia_packet_loss_health_check.async_everpaste_str",
        new_callable=AsyncMock,
        return_value="https://everpaste.test",
    )
    async def test_skipped_missing_named_traffic_item_is_ignored(self, mock_everpaste):
        self.mock_ixia.has_traffic_items.return_value = True
        self.mock_ixia.get_traffic_start_time.return_value = 0
        self.mock_ixia.get_latest_stats.return_value = [
            _make_stat("OTHER_TRAFFIC", duration=0),
        ]
        mock_item = MagicMock()
        mock_item.Enabled = True
        mock_tracking = MagicMock()
        mock_tracking.find.return_value.TrackBy = ["trackingenabled0"]
        mock_item.Tracking = mock_tracking
        self.mock_ixia.get_traffic_items.return_value = [mock_item]
        input_data = hc_types.IxiaPacketLossHealthCheckIn(
            thresholds=[
                hc_types.PacketLossThreshold(
                    names=["EXPECTED_TRAFFIC"],
                    str_value="0",
                    metric=hc_types.PacketLossMetric.PERCENTAGE,
                )
            ],
            sleep_time=0,
        )

        result = await self.health_check._run(
            self.mock_ixia,
            input_data,
            {"skip_traffic_items": ["EXPECTED_TRAFFIC"]},
        )

        self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS)
        mock_everpaste.assert_not_awaited()

    @patch(
        "neteng.test_infra.dne.taac.health_checks.ixia_health_checks"
        ".ixia_packet_loss_health_check.async_everpaste_str",
        new_callable=AsyncMock,
        return_value="https://everpaste.test",
    )
    async def test_positive_tx_frames_opt_in(self, mock_everpaste):
        self.mock_ixia.has_traffic_items.return_value = True
        self.mock_ixia.get_traffic_items.return_value = ["A", "B"]
        self.mock_ixia.get_traffic_start_time.return_value = 0
        input_data = hc_types.IxiaPacketLossHealthCheckIn(
            thresholds=[hc_types.PacketLossThreshold(names=["A", "B"], str_value="0")],
            sleep_time=0,
        )
        for tx_frames in [
            None,
            0,
            -1,
            "",
            "123",
            "bad",
            True,
            float("nan"),
            float("inf"),
            float("-inf"),
        ]:
            with self.subTest(tx_frames=tx_frames):
                stats = [_make_stat("A"), _make_stat("B")]
                stats[0]["tx_frames"] = 100
                if tx_frames is not None:
                    stats[1]["tx_frames"] = tx_frames
                self.mock_ixia.get_latest_stats.return_value = stats
                result = await self.health_check._run(
                    self.mock_ixia, input_data, {"require_positive_tx_frames": True}
                )
                self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
                self.assertIn("B:", result.message)
                self.assertIn("tx_frames", result.message)
        self.assertEqual(
            self.mock_ixia.get_latest_stats.call_args.kwargs.keys(), {"since_time"}
        )
        self.mock_ixia.clear_traffic_stats.assert_called()

    @patch(
        "neteng.test_infra.dne.taac.health_checks.ixia_health_checks"
        ".ixia_packet_loss_health_check.async_everpaste_str",
        new_callable=AsyncMock,
        return_value="https://everpaste.test",
    )
    async def test_tx_gate_scope_and_default_compatibility(self, mock_everpaste):
        self.mock_ixia.has_traffic_items.return_value = True
        self.mock_ixia.get_traffic_items.return_value = ["A", "B", "OTHER"]
        self.mock_ixia.get_traffic_start_time.return_value = 0
        stats = [_make_stat("A"), _make_stat("B"), _make_stat("OTHER")]
        stats[0]["tx_frames"] = 100
        self.mock_ixia.get_latest_stats.return_value = stats
        for names, params in [
            (["A", "B"], {}),
            (["A", "B"], {"require_positive_tx_frames": False}),
            (["A"], {"require_positive_tx_frames": True}),
            ([], {"require_positive_tx_frames": True}),
            (
                ["A", "B"],
                {"require_positive_tx_frames": True, "skip_traffic_items": ["B"]},
            ),
        ]:
            with self.subTest(names=names, params=params):
                result = await self.health_check._run(
                    self.mock_ixia,
                    hc_types.IxiaPacketLossHealthCheckIn(
                        thresholds=[
                            hc_types.PacketLossThreshold(names=names, str_value="0")
                        ],
                        sleep_time=0,
                    ),
                    params,
                )
                self.assertEqual(result.status, hc_types.HealthCheckStatus.PASS)
        mock_everpaste.assert_not_awaited()

    @patch(
        "neteng.test_infra.dne.taac.health_checks.ixia_health_checks"
        ".ixia_packet_loss_health_check.async_everpaste_str",
        new_callable=AsyncMock,
        return_value="https://everpaste.test",
    )
    async def test_tx_gate_checks_every_row_and_named_item(self, mock_everpaste):
        self.mock_ixia.has_traffic_items.return_value = True
        self.mock_ixia.get_traffic_items.return_value = ["A", "B"]
        self.mock_ixia.get_traffic_start_time.return_value = 0
        input_data = hc_types.IxiaPacketLossHealthCheckIn(
            thresholds=[hc_types.PacketLossThreshold(names=["A", "B"], str_value="0")],
            sleep_time=0,
        )
        for counts, expected_status, expected_message in [
            ([("A", 1), ("B", 2)], hc_types.HealthCheckStatus.PASS, None),
            ([("A", 1)], hc_types.HealthCheckStatus.FAIL, "missing=B"),
            (
                [("A", 1), ("B", 2), ("B", 0)],
                hc_types.HealthCheckStatus.FAIL,
                "tx_frames=0",
            ),
            ([], hc_types.HealthCheckStatus.FAIL, "missing=A"),
        ]:
            with self.subTest(counts=counts):
                self.mock_ixia.get_latest_stats.return_value = [
                    {**_make_stat(name), "tx_frames": count} for name, count in counts
                ]
                result = await self.health_check._run(
                    self.mock_ixia, input_data, {"require_positive_tx_frames": True}
                )
                self.assertEqual(result.status, expected_status)
                if expected_message:
                    self.assertIn(expected_message, result.message)

    @patch(
        "neteng.test_infra.dne.taac.health_checks.ixia_health_checks"
        ".ixia_packet_loss_health_check.async_everpaste_str",
        new_callable=AsyncMock,
        return_value="https://everpaste.test",
    )
    async def test_named_tx_gate_requires_finite_positive_expected_frame_loss(
        self, mock_everpaste
    ):
        self.mock_ixia.has_traffic_items.return_value = True
        self.mock_ixia.get_traffic_items.return_value = ["A"]
        self.mock_ixia.get_traffic_start_time.return_value = 0
        input_data = hc_types.IxiaPacketLossHealthCheckIn(
            thresholds=[
                hc_types.PacketLossThreshold(
                    names=["A"],
                    str_value="0",
                    metric=hc_types.PacketLossMetric.FRAME_DELTA,
                    expect_packet_loss=True,
                )
            ],
            sleep_time=0,
        )
        for delta in (0, -1, float("nan"), float("inf"), 1):
            with self.subTest(delta=delta):
                self.mock_ixia.get_latest_stats.return_value = [
                    {**_make_stat("A"), "tx_frames": 100, "frame_delta": delta}
                ]
                strict = await self.health_check._run(
                    self.mock_ixia, input_data, {"require_positive_tx_frames": True}
                )
                legacy = await self.health_check._run(self.mock_ixia, input_data, {})
                self.assertEqual(
                    strict.status,
                    hc_types.HealthCheckStatus.PASS
                    if delta == 1
                    else hc_types.HealthCheckStatus.FAIL,
                )
                self.assertEqual(
                    legacy.status,
                    hc_types.HealthCheckStatus.FAIL
                    if delta == 0
                    else hc_types.HealthCheckStatus.PASS,
                )

    def test_duplicate_thresholds_keep_positive_frame_delta_evidence(self) -> None:
        drop = hc_types.PacketLossThreshold(
            names=["A"],
            str_value="0",
            metric=hc_types.PacketLossMetric.FRAME_DELTA,
            expect_packet_loss=True,
        )
        percent = hc_types.PacketLossThreshold(
            names=["A"], str_value="0", metric=hc_types.PacketLossMetric.PERCENTAGE
        )
        for thresholds in ([drop, percent], [percent, drop]):
            with self.subTest(thresholds=thresholds):
                violations = self.health_check.verify_named_tx_evidence(
                    [{**_make_stat("A"), "tx_frames": 100, "frame_delta": -1}],
                    thresholds,
                    set(),
                )
                (violation,) = violations
                self.assertEqual(violation.name, "A")
                self.assertEqual(violation.threshold, drop)
                self.assertIn("frame_delta=-1", violation.str_value)

    async def test_tx_gate_fails_instead_of_skipping_unavailable_evidence(self):
        input_data = hc_types.IxiaPacketLossHealthCheckIn(
            thresholds=[hc_types.PacketLossThreshold(names=["A"], str_value="0")],
            sleep_time=0,
        )
        self.mock_ixia.get_traffic_items.return_value = []
        for has_items in [False, True]:
            with self.subTest(has_items=has_items):
                self.mock_ixia.has_traffic_items.return_value = has_items
                result = await self.health_check._run(
                    self.mock_ixia, input_data, {"require_positive_tx_frames": True}
                )
                self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
                skipped = await self.health_check._run(
                    self.mock_ixia,
                    input_data,
                    {"require_positive_tx_frames": True, "skip_traffic_items": ["A"]},
                )
                self.assertEqual(skipped.status, hc_types.HealthCheckStatus.SKIP)
        self.mock_ixia.get_latest_stats.assert_not_called()

    @patch(
        "neteng.test_infra.dne.taac.health_checks.ixia_health_checks"
        ".ixia_packet_loss_health_check.asyncio.sleep",
        new_callable=AsyncMock,
    )
    async def test_retries_transient_snapshot_contention(self, mock_sleep):
        expected = [_make_stat("TRAFFIC_A", duration=0)]
        self.mock_ixia.get_latest_stats.side_effect = [
            RuntimeError("Snapshot DefaultSnapshotSettings already in progress"),
            expected,
        ]

        result = await self.health_check._get_latest_stats(self.mock_ixia, 123.0)

        self.assertEqual(result, expected)
        self.assertEqual(self.mock_ixia.get_latest_stats.call_count, 2)
        mock_sleep.assert_awaited_once_with(5)

    @patch(
        "neteng.test_infra.dne.taac.health_checks.ixia_health_checks"
        ".ixia_packet_loss_health_check.asyncio.sleep",
        new_callable=AsyncMock,
    )
    async def test_does_not_retry_other_statistics_errors(self, mock_sleep):
        self.mock_ixia.get_latest_stats.side_effect = RuntimeError("other error")

        with self.assertRaisesRegex(RuntimeError, "other error"):
            await self.health_check._get_latest_stats(self.mock_ixia, 123.0)

        self.mock_ixia.get_latest_stats.assert_called_once_with(since_time=123.0)
        mock_sleep.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
