# Copyright (c) Meta Platforms, Inc. and affiliates.

from __future__ import annotations

import unittest
from unittest.mock import MagicMock

from taac.constants import TestTopology
from taac.health_checks.constants import Snapshot
from taac.health_checks.snapshot_health_checks.buffer_utilization_health_check import (
    BufferUtilizationHealthCheck,
)
from taac.utils.oss_taac_lib_utils import ConsoleFileLogger
from taac.health_check.health_check import types as hc_types


_HOST: str = "switch.example"
_PORT_A: str = "eth1/1/1"
_PORT_B: str = "eth1/2/1"
_RDMA: str = "queue2.rdma"
_MONITORING: str = "queue6.monitoring"
_BE: str = "queue0.be"


def _threshold(*interfaces: str) -> hc_types.BufferUtilizationThreshold:
    return hc_types.BufferUtilizationThreshold(
        hostname=_HOST,
        interfaces=list(interfaces),
        active_queue_desc_list=[_RDMA, _MONITORING],
        active_queue_max_bytes=1000,
        other_queue_max_bytes=1000,
    )


class BufferUtilizationHealthCheckTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.logger = MagicMock(spec=ConsoleFileLogger)

    async def _compare(
        self,
        thresholds: list[hc_types.BufferUtilizationThreshold],
        watermarks: dict[str, dict[str, int]],
        **check_params: object,
    ) -> hc_types.HealthCheckResult:
        obj = MagicMock(spec=TestTopology)
        input_ = hc_types.BufferUtilizationHealthCheckIn(thresholds=thresholds)
        counters = {
            f"buffer_watermark_ucast.{interface}.{label}.p100.60": value
            for interface, queues in watermarks.items()
            for label, value in queues.items()
        }
        check = BufferUtilizationHealthCheck(
            obj=obj,
            input=input_,
            pre_snapshot_checkpoint_id="pre",
            post_snapshot_checkpoint_id="post",
            check_params=check_params,
            logger=self.logger,
        )
        return await check.compare_snapshots(
            obj=obj,
            input=input_,
            check_params=check_params,
            pre_snapshot=Snapshot(timestamp=1),
            post_snapshot=Snapshot(data={_HOST: counters}, timestamp=2),
        )

    async def test_watermark_logging_is_opt_in_and_does_not_change_verdict(
        self,
    ) -> None:
        thresholds = [_threshold(_PORT_A, _PORT_B)]
        watermarks = {
            _PORT_A: {_RDMA: 0, _MONITORING: 10, _BE: 1},
            _PORT_B: {_RDMA: 900, _MONITORING: 20, _BE: 2},
        }
        default = await self._compare(thresholds, watermarks)
        self.assertEqual(default.status, hc_types.HealthCheckStatus.PASS)
        self.assertEqual(self.logger.mock_calls, [])

        logged = await self._compare(thresholds, watermarks, log_watermarks=True)
        self.assertEqual(logged, default)
        self.assertCountEqual(
            [call.args[0] for call in self.logger.info.call_args_list],
            [
                f"Buffer watermark p100.60 on {_HOST}:{interface} ({label}): {value} bytes"
                for interface, queues in watermarks.items()
                for label, value in queues.items()
            ],
        )

    async def test_missing_named_queue_fails_closed_and_logs_observed_values(
        self,
    ) -> None:
        result = await self._compare(
            [_threshold(_PORT_A, _PORT_B)],
            {
                _PORT_A: {_RDMA: 100, _MONITORING: 100},
                _PORT_B: {_RDMA: 100, _BE: 5},
            },
            log_watermarks=True,
        )
        self.assertEqual(result.status, hc_types.HealthCheckStatus.FAIL)
        self.assertIn(f"requested queue(s) {_MONITORING}", result.message or "")
        self.logger.info.assert_any_call(
            f"Buffer watermark p100.60 on {_HOST}:{_PORT_B} ({_BE}): 5 bytes"
        )
