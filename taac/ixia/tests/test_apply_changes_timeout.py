# Copyright (c) Meta Platforms, Inc. and affiliates.

# pyre-strict

import json
import logging
import threading
import time
import typing as t
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from ixnetwork_restpy.connection import AsyncOperation, Connection
from ixnetwork_restpy.errors import BadRequestError
from taac.ixia.ixia import (
    Ixia,
    IxiaOperationStateError,
    IxiaOperationTimeoutError,
    IxiaScenarioQuarantineRecord,
    IxiaSessionQuarantinedError,
    IxnIxNetworkError,
    UhdIxNetworkError,
)
from requests import Response
from requests.exceptions import ConnectionError as RequestsConnectionError, ReadTimeout


class _CountingTransport:
    def __init__(self, request: t.Callable[..., object]) -> None:
        self._request = request
        self._counter_lock = threading.Lock()
        self.request_reads = 0
        self.request_writes = 0

    @property
    def request(self) -> t.Callable[..., object]:
        with self._counter_lock:
            self.request_reads += 1
        time.sleep(0.01)
        return self._request

    @request.setter
    def request(self, request: t.Callable[..., object]) -> None:
        with self._counter_lock:
            self.request_writes += 1
            self._request = request


class _BoundedApplyClock:
    def __init__(self) -> None:
        self.now = 100.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class ApplyChangesTimeoutTest(unittest.TestCase):
    def setUp(self) -> None:
        with patch("neteng.test_infra.dne.taac.ixia.ixia.ConfigeratorClient"):
            self.ixia = Ixia(
                session_id=17,
                chassis_ip="::1",
                logger=logging.getLogger(__name__),
            )
        self.request = MagicMock(return_value=object())
        self.transport = SimpleNamespace(request=self.request)
        connection = SimpleNamespace(_session=self.transport)
        test_platform = SimpleNamespace(_connection=connection)
        self.ixia.session = t.cast(
            t.Any,
            SimpleNamespace(
                Session=SimpleNamespace(Id=17, Name="old-session"),
                TestPlatform=test_platform,
            ),
        )
        self.topology = MagicMock()
        self.ixia.ixnetwork = t.cast(
            t.Any,
            SimpleNamespace(Globals=SimpleNamespace(Topology=self.topology)),
        )

        def apply() -> None:
            self.transport.request("POST", "https://ixia/apply")

        def abort() -> None:
            self.transport.request("POST", "https://ixia/abort")

        self.topology.ApplyOnTheFly.side_effect = apply
        self.topology.AbortApplyOnTheFly.side_effect = abort

    def _timeout_request(self, *_args: object, **kwargs: object) -> object:
        timeout = t.cast(float, kwargs["timeout"])
        time.sleep(timeout)
        raise TimeoutError("server did not reply")

    def _use_offline_restpy_connection(self) -> None:
        connection = Connection.__new__(Connection)
        connection._hostname = "ixia.invalid"
        connection._scheme = "https"
        connection._rest_port = 443
        connection._url_prefix = None
        connection._platform = "linux"
        connection._headers = {}
        connection._verify_cert = False
        connection._trace = Connection.TRACE_NONE
        connection._async_operation = AsyncOperation()
        connection._session = self.transport
        self.ixia.session.TestPlatform._connection = connection
        self.topology.ApplyOnTheFly.side_effect = lambda: connection._execute(
            "/api/v1/sessions/17/ixnetwork/globals/topology/operations/applyonthefly",
            {},
        )

    @staticmethod
    def _response(status: int, payload: object) -> Response:
        response = Response()
        response.status_code = status
        response._content = json.dumps(payload).encode()
        return response

    def test_apply_once_fences_vendor_exception_without_abort_or_repost(self) -> None:
        self._use_offline_restpy_connection()
        self.request.side_effect = [
            self._response(
                202,
                {
                    "url": "/api/v1/sessions/17/ixnetwork/globals/topology/operations/applyonthefly/1",
                    "state": "EXCEPTION",
                    "message": "Action ApplyChanges timed out, no updates received in the last 60 seconds.",
                },
            ),
            self._response(200, []),
        ]
        with self.assertRaisesRegex(BadRequestError, "ApplyChanges timed out"):
            self.ixia.apply_changes_once(5.0)

        post_calls = [
            call
            for call in self.request.call_args_list
            if (call.args[0] if call.args else call.kwargs["method"]) == "POST"
        ]
        self.assertEqual(1, len(post_calls))
        self.assertTrue(self.ixia.session_quarantined)
        with self.assertRaises(IxiaSessionQuarantinedError):
            self.ixia.apply_changes_once(5.0)
        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_not_called()

    def test_apply_once_stops_restpy_409_and_redirect_replays(self) -> None:
        for status in (409, 307):
            with self.subTest(status=status):
                self.setUp()
                self._use_offline_restpy_connection()
                response = self._response(status, {})
                response.headers["location"] = "/different-host-or-path"
                self.request.side_effect = [response, self._response(204, None)]
                with self.assertRaisesRegex(IxiaOperationStateError, f"HTTP {status}"):
                    self.ixia.apply_changes_once(5.0)
                self.request.assert_called_once()
                self.assertFalse(self.request.call_args.kwargs["allow_redirects"])
                self.assertTrue(self.ixia.session_quarantined)
                self.topology.AbortApplyOnTheFly.assert_not_called()

    def test_apply_once_can_complete_without_quarantining(self) -> None:
        self._use_offline_restpy_connection()
        self.request.return_value = self._response(200, {"state": "SUCCESS"})
        self.ixia.apply_changes_once(5.0)
        self.request.assert_called_once()
        self.assertFalse(self.ixia.session_quarantined)
        self.topology.AbortApplyOnTheFly.assert_not_called()

    def test_guarded_worker_blocks_other_transports_and_survives_late_success(
        self,
    ) -> None:
        entered = threading.Event()
        finish = threading.Event()
        failures: list[Exception] = []

        def vendor_apply(*_args: object, **_kwargs: object) -> Response:
            entered.set()
            if not finish.wait(5.0):
                raise AssertionError("test did not release fake vendor call")
            return self._response(200, {"state": "SUCCESS"})

        def run() -> None:
            try:
                self.ixia.apply_changes_once(10.0)
            except Exception as error:
                failures.append(error)

        self._use_offline_restpy_connection()
        self.request.side_effect = vendor_apply
        with patch.object(self.ixia, "_connect") as connect:
            worker = threading.Thread(target=run)
            worker.start()
            try:
                self.assertTrue(entered.wait(2.0))
                with self.assertRaisesRegex(
                    IxiaOperationStateError, "exclusive worker"
                ):
                    self.ixia.apply_changes_once(1.0)
                with self.assertRaises(IxiaOperationStateError):
                    self.transport.request("PATCH", "https://ixia.invalid/pool")
                with self.assertRaises(IxiaOperationStateError):
                    self.ixia.connect()
                with self.assertRaisesRegex(
                    IxiaSessionQuarantinedError, "unfinished IXIA"
                ):
                    self.ixia.seal_lifecycle_for_teardown()
                with self.assertRaises(IxiaSessionQuarantinedError):
                    self.ixia.tear_down()
                connect.assert_not_called()
                self.request.assert_called_once()
            finally:
                finish.set()
                worker.join(5.0)
        self.assertFalse(worker.is_alive())
        self.assertEqual(1, len(failures))
        self.assertIsInstance(failures[0], IxiaSessionQuarantinedError)
        self.assertTrue(self.ixia.session_quarantined)
        with self.assertRaises(IxiaSessionQuarantinedError):
            self.ixia.tear_down()

    def test_vendor_timeout_blocks_removal_reconnect_and_direct_restpy_write(
        self,
    ) -> None:
        self._use_offline_restpy_connection()
        original = BadRequestError("Action ApplyChanges timed out", 400)
        self.topology.ApplyOnTheFly.side_effect = original
        with self.assertRaises(BadRequestError) as raised:
            self.ixia.apply_changes_once(5.0)
        self.assertIs(original, raised.exception)

        session = self.ixia.session.Session
        session.remove = MagicMock()
        with patch.object(self.ixia, "_connect") as connect:
            for call in (
                self.ixia.tear_down,
                self.ixia.connect,
                self.ixia.seal_lifecycle_for_teardown,
                self.ixia._attempt_inband_recovery,
                lambda: self.transport.request("POST", "https://ixia.invalid/write"),
            ):
                with self.assertRaises(IxiaSessionQuarantinedError):
                    call()
            connect.assert_not_called()
        session.remove.assert_not_called()
        self.request.assert_not_called()
        self.topology.AbortApplyOnTheFly.assert_not_called()

    def test_successful_guarded_cleanup_allows_owned_removal_only(self) -> None:
        self._use_offline_restpy_connection()
        self.request.return_value = self._response(200, {"state": "SUCCESS"})
        self.ixia.apply_changes_once(5.0)
        self.assertTrue(self.ixia.seal_lifecycle_for_teardown())
        self.ixia.session_id = 17
        self.ixia.session_name = "offline-test"
        self.ixia.session.Session.remove = lambda: self.transport.request(
            "DELETE", "https://ixia.invalid/session"
        )
        self.ixia.tear_down()
        self.assertTrue(self.ixia._teardown_complete)
        with self.assertRaises(IxiaOperationStateError):
            self.ixia.connect()
        with self.assertRaises(IxiaOperationStateError):
            self.ixia.apply_changes_once(1.0)
        self.assertEqual(2, self.request.call_count)

    def test_observed_apply_requires_terminal_state_not_a_void_sdk_return(self) -> None:
        self._use_offline_restpy_connection()
        on_post = MagicMock()
        self.request.return_value = self._response(204, None)
        with self.assertRaisesRegex(IxiaOperationStateError, "terminal SUCCESS"):
            self.ixia.apply_changes_once(5.0, on_post=on_post)
        on_post.assert_called_once_with()
        self.request.assert_called_once()
        self.assertTrue(self.ixia.session_quarantined)
        self.topology.AbortApplyOnTheFly.assert_not_called()

    def test_observed_apply_accepts_same_request_terminal_success(self) -> None:
        self._use_offline_restpy_connection()
        on_post = MagicMock()
        self.request.return_value = self._response(
            202, {"state": "SUCCESS", "url": "", "result": "kVoid"}
        )
        self.ixia.apply_changes_once(5.0, on_post=on_post)
        on_post.assert_called_once_with()
        self.request.assert_called_once()
        self.assertFalse(self.ixia.session_quarantined)

    def test_apply_without_notification_rejects_http200_pending(self) -> None:
        self._use_offline_restpy_connection()
        self.request.return_value = self._response(200, {"state": "IN_PROGRESS"})
        with self.assertRaisesRegex(IxiaOperationStateError, "terminal SUCCESS"):
            self.ixia.apply_changes_once(5.0)
        self.request.assert_called_once()
        self.assertTrue(self.ixia.session_quarantined)
        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_not_called()

    def test_apply_without_notification_rejects_http200_exception(self) -> None:
        self._use_offline_restpy_connection()
        self.request.return_value = self._response(200, {"state": "EXCEPTION"})
        with self.assertRaisesRegex(IxiaOperationStateError, "terminal SUCCESS"):
            self.ixia.apply_changes_once(5.0)
        self.request.assert_called_once()
        self.assertTrue(self.ixia.session_quarantined)
        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_not_called()

    def test_success_applies_remaining_request_timeout(self) -> None:
        self.ixia.apply_changes_bounded(1.0)

        timeout = self.request.call_args.kwargs["timeout"]
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 1.0)
        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_not_called()
        self.assertFalse(self.ixia.session_quarantined)

    def test_scenario_quarantine_owns_recovery_state_and_blocks_mutation(self) -> None:
        baseline = object()
        journal = (("med", "started"),)

        record = self.ixia.quarantine_scenario(
            "restore could not be verified",
            baseline,
            journal,
            time.monotonic() + 60.0,
        )

        self.assertIsInstance(record, IxiaScenarioQuarantineRecord)
        self.assertIs(baseline, record.baseline)
        self.assertIs(journal, record.mutation_journal)
        self.assertIs(record, self.ixia.scenario_quarantine_record)
        with self.assertRaisesRegex(IxiaSessionQuarantinedError, "unverified churn"):
            self.ixia.apply_changes_bounded(1.0)
        with self.assertRaisesRegex(IxiaSessionQuarantinedError, "unverified churn"):
            self.ixia.apply_changes()
        self.topology.ApplyOnTheFly.assert_not_called()

    def test_expired_scenario_quarantine_remains_fail_closed(self) -> None:
        now = 10.0
        with patch(
            "neteng.test_infra.dne.taac.ixia.ixia.time.monotonic",
            side_effect=lambda: now,
        ):
            self.ixia.quarantine_scenario("unverified", object(), (), 15.0)
            now = 20.0
            with self.assertRaisesRegex(
                IxiaSessionQuarantinedError, "expired; explicit recovery"
            ):
                self.ixia.assert_session_not_quarantined()

    def test_verified_same_session_recovery_clears_quarantine(self) -> None:
        record = self.ixia.quarantine_scenario(
            "unverified", object(), (), time.monotonic() + 60.0
        )

        self.ixia.reset_scenario_quarantine(
            record.generation, restoration_verified=True
        )

        self.assertFalse(self.ixia.session_quarantined)
        self.assertIsNone(self.ixia.scenario_quarantine_record)

    def test_scenario_reset_preserves_existing_session_quarantine(self) -> None:
        self.ixia._quarantine_session("ambiguous apply")
        record = self.ixia.quarantine_scenario(
            "unverified", object(), (), time.monotonic() + 60.0
        )

        self.ixia.reset_scenario_quarantine(
            record.generation, restoration_verified=True
        )

        self.assertIsNone(self.ixia.scenario_quarantine_record)
        with self.assertRaisesRegex(IxiaSessionQuarantinedError, "ambiguous apply"):
            self.ixia.assert_session_not_quarantined()

    def test_unknown_session_identity_cannot_verify_recovery(self) -> None:
        self.ixia.session.Session.Id = None
        record = self.ixia.quarantine_scenario(
            "unverified", object(), (), time.monotonic() + 60.0
        )

        with self.assertRaisesRegex(
            IxiaSessionQuarantinedError, "requires verified restoration"
        ):
            self.ixia.reset_scenario_quarantine(
                record.generation, restoration_verified=True
            )

    def test_legacy_apply_does_not_retry_quarantine_precondition(self) -> None:
        self.ixia._quarantine_session("ambiguous apply")

        with (
            patch(
                "neteng.test_infra.dne.taac.utils.oss_taac_lib_utils.time.sleep"
            ) as retry_sleep,
            self.assertRaisesRegex(IxiaSessionQuarantinedError, "ambiguous apply"),
        ):
            self.ixia.apply_changes()

        retry_sleep.assert_not_called()
        self.topology.ApplyOnTheFly.assert_not_called()

    def test_legacy_apply_releases_mutation_lock_during_retry_delay(self) -> None:
        lock_acquired_during_backoff = threading.Event()

        def acquire_mutation_lock() -> None:
            with self.ixia.mutation_transaction():
                lock_acquired_during_backoff.set()

        def verify_lock_is_released(delay_seconds: float) -> None:
            if delay_seconds == 0:
                return
            contender = threading.Thread(target=acquire_mutation_lock)
            contender.start()
            self.assertTrue(lock_acquired_during_backoff.wait(timeout=1.0))
            contender.join(timeout=1.0)
            self.assertFalse(contender.is_alive())

        self.topology.ApplyOnTheFly.side_effect = [RuntimeError("transient"), None]
        with patch(
            "neteng.test_infra.dne.taac.ixia.ixia.time.sleep",
            side_effect=verify_lock_is_released,
        ):
            self.ixia.apply_changes()

        self.assertEqual(2, self.topology.ApplyOnTheFly.call_count)

    def test_new_session_requires_explicit_reset_before_mutation(self) -> None:
        record = self.ixia.quarantine_scenario(
            "unverified", object(), (), time.monotonic() + 60.0
        )
        self.ixia.session.Session.Id = 18

        with self.assertRaises(IxiaSessionQuarantinedError):
            self.ixia.assert_session_not_quarantined()
        self.ixia.reset_scenario_quarantine(record.generation, session_reset=True)

        self.ixia.assert_session_not_quarantined()

    def test_quarantine_generation_fences_stale_recovery(self) -> None:
        first = self.ixia.quarantine_scenario(
            "first", object(), (), time.monotonic() + 60.0
        )
        second = self.ixia.quarantine_scenario(
            "second", object(), (), time.monotonic() + 60.0
        )

        with self.assertRaisesRegex(IxiaSessionQuarantinedError, "generation changed"):
            self.ixia.reset_scenario_quarantine(
                first.generation, restoration_verified=True
            )
        self.assertEqual(second, self.ixia.scenario_quarantine_record)

    def test_timeout_aborts_once_without_retrying_apply(self) -> None:
        def timeout_then_succeed(*args: object, **kwargs: object) -> object:
            if self.request.call_count == 1:
                return self._timeout_request(*args, **kwargs)
            return object()

        self.request.side_effect = timeout_then_succeed

        with self.assertRaises(IxiaOperationTimeoutError) as context:
            self.ixia.apply_changes_bounded(0.01, abort_timeout_seconds=0.1)

        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_called_once_with()
        self.assertFalse(self.ixia.session_quarantined)
        self.assertIn(
            "AbortApplyOnTheFly acknowledged",
            " ".join(getattr(context.exception, "__notes__", ())),
        )
        self.assertTrue(context.exception.deadline_expired)

    def test_early_transport_timeout_uses_abort_path(self) -> None:
        self.request.side_effect = [ReadTimeout("early read timeout"), object()]

        with self.assertRaises(IxiaOperationTimeoutError) as context:
            self.ixia.apply_changes_bounded(1.0, abort_timeout_seconds=0.1)

        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_called_once_with()
        self.assertFalse(self.ixia.session_quarantined)
        self.assertIsInstance(context.exception.__cause__, ReadTimeout)
        self.assertFalse(context.exception.deadline_expired)

    def test_early_timeout_provenance_survives_slow_abort(self) -> None:
        now = 0.0

        def early_then_slow_abort(*_args: object, **_kwargs: object) -> object:
            nonlocal now
            if self.request.call_count == 1:
                raise ReadTimeout("early read timeout")
            now = 20.0
            return object()

        self.request.side_effect = early_then_slow_abort

        with (
            patch(
                "neteng.test_infra.dne.taac.ixia.ixia.time.monotonic",
                side_effect=lambda: now,
            ),
            self.assertRaises(IxiaOperationTimeoutError) as context,
        ):
            self.ixia.apply_changes_bounded(10.0, abort_timeout_seconds=100.0)

        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_called_once_with()
        self.assertFalse(context.exception.deadline_expired)

    def test_reinstalled_wrapper_preserves_inner_timeout_provenance(self) -> None:
        now = 0.0
        self.request.side_effect = [ReadTimeout("early read timeout"), object()]
        self.ixia._install_request_deadline_wrapper()
        inner_request = self.transport.request

        def middleware(*args: object, **kwargs: object) -> object:
            nonlocal now
            try:
                return inner_request(*args, **kwargs)
            except IxiaOperationTimeoutError:
                now = 20.0
                raise

        self.transport.request = middleware

        with (
            patch(
                "neteng.test_infra.dne.taac.ixia.ixia.time.monotonic",
                side_effect=lambda: now,
            ),
            self.assertRaises(IxiaOperationTimeoutError) as context,
        ):
            self.ixia.apply_changes_bounded(10.0, abort_timeout_seconds=100.0)

        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_called_once_with()
        self.assertFalse(context.exception.deadline_expired)

    def test_nested_deadline_cannot_extend_outer_budget(self) -> None:
        with self.ixia.request_deadline(0.1, "outer"):
            outer_deadline = self.ixia._request_deadline_state.deadline
            with self.ixia.request_deadline(10.0, "inner"):
                self.assertEqual(
                    outer_deadline, self.ixia._request_deadline_state.deadline
                )
                self.assertEqual("outer", self.ixia._request_deadline_state.phase)

    def test_mutation_transaction_allows_nested_bounded_apply(self) -> None:
        with self.ixia.mutation_transaction():
            self.ixia.apply_changes_bounded(1.0)

        self.topology.ApplyOnTheFly.assert_called_once_with()

    def test_mutation_transaction_serializes_same_session_writers(self) -> None:
        first_entered = threading.Event()
        release_first = threading.Event()
        second_entered = threading.Event()

        def first_writer() -> None:
            with self.ixia.mutation_transaction():
                first_entered.set()
                release_first.wait(timeout=1.0)

        def second_writer() -> None:
            with self.ixia.mutation_transaction():
                second_entered.set()

        first = threading.Thread(target=first_writer)
        second = threading.Thread(target=second_writer)
        first.start()
        self.assertTrue(first_entered.wait(timeout=1.0))
        second.start()
        self.assertFalse(second_entered.wait(timeout=0.05))
        release_first.set()
        first.join()
        second.join()

        self.assertTrue(second_entered.is_set())

    def test_deadline_cleanup_does_not_mask_body_error_after_state_loss(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "operation body failed"):
            with self.ixia.request_deadline(1.0, "body"):
                del self.ixia._request_deadline_state.deadline
                del self.ixia._request_deadline_state.phase
                raise RuntimeError("operation body failed")

    def test_existing_request_timeout_is_never_extended(self) -> None:
        with self.ixia.request_deadline(1.0, "bounded"):
            self.transport.request("GET", "https://ixia/numeric", timeout=0.25)
            numeric_timeout = self.request.call_args.kwargs["timeout"]
            self.transport.request("GET", "https://ixia/tuple", timeout=(0.25, 2.0))
            tuple_timeout = self.request.call_args.kwargs["timeout"]

        self.assertEqual(0.25, numeric_timeout)
        self.assertEqual(0.25, tuple_timeout[0])
        self.assertGreater(tuple_timeout[1], 0)
        self.assertLessEqual(tuple_timeout[1], 1.0)

    def test_wrapper_installation_is_atomic(self) -> None:
        transport = _CountingTransport(self.request)
        self.ixia.session.TestPlatform._connection._session = transport
        barrier = threading.Barrier(8)
        errors: list[Exception] = []

        def install() -> None:
            try:
                barrier.wait()
                self.ixia._install_request_deadline_wrapper()
            except Exception as error:
                errors.append(error)

        threads = [threading.Thread(target=install) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual([], errors)
        self.assertEqual(8, transport.request_reads)
        self.assertEqual(1, transport.request_writes)

    def test_reinstalls_wrapper_after_transport_request_replacement(self) -> None:
        self.ixia._install_request_deadline_wrapper()
        replacement = MagicMock(return_value=object())
        self.transport.request = replacement

        with self.ixia.request_deadline(1.0, "replacement"):
            self.transport.request("GET", "https://ixia/replacement")

        replacement.assert_called_once()
        timeout = replacement.call_args.kwargs["timeout"]
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 1.0)

    def test_abort_has_independent_budget_after_outer_deadline_expires(self) -> None:
        now = 0.0

        def request(*_args: object, **_kwargs: object) -> object:
            nonlocal now
            if self.request.call_count == 1:
                now = 1.1
                raise ReadTimeout("apply consumed the outer deadline")
            return object()

        self.request.side_effect = request
        with (
            patch(
                "neteng.test_infra.dne.taac.ixia.ixia.time.monotonic",
                side_effect=lambda: now,
            ),
            self.ixia.request_deadline(1.0, "outer"),
            self.assertRaises(IxiaOperationTimeoutError) as context,
        ):
            self.ixia.apply_changes_bounded(1.0, abort_timeout_seconds=0.1)

        self.topology.AbortApplyOnTheFly.assert_called_once_with()
        self.assertFalse(self.ixia.session_quarantined)
        self.assertAlmostEqual(0.1, self.request.call_args.kwargs["timeout"])
        self.assertIn(
            "AbortApplyOnTheFly acknowledged",
            " ".join(getattr(context.exception, "__notes__", ())),
        )

    def test_failed_abort_quarantines_session_and_blocks_mutation(self) -> None:
        self.request.side_effect = self._timeout_request

        with self.assertRaises(IxiaOperationTimeoutError):
            self.ixia.apply_changes_bounded(0.01, abort_timeout_seconds=0.01)

        self.assertTrue(self.ixia.session_quarantined)
        self.assertEqual(1, self.topology.ApplyOnTheFly.call_count)
        self.assertEqual(1, self.topology.AbortApplyOnTheFly.call_count)
        with self.assertRaises(IxiaSessionQuarantinedError):
            self.ixia.apply_changes_bounded(1.0)
        self.assertEqual(1, self.topology.ApplyOnTheFly.call_count)

    def _replacement_assistant(
        self, *, session_id: int, session_name: str
    ) -> tuple[t.Any, MagicMock, MagicMock]:
        replacement_request = MagicMock(return_value=object())
        replacement_transport = SimpleNamespace(request=replacement_request)
        replacement_connection = SimpleNamespace(_session=replacement_transport)
        replacement_session = SimpleNamespace(
            Id=session_id,
            Name=session_name,
        )
        replacement_topology = MagicMock()

        def apply() -> None:
            replacement_transport.request("POST", "https://ixia/apply")

        replacement_topology.ApplyOnTheFly.side_effect = apply
        assistant = SimpleNamespace(
            Session=replacement_session,
            TestPlatform=SimpleNamespace(_connection=replacement_connection),
            Ixnetwork=SimpleNamespace(
                Globals=SimpleNamespace(Topology=replacement_topology)
            ),
        )
        return assistant, replacement_request, replacement_topology

    def _configure_connect(
        self, *, session_id: int | None, session_name: str | None
    ) -> None:
        self.ixia.session_id = session_id
        self.ixia.session_name = session_name
        self.ixia.cleanup_config = False
        self.ixia.is_existing_session = session_id is not None
        self.ixia.is_uhd_chassis = False
        self.ixia.username = "admin"
        self.ixia.password = "password"
        self.ixia.ApiKey = None

    def test_new_remote_session_clears_quarantine_after_wrapper_install(self) -> None:
        assistant, replacement_request, replacement_topology = (
            self._replacement_assistant(session_id=18, session_name="rebuilt-session")
        )
        self.ixia._session_quarantine_reason = "old ambiguous apply"
        self.ixia._quarantined_session_identity = ("::1", 17)
        self._configure_connect(session_id=None, session_name=None)

        with patch(
            "neteng.test_infra.dne.taac.ixia.ixia.IxnSessionAssistant",
            return_value=assistant,
        ):
            self.ixia.connect()

        self.assertFalse(self.ixia.session_quarantined)
        self.assertIs(
            assistant.TestPlatform._connection._session.request,
            self.ixia._deadline_request_wrapper,
        )
        self.ixia.apply_changes_bounded(1.0)
        replacement_topology.ApplyOnTheFly.assert_called_once_with()
        self.assertGreater(replacement_request.call_args.kwargs["timeout"], 0)

    def test_reconnect_inside_deadline_wraps_replacement_transport(self) -> None:
        assistant, replacement_request, _replacement_topology = (
            self._replacement_assistant(session_id=18, session_name="new-session")
        )
        self._configure_connect(session_id=None, session_name=None)

        with (
            patch(
                "neteng.test_infra.dne.taac.ixia.ixia.IxnSessionAssistant",
                return_value=assistant,
            ),
            self.ixia.request_deadline(1.0, "outer operation"),
        ):
            self.ixia.connect()
            assistant.TestPlatform._connection._session.request(
                "GET", "https://ixia/replacement"
            )

        replacement_request.assert_called_once()
        timeout = replacement_request.call_args.kwargs["timeout"]
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 1.0)

    def test_reconnect_to_same_remote_session_preserves_quarantine(self) -> None:
        assistant, _replacement_request, replacement_topology = (
            self._replacement_assistant(session_id=18, session_name="existing-session")
        )
        self.ixia._session_quarantine_reason = "ambiguous apply"
        self.ixia._quarantined_session_identity = ("::1", 18)
        self._configure_connect(session_id=18, session_name="existing-session")

        with patch(
            "neteng.test_infra.dne.taac.ixia.ixia.IxnSessionAssistant",
            return_value=assistant,
        ):
            self.ixia.connect()

        self.assertTrue(self.ixia.session_quarantined)
        with self.assertRaises(IxiaSessionQuarantinedError):
            self.ixia.apply_changes_bounded(1.0)
        replacement_topology.ApplyOnTheFly.assert_not_called()

    def test_same_remote_session_id_with_new_name_preserves_quarantine(self) -> None:
        assistant, _replacement_request, replacement_topology = (
            self._replacement_assistant(session_id=18, session_name="renamed-session")
        )
        self.ixia._session_quarantine_reason = "ambiguous apply"
        self.ixia._quarantined_session_identity = ("::1", 18)
        self._configure_connect(session_id=18, session_name="original-session")

        with patch(
            "neteng.test_infra.dne.taac.ixia.ixia.IxnSessionAssistant",
            return_value=assistant,
        ):
            self.ixia.connect()

        self.assertTrue(self.ixia.session_quarantined)
        with self.assertRaises(IxiaSessionQuarantinedError):
            self.ixia.apply_changes_bounded(1.0)
        replacement_topology.ApplyOnTheFly.assert_not_called()

    def test_reconnect_waits_for_timed_out_apply_abort(self) -> None:
        apply_started = threading.Event()
        release_apply = threading.Event()
        old_session = self.ixia.session
        apply_errors: list[Exception] = []
        connect_errors: list[Exception] = []

        def timeout_then_abort(*_args: object, **_kwargs: object) -> object:
            if self.request.call_count == 1:
                apply_started.set()
                if not release_apply.wait(timeout=1.0):
                    raise AssertionError("apply release was not signaled")
                raise ReadTimeout("apply timed out")
            return object()

        assistant, _replacement_request, replacement_topology = (
            self._replacement_assistant(session_id=19, session_name="new-session")
        )
        self._configure_connect(session_id=None, session_name=None)
        self.request.side_effect = timeout_then_abort

        def apply() -> None:
            try:
                self.ixia.apply_changes_bounded(1.0, abort_timeout_seconds=0.1)
            except Exception as error:
                apply_errors.append(error)

        def connect() -> None:
            try:
                self.ixia.connect()
            except Exception as error:
                connect_errors.append(error)

        with patch(
            "neteng.test_infra.dne.taac.ixia.ixia.IxnSessionAssistant",
            return_value=assistant,
        ):
            apply_thread = threading.Thread(target=apply)
            connect_thread = threading.Thread(target=connect)
            apply_thread.start()
            self.assertTrue(apply_started.wait(timeout=1.0))
            connect_thread.start()
            time.sleep(0.05)
            self.assertTrue(connect_thread.is_alive())
            self.assertIs(old_session, self.ixia.session)
            release_apply.set()
            apply_thread.join()
            connect_thread.join()

        self.assertEqual([], connect_errors)
        self.assertEqual(1, len(apply_errors))
        self.assertIsInstance(apply_errors[0], IxiaOperationTimeoutError)
        self.topology.AbortApplyOnTheFly.assert_called_once_with()
        replacement_topology.AbortApplyOnTheFly.assert_not_called()
        self.assertIs(assistant, self.ixia.session)

    def test_failed_abort_identity_is_cleared_by_different_remote_session(
        self,
    ) -> None:
        self.request.side_effect = self._timeout_request

        with self.assertRaises(IxiaOperationTimeoutError):
            self.ixia.apply_changes_bounded(0.01, abort_timeout_seconds=0.01)

        self.assertEqual(("::1", 17), self.ixia._quarantined_session_identity)
        assistant, _replacement_request, _replacement_topology = (
            self._replacement_assistant(session_id=18, session_name="new-session")
        )
        self._configure_connect(session_id=None, session_name=None)

        with patch(
            "neteng.test_infra.dne.taac.ixia.ixia.IxnSessionAssistant",
            return_value=assistant,
        ):
            self.ixia.connect()

        self.assertFalse(self.ixia.session_quarantined)
        self.assertIsNone(self.ixia._quarantined_session_identity)

    def _assert_operational_abort_failure(self, error: Exception) -> None:
        apply_error = ReadTimeout("apply timed out")
        self.request.side_effect = apply_error
        self.topology.AbortApplyOnTheFly.side_effect = error

        with self.assertRaises(IxiaOperationTimeoutError) as context:
            self.ixia.apply_changes_bounded(1.0, abort_timeout_seconds=0.1)

        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_called_once_with()
        self.assertTrue(self.ixia.session_quarantined)
        self.assertIn(
            type(error).__name__,
            " ".join(getattr(context.exception, "__notes__", ())),
        )
        self.assertIs(apply_error, context.exception.__cause__)

    def test_ixnetwork_abort_failure_quarantines_session(self) -> None:
        self._assert_operational_abort_failure(IxnIxNetworkError("server failed"))

    def test_uhd_abort_failure_quarantines_session(self) -> None:
        self._assert_operational_abort_failure(UhdIxNetworkError("server failed"))

    def test_requests_abort_failure_quarantines_session(self) -> None:
        self._assert_operational_abort_failure(
            RequestsConnectionError("connection failed")
        )

    def test_abort_memory_error_propagates_and_quarantines(self) -> None:
        self.request.side_effect = ReadTimeout("apply timed out")
        self.topology.AbortApplyOnTheFly.side_effect = MemoryError("out of memory")

        with self.assertRaisesRegex(MemoryError, "out of memory"):
            self.ixia.apply_changes_bounded(1.0, abort_timeout_seconds=0.1)

        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_called_once_with()
        self.assertTrue(self.ixia.session_quarantined)
        with self.assertRaises(IxiaSessionQuarantinedError):
            self.ixia.apply_changes_bounded(1.0)
        self.topology.ApplyOnTheFly.assert_called_once_with()

    def test_abort_recursion_error_propagates_and_quarantines(self) -> None:
        self.request.side_effect = ReadTimeout("apply timed out")
        self.topology.AbortApplyOnTheFly.side_effect = RecursionError(
            "maximum recursion depth exceeded"
        )

        with self.assertRaisesRegex(RecursionError, "maximum recursion depth exceeded"):
            self.ixia.apply_changes_bounded(1.0, abort_timeout_seconds=0.1)

        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_called_once_with()
        self.assertTrue(self.ixia.session_quarantined)
        with self.assertRaises(IxiaSessionQuarantinedError):
            self.ixia.apply_changes_bounded(1.0)
        self.topology.ApplyOnTheFly.assert_called_once_with()

    def test_unexpected_abort_error_propagates_and_quarantines(self) -> None:
        self.request.side_effect = ReadTimeout("apply timed out")
        self.topology.AbortApplyOnTheFly.side_effect = TypeError("bad SDK call")

        with self.assertRaisesRegex(TypeError, "bad SDK call"):
            self.ixia.apply_changes_bounded(1.0, abort_timeout_seconds=0.1)

        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_called_once_with()
        self.assertTrue(self.ixia.session_quarantined)
        with self.assertRaises(IxiaSessionQuarantinedError):
            self.ixia.apply_changes_bounded(1.0)
        self.topology.ApplyOnTheFly.assert_called_once_with()

    def test_non_timeout_error_is_not_aborted_or_retried(self) -> None:
        self.request.side_effect = RuntimeError("HTTP 400")

        with self.assertRaisesRegex(RuntimeError, "HTTP 400"):
            self.ixia.apply_changes_bounded(1.0)

        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_not_called()
        self.assertFalse(self.ixia.session_quarantined)

    def test_late_non_timeout_error_remains_definitive(self) -> None:
        now = 0.0

        def late_error(*_args: object, **_kwargs: object) -> object:
            nonlocal now
            now = 2.0
            raise RuntimeError("HTTP 400")

        self.request.side_effect = late_error
        with (
            patch(
                "neteng.test_infra.dne.taac.ixia.ixia.time.monotonic",
                side_effect=lambda: now,
            ),
            self.assertRaisesRegex(RuntimeError, "HTTP 400"),
        ):
            self.ixia.apply_changes_bounded(1.0)

        self.topology.AbortApplyOnTheFly.assert_not_called()
        self.assertFalse(self.ixia.session_quarantined)

    def test_post_apply_sleep_timeout_does_not_abort(self) -> None:
        with (
            patch(
                "neteng.test_infra.dne.taac.ixia.ixia.time.monotonic",
                side_effect=[0.0, 0.0, 2.0],
            ),
            self.assertRaises(IxiaOperationTimeoutError),
        ):
            self.ixia.apply_changes_bounded(1.0, sleep_timer=1)

        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_not_called()
        self.assertFalse(self.ixia.session_quarantined)

    def test_missing_post_apply_deadline_is_internal_state_error(self) -> None:
        def apply_and_remove_deadline() -> None:
            self.transport.request("POST", "https://ixia/apply")
            del self.ixia._request_deadline_state.deadline

        self.topology.ApplyOnTheFly.side_effect = apply_and_remove_deadline

        with self.assertRaisesRegex(
            IxiaOperationStateError, "operation deadline state is missing"
        ):
            self.ixia.apply_changes_bounded(1.0, sleep_timer=1)

        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_not_called()
        self.assertFalse(self.ixia.session_quarantined)

    def test_post_apply_sleep_allows_exact_deadline_margin(self) -> None:
        with (
            patch(
                "neteng.test_infra.dne.taac.ixia.ixia.time.monotonic",
                side_effect=[0.0, 0.0, 0.0],
            ),
            patch("neteng.test_infra.dne.taac.ixia.ixia.time.sleep") as sleep,
        ):
            self.ixia.apply_changes_bounded(11.0, sleep_timer=10)

        sleep.assert_called_once_with(10)
        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_not_called()
        self.assertFalse(self.ixia.session_quarantined)

    def test_post_apply_sleep_rejects_subsecond_deadline_margin(self) -> None:
        with (
            patch(
                "neteng.test_infra.dne.taac.ixia.ixia.time.monotonic",
                side_effect=[0.0, 0.0, 0.0],
            ),
            patch("neteng.test_infra.dne.taac.ixia.ixia.time.sleep") as sleep,
            self.assertRaisesRegex(
                IxiaOperationTimeoutError, "insufficient operation deadline margin"
            ),
        ):
            self.ixia.apply_changes_bounded(10.5, sleep_timer=10)

        sleep.assert_not_called()
        self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_not_called()
        self.assertFalse(self.ixia.session_quarantined)

    def test_failed_abort_quarantines_waiting_apply(self) -> None:
        abort_started = threading.Event()
        release_abort = threading.Event()
        second_started = threading.Event()
        first_errors: list[Exception] = []
        second_errors: list[Exception] = []

        def fail_apply_and_abort(*_args: object, **_kwargs: object) -> object:
            if self.request.call_count == 1:
                raise ReadTimeout("apply timed out")
            abort_started.set()
            if not release_abort.wait(timeout=1.0):
                raise AssertionError("abort release was not signaled")
            raise ReadTimeout("abort timed out")

        def first_apply() -> None:
            try:
                self.ixia.apply_changes_bounded(1.0, abort_timeout_seconds=1.0)
            except Exception as error:
                first_errors.append(error)

        def second_apply() -> None:
            second_started.set()
            try:
                self.ixia.apply_changes_bounded(1.0)
            except Exception as error:
                second_errors.append(error)

        self.request.side_effect = fail_apply_and_abort
        first = threading.Thread(target=first_apply)
        second = threading.Thread(target=second_apply)
        first.start()
        self.assertTrue(abort_started.wait(timeout=1.0))
        second.start()
        self.assertTrue(second_started.wait(timeout=1.0))
        self.assertEqual(1, self.topology.ApplyOnTheFly.call_count)
        release_abort.set()
        first.join()
        second.join()

        self.assertEqual(1, len(first_errors))
        self.assertIsInstance(first_errors[0], IxiaOperationTimeoutError)
        self.assertEqual(1, len(second_errors))
        self.assertIsInstance(second_errors[0], IxiaSessionQuarantinedError)
        self.assertEqual(1, self.topology.ApplyOnTheFly.call_count)
        self.assertEqual(1, self.topology.AbortApplyOnTheFly.call_count)

    def test_rejects_nonpositive_deadlines(self) -> None:
        with self.assertRaisesRegex(ValueError, "timeout_seconds"):
            self.ixia.apply_changes_bounded(0)
        with self.assertRaisesRegex(ValueError, "abort_timeout_seconds"):
            self.ixia.apply_changes_bounded(1.0, abort_timeout_seconds=0)

    def _bounded_admission_fixture(self) -> SimpleNamespace:
        self._use_offline_restpy_connection()
        case = SimpleNamespace(
            clock=_BoundedApplyClock(),
            admissions=[],
            rpc=[],
            failure=None,
            waiting=None,
        )
        clock = SimpleNamespace(
            monotonic=case.clock.monotonic, sleep=case.clock.sleep, time=time.time
        )
        self.enterContext(patch("neteng.test_infra.dne.taac.ixia.ixia.time", clock))
        connection = self.ixia.session.TestPlatform._connection
        self.topology.AbortApplyOnTheFly.side_effect = lambda: connection._execute(
            "/api/v1/sessions/17/ixnetwork/globals/topology/operations/abortapplyonthefly",
            {},
        )

        def server(*args: t.Any, **kwargs: t.Any) -> Response:
            state = self.ixia._request_deadline_state
            case.rpc.append(
                (
                    args[0] if args else kwargs["method"],
                    args[1] if len(args) > 1 else kwargs["url"],
                    state.deadline,
                    state.phase,
                    kwargs["timeout"],
                    t.cast(t.Any, self.ixia._bounded_apply_lock)._is_owned(),
                )
            )
            if case.failure is not None and len(case.rpc) == 1:
                case.clock.now += 0.1
                raise case.failure
            return self._response(204, None)

        self.request.side_effect = server
        return case

    def _release_admission_holder(
        self, release: threading.Event, holder: threading.Thread
    ) -> None:
        release.set()
        holder.join(2.0)
        self.assertFalse(holder.is_alive())

    def _contend_bounded_admission(self, case: SimpleNamespace, elapsed: float) -> None:
        entered, release = threading.Event(), threading.Event()
        failures: list[Exception] = []

        def hold() -> None:
            with self.ixia._bounded_apply_lock:
                entered.set()
                if not release.wait(5.0):
                    failures.append(AssertionError("admission holder not released"))

        holder = threading.Thread(target=hold)
        self.addCleanup(self._release_admission_holder, release, holder)
        holder.start()
        self.assertTrue(entered.wait(2.0))
        acquire = self.ixia._acquire_mutation_lock

        def debit(expiry: float | None) -> None:
            case.admissions.append(
                (expiry, getattr(self.ixia._request_deadline_state, "deadline", None))
            )
            case.clock.now += elapsed
            if case.waiting is not None:
                case.waiting()
            self._release_admission_holder(release, holder)
            self.assertEqual([], failures)
            acquire(expiry)

        self.enterContext(
            patch.object(self.ixia, "_acquire_mutation_lock", side_effect=debit)
        )

    def _observe_bounded_admission(
        self, timeout: float, **kwargs: t.Any
    ) -> Exception | None:
        try:
            self.ixia.apply_changes_bounded(timeout, **kwargs)
        except Exception as error:
            return error
        return None

    def _assert_no_bounded_admission_rpc(self, case: SimpleNamespace) -> None:
        self.topology.ApplyOnTheFly.assert_not_called()
        self.topology.AbortApplyOnTheFly.assert_not_called()
        self.request.assert_not_called()
        self.assertEqual([], case.clock.sleeps)

    def test_bounded_apply_admission_no_caller_starts_rpc_budget_after_real_lock_wait(
        self,
    ) -> None:
        case = self._bounded_admission_fixture()
        self._contend_bounded_admission(case, 2.0)
        error = self._observe_bounded_admission(1.0)
        with self.subTest(
            verdict="original caller absent: separate finite30 SDK admission"
        ):
            self.assertEqual([(130.0, None)], case.admissions)
        with self.subTest(
            verdict="full one-second Apply RPC window follows completed admission"
        ):
            self.assertIsNone(error)
            self.assertEqual(1, len(case.rpc))
            self.assertEqual((103.0, "ApplyOnTheFly", 1.0, True), case.rpc[0][2:])
            self.topology.ApplyOnTheFly.assert_called_once_with()
        self.topology.AbortApplyOnTheFly.assert_not_called()
        self.assertFalse(self.ixia.session_quarantined)
        self.assertFalse(hasattr(self.ixia._request_deadline_state, "deadline"))
        self.assertEqual([], case.clock.sleeps)

    def test_bounded_apply_admission_original_caller_and_tighter_ceiling_are_not_renewed(
        self,
    ) -> None:
        for caller, apply, expected in ((5.0, 1.0, 103.0), (2.5, 5.0, 102.5)):
            with self.subTest(caller=caller, apply=apply):
                self.setUp()
                case = self._bounded_admission_fixture()
                with self.ixia.request_deadline(caller, "Original Apply caller"):
                    original = self.ixia._request_deadline_state.deadline
                    self.ixia._request_deadline_state.request_ceiling = 0.25
                    self._contend_bounded_admission(case, 2.0)
                    error = self._observe_bounded_admission(apply)
                    with self.subTest(
                        verdict="admission debits original absolute caller, not new Apply allowance"
                    ):
                        self.assertEqual([(original, original)], case.admissions)
                    with self.subTest(
                        verdict="admitted Apply uses min(remaining original, unchanged RPC allowance)"
                    ):
                        self.assertIsNone(error)
                        self.assertEqual(1, len(case.rpc))
                        self.assertEqual(expected, case.rpc[0][2])
                        self.assertEqual(0.25, case.rpc[0][4])
                    self.assertEqual(
                        original, self.ixia._request_deadline_state.deadline
                    )
                    self.assertEqual(
                        0.25, self.ixia._request_deadline_state.request_ceiling
                    )
                    self.assertEqual(
                        "Original Apply caller", self.ixia._request_deadline_state.phase
                    )
                self.topology.AbortApplyOnTheFly.assert_not_called()
                self.assertFalse(self.ixia.session_quarantined)

    def test_bounded_apply_admission_30s_fallback_rejects_late_no_caller_without_rpc(
        self,
    ) -> None:
        case = self._bounded_admission_fixture()
        self._contend_bounded_admission(case, 31.0)
        error = self._observe_bounded_admission(60.0)
        with self.subTest(
            verdict="no caller uses existing30 admission policy, not Apply60"
        ):
            self.assertEqual([(130.0, None)], case.admissions)
        with self.subTest(
            verdict="expired admission is not an Apply timeout or abort attempt"
        ):
            self.assertIsInstance(error, IxiaOperationTimeoutError)
            self.assertTrue(t.cast(IxiaOperationTimeoutError, error).deadline_expired)
        with self.subTest(
            verdict="no Apply, Abort, HTTP or backoff after admission failure"
        ):
            self._assert_no_bounded_admission_rpc(case)
        self.assertFalse(self.ixia.session_quarantined)

    def test_bounded_apply_admission_expired_original_caller_never_dispatches_or_aborts(
        self,
    ) -> None:
        for contended in (False, True):
            with self.subTest(contended=contended):
                self.setUp()
                case = self._bounded_admission_fixture()
                with self.ixia.request_deadline(1.0, "Expired original Apply caller"):
                    original = self.ixia._request_deadline_state.deadline
                    if contended:
                        self._contend_bounded_admission(case, 2.0)
                    else:
                        case.clock.now += 2.0
                    error = self._observe_bounded_admission(5.0)
                    self.assertEqual(
                        original, self.ixia._request_deadline_state.deadline
                    )
                    self.assertIsInstance(error, IxiaOperationTimeoutError)
                    with self.subTest(
                        verdict="expired admission must not enter Apply or Abort"
                    ):
                        self._assert_no_bounded_admission_rpc(case)
                    self.assertTrue(
                        t.cast(IxiaOperationTimeoutError, error).deadline_expired
                    )
                self.assertFalse(self.ixia.session_quarantined)

    def _bounded_admission_guard(self, case: SimpleNamespace, guard: str) -> None:
        fence = self.ixia._lifecycle_fence
        assert fence is not None
        if guard == "hold":
            self.ixia.retain_lifecycle("independent old bounded Apply hold")
        elif guard == "native":
            self.ixia.quarantine_scenario_nonblocking(
                "native Apply admission uncertainty",
                object(),
                (),
                case.clock.now + 60.0,
            )
        elif guard == "closing":
            fence.begin_cleanup()
        elif guard in ("worker", "fence-worker"):
            entered, release = threading.Event(), threading.Event()
            transaction = (
                self.ixia.guarded_mutation_worker if guard == "worker" else fence.worker
            )

            def worker() -> None:
                with transaction():
                    entered.set()
                    if not release.wait(5.0):
                        raise AssertionError("mutation worker not released")

            thread = threading.Thread(target=worker)
            self.addCleanup(self._release_admission_holder, release, thread)
            thread.start()
            self.assertTrue(entered.wait(2.0))

    def test_bounded_apply_admission_worker_native_hold_and_closing_guards_remain_authoritative(
        self,
    ) -> None:
        for guard, late in (
            ("worker", False),
            ("hold", False),
            ("native", False),
            ("closing", False),
            ("fence-worker", True),
            ("hold", True),
            ("native", True),
            ("closing", True),
        ):
            with self.subTest(guard=guard, late=late):
                self.setUp()
                case = self._bounded_admission_fixture()
                if late:
                    case.waiting = (
                        lambda case=case, guard=guard: self._bounded_admission_guard(
                            case, guard
                        )
                    )
                    self._contend_bounded_admission(case, 1.0)
                else:
                    self._bounded_admission_guard(case, guard)
                error = self._observe_bounded_admission(5.0)
                self.assertIsInstance(
                    error, (IxiaSessionQuarantinedError, IxiaOperationStateError)
                )
                self._assert_no_bounded_admission_rpc(case)
                if guard == "hold":
                    fence = self.ixia._lifecycle_fence
                    assert fence is not None
                    self.assertEqual(
                        "independent old bounded Apply hold",
                        fence._hold,
                    )

    def test_bounded_apply_admission_then_transport_timeout_keeps_original_abort10_and_cause(
        self,
    ) -> None:
        case = self._bounded_admission_fixture()
        case.failure = ReadTimeout("admitted original SDK transport timeout")
        self._contend_bounded_admission(case, 2.0)
        error = self._observe_bounded_admission(1.0)
        with self.subTest(
            verdict="admission is completed before the original Apply timeout path"
        ):
            self.assertIsInstance(error, IxiaOperationTimeoutError)
            self.assertIs(
                case.failure, t.cast(IxiaOperationTimeoutError, error).__cause__
            )
            self.assertFalse(t.cast(IxiaOperationTimeoutError, error).deadline_expired)
        with self.subTest(
            verdict="one admitted Apply and original independent Abort10, no repost"
        ):
            self.topology.ApplyOnTheFly.assert_called_once_with()
            self.topology.AbortApplyOnTheFly.assert_called_once_with()
            self.assertEqual(2, len(case.rpc))
            self.assertEqual(1.0, case.rpc[0][4])
            self.assertEqual(10.0, case.rpc[1][4])
            self.assertTrue(all(row[5] for row in case.rpc))
            self.assertIn(
                "AbortApplyOnTheFly acknowledged",
                " ".join(getattr(error, "__notes__", ())),
            )
        self.assertFalse(self.ixia.session_quarantined)
        self.assertEqual([], case.clock.sleeps)

    def test_bounded_apply_admission_validates_finite_positive_apply_and_abort_before_any_work(
        self,
    ) -> None:
        for field in ("apply", "abort"):
            for value in (0.0, -1.0, float("nan"), float("inf")):
                with self.subTest(field=field, value=value):
                    self.setUp()
                    case = self._bounded_admission_fixture()
                    error = self._observe_bounded_admission(
                        value if field == "apply" else 1.0,
                        abort_timeout_seconds=value if field == "abort" else 10.0,
                    )
                    with self.subTest(
                        verdict="bounded Apply and abort allowances must be finite and positive"
                    ):
                        self.assertIsInstance(error, ValueError)
                    with self.subTest(
                        verdict="invalid allowance cannot wait, dispatch or abort"
                    ):
                        self._assert_no_bounded_admission_rpc(case)
