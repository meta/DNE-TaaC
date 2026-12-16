# Copyright (c) Meta Platforms, Inc. and affiliates.

import pickle
import threading
import unittest
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import MagicMock, patch

from taac.ixia.ixia import (
    Ixia,
    IxiaLifecycleFence,
    IxiaOperationStateError,
    IxiaOperationTimeoutError,
    IxiaSessionQuarantinedError,
)


class PacketCaptureTest(unittest.TestCase):
    def setUp(self) -> None:
        with patch("neteng.test_infra.dne.taac.ixia.ixia.ConfigeratorClient"):
            self.ixia: Any = Ixia(
                session_id=17,
                chassis_ip="test-ixia.invalid",
                logger=MagicMock(),
            )
        self.capture = SimpleNamespace()
        self.vport = SimpleNamespace(
            href="/vport/1",
            Name="VPORT_BAG012.ASH6:ETHERNET3/36/1",
            Capture=self.capture,
        )
        self.vports = MagicMock()
        self.vports.find.return_value = self.vport
        self.start_capture = MagicMock()
        self.save_capture_files = MagicMock()
        cast(Any, self.ixia).ixnetwork = SimpleNamespace(
            Vport=self.vports,
            StartCapture=self.start_capture,
            SaveCaptureFiles=self.save_capture_files,
        )
        self.ixia.get_port_identifier = MagicMock(return_value="1/1")
        self.ixia._capture_stopped = True

    def _start(self, **kwargs):
        return self.ixia.start_packet_capture(
            hostname="bag012.ash6",
            interface="Ethernet3/36/1",
            **kwargs,
        )

    def test_default_control_buffer_preserves_thirty_percent(self) -> None:
        self.assertEqual(self._start(), "/vport/1")
        self.assertEqual(self.capture.ControlBufferSize, 30)

    def test_control_buffer_override_accepts_supported_maximum(self) -> None:
        self.assertEqual(
            self._start(control_buffer_percent=70),
            "/vport/1",
        )
        self.assertEqual(self.capture.ControlBufferSize, 70)

    def test_control_buffer_override_accepts_supported_minimum(self) -> None:
        self.assertEqual(
            self._start(control_buffer_percent=5),
            "/vport/1",
        )
        self.assertEqual(self.capture.ControlBufferSize, 5)

    def test_batch_configures_all_vports_before_one_session_start(self) -> None:
        captures = [SimpleNamespace() for _ in range(3)]
        vports = [
            SimpleNamespace(href=f"/vport/{index}", Capture=capture)
            for index, capture in enumerate(captures, start=1)
        ]
        self.vports.find.side_effect = vports
        self.ixia.get_port_identifier.side_effect = ["8/1", "8/2", "8/3"]
        interfaces = ["Ethernet3/36/1", "Ethernet3/36/2", "Ethernet3/36/3"]

        def verify_configuration_before_start() -> None:
            self.assertTrue(
                all(capture.ControlBufferSize == 70 for capture in captures)
            )

        self.start_capture.side_effect = verify_configuration_before_start

        result = self.ixia.start_packet_captures(
            hostname="bag012.ash6",
            interfaces=interfaces,
            control_buffer_percent=70,
        )

        self.assertEqual(
            result,
            {
                interface: f"/vport/{index}"
                for index, interface in enumerate(interfaces, 1)
            },
        )
        self.start_capture.assert_called_once_with()
        self.assertTrue(all(capture.ControlBufferSize == 70 for capture in captures))
        self.assertFalse(self.ixia._capture_stopped)

    def test_batch_rejects_duplicate_interfaces_before_ixia_access(self) -> None:
        with self.assertRaisesRegex(ValueError, "duplicates"):
            self.ixia.start_packet_captures(
                hostname="bag012.ash6",
                interfaces=["Ethernet3/36/1", "Ethernet3/36/1"],
            )
        self.ixia.get_port_identifier.assert_not_called()
        self.start_capture.assert_not_called()

    def test_invalid_control_buffer_fails_before_ixia_access(self) -> None:
        for value in (4, 0, -1, 71, 101, True, 1.5, "30"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "integer from 5 through 70"):
                    self._start(control_buffer_percent=value)
        self.ixia.get_port_identifier.assert_not_called()
        self.start_capture.assert_not_called()

    def test_successful_start_resets_stop_latch(self) -> None:
        self._start()
        self.assertFalse(self.ixia._capture_stopped)
        self.start_capture.assert_called_once_with()

    def test_failed_start_preserves_stop_latch(self) -> None:
        self.start_capture.side_effect = RuntimeError("start failed")
        with self.assertRaisesRegex(ValueError, "Failed to start packet capture"):
            self._start(control_buffer_percent=30)
        self.assertTrue(self.ixia._capture_stopped)

    def test_batch_save_exports_once_and_maps_every_vport_exactly(self) -> None:
        interfaces = ["Ethernet3/36/1", "Ethernet3/36/2", "Ethernet3/36/3"]
        vports = [
            SimpleNamespace(
                href=f"/vport/{index}",
                Name=f"VPORT_BAG012.ASH6:ETHERNET3/36/{index}",
            )
            for index in range(1, 4)
        ]
        self.vports.find.return_value = vports
        saved_files = [
            f"captures/obs/VPORT_BAG012.ASH6-ETHERNET3-36-{index}_SW.cap"
            for index in range(1, 4)
        ]
        self.save_capture_files.return_value = saved_files

        result = self.ixia.save_packet_captures(
            vport_hrefs={
                interface: f"/vport/{index}"
                for index, interface in enumerate(interfaces, 1)
            },
            capture_name="observer_123",
        )

        self.assertEqual(result, dict(zip(interfaces, saved_files)))
        self.save_capture_files.assert_called_once_with("observer_123")

    def test_verify_packet_captures_active_requires_both_running_flags(self) -> None:
        active_capture = SimpleNamespace(
            IsCaptureRunning=True,
            IsControlCaptureRunning=True,
            ControlCaptureState="capturing",
        )
        inactive_capture = SimpleNamespace(
            IsCaptureRunning=True,
            IsControlCaptureRunning=False,
            ControlCaptureState="stopped",
        )
        vports = [
            SimpleNamespace(href="/vport/1", Capture=active_capture),
            SimpleNamespace(href="/vport/2", Capture=inactive_capture),
        ]
        self.vports.find.return_value = vports
        self.ixia._capture_stopped = False
        hrefs = {"Ethernet3/36/1": "/vport/1", "Ethernet3/36/2": "/vport/2"}

        with self.assertRaisesRegex(ValueError, "Ethernet3/36/2"):
            self.ixia.verify_packet_captures_active(hrefs)

        inactive_capture.IsControlCaptureRunning = True
        self.ixia.verify_packet_captures_active(hrefs)

    def test_verify_packet_captures_active_rejects_stop_latch(self) -> None:
        self.capture.IsCaptureRunning = True
        self.capture.IsControlCaptureRunning = True
        self.capture.ControlCaptureState = "capturing"
        self.vports.find.return_value = [self.vport]
        self.ixia._capture_stopped = True

        with self.assertRaisesRegex(ValueError, "stop_latch=True"):
            self.ixia.verify_packet_captures_active({"Ethernet3/36/1": "/vport/1"})

    def _set_up_capture_phase(self) -> list[SimpleNamespace]:
        self.ixia._install_request_deadline_wrapper = MagicMock()
        self.ixia._request_deadline_state = threading.local()
        self.ixia._bounded_apply_lock = threading.RLock()
        self.ixia._lifecycle_fence = IxiaLifecycleFence()
        self.ixia._session_quarantine_reason = None
        self.ixia._quarantined_session_identity = None
        self.ixia._scenario_quarantine_record = None
        self.ixia._packet_capture_phase = None
        self.ixia.force_take_port_ownership = False
        self.ixia.is_existing_session = False
        self.ixia.teardown_session = True
        self.ixia._remote_session_identity = MagicMock(
            return_value=("ixia.invalid", 27)
        )
        self.ixia._tracer = None
        self.ixia.get_port_identifier.side_effect = str.upper
        vports = [
            SimpleNamespace(
                href=f"/vport/{index}",
                Name=f"VPORT_BAG012.ASH6:ETHERNET3/36/{index}",
                Capture=SimpleNamespace(
                    IsCaptureRunning=False,
                    IsControlCaptureRunning=False,
                    ControlCaptureState="stopped",
                ),
            )
            for index in (1, 2, 3)
        ]
        self.vports.find.return_value = vports

        def set_running(running: bool) -> None:
            for vport in vports:
                vport.Capture.IsCaptureRunning = running
                vport.Capture.IsControlCaptureRunning = running

        def start() -> None:
            for vport in vports:
                self.assertEqual(vport.RxMode, "capture")
                self.assertTrue(vport.Capture.SoftwareEnabled)
                self.assertFalse(vport.Capture.HardwareEnabled)
            set_running(True)

        self.start_capture.side_effect = start
        self.ixia.ixnetwork.StopCapture = MagicMock(
            side_effect=lambda: set_running(False)
        )
        self.save_capture_files.side_effect = lambda name: [
            f"captures/{name}/VPORT_BAG012.ASH6-ETHERNET3-36-{index}_SW.cap"
            for index in (3, 1, 2)
        ]
        return vports

    def _start_three_port_phase(self, phase: str):
        return self.ixia.start_packet_capture_phase(
            "bag012.ash6",
            ["Ethernet3/36/1", "Ethernet3/36/2", "Ethernet3/36/3"],
            phase,
            timeout_seconds=10,
        )

    def test_drain_and_undrain_each_start_stop_and_export_once_for_three_ports(
        self,
    ) -> None:
        self._set_up_capture_phase()
        all_paths = set()
        phases = []
        for name in ("drain", "undrain"):
            phase = self._start_three_port_phase(name)
            # TAAC's runner-owned shared data may pickle a phase between steps.
            handle = pickle.loads(pickle.dumps(phase))
            paths = self.ixia.finish_packet_capture_phase(handle, timeout_seconds=10)
            self.assertEqual(
                {
                    f"Ethernet3/36/{index}": (
                        f"captures/{phase.export_name}/VPORT_BAG012.ASH6-ETHERNET3-36-{index}_SW.cap"
                    )
                    for index in (1, 2, 3)
                },
                paths,
            )
            all_paths.update(paths.values())
            phases.append(phase)
        with self.assertRaisesRegex(IxiaOperationStateError, "not active"):
            self.ixia.finish_packet_capture_phase(phases[0], timeout_seconds=10)
        self.assertEqual(len(all_paths), 6)
        self.assertEqual(self.start_capture.call_count, 2)
        self.assertEqual(self.ixia.ixnetwork.StopCapture.call_count, 2)
        self.assertEqual(self.save_capture_files.call_count, 2)

    def test_start_verifies_three_slow_ports_in_separate_budget(self) -> None:
        self._set_up_capture_phase()
        clock = 0.0
        read_timeouts = []
        send = MagicMock(return_value=SimpleNamespace(status_code=202))
        start = self.start_capture.side_effect
        verify = self.ixia.verify_packet_captures_active

        def slow_start() -> None:
            nonlocal clock
            clock += 85.0
            start()

        def slow_select(*_args, **kwargs):
            nonlocal clock
            read_timeouts.append(kwargs["timeout"])
            if kwargs["timeout"] < 29.7:
                raise TimeoutError("simulated IxNetwork select deadline")
            clock += 29.7
            return SimpleNamespace(status_code=202)

        send.side_effect = slow_select

        def verify_with_slow_selects(hrefs) -> None:
            for _ in range(7):
                self.ixia._send_with_deadline(send, (), {})
            verify(hrefs)

        self.start_capture.side_effect = slow_start
        with (
            patch(
                "neteng.test_infra.dne.taac.ixia.ixia.time.monotonic",
                side_effect=lambda: clock,
            ),
            patch.object(
                self.ixia,
                "verify_packet_captures_active",
                side_effect=verify_with_slow_selects,
            ),
        ):
            phase = self.ixia.start_packet_capture_phase(
                "bag012.ash6",
                ["Ethernet3/36/1", "Ethernet3/36/2", "Ethernet3/36/3"],
                "drain",
                timeout_seconds=90,
                verification_timeout_seconds=480,
            )
        self.assertEqual(3, len(phase.vport_hrefs))
        self.assertEqual([60.0] * 7, read_timeouts)
        self.start_capture.assert_called_once_with()
        self.assertIsNone(self.ixia._request_deadline_state.request_ceiling)
        self.assertFalse(self.ixia.session_quarantined)

    def test_verification_timeout_retains_session_without_reposting_start(self) -> None:
        self._set_up_capture_phase()
        timeout = IxiaOperationTimeoutError(
            "capture phase verification transport request timed out"
        )
        with patch.object(
            self.ixia, "verify_packet_captures_active", side_effect=timeout
        ):
            with self.assertRaises(IxiaOperationTimeoutError) as raised:
                self._start_three_port_phase("drain")
        self.assertIs(timeout, raised.exception)
        notes = " ".join(timeout.__notes__)
        self.assertIn("StartCapture returned; read-only capture verification", notes)
        self.assertIn("Do not repost StartCapture", notes)
        self.assertTrue(self.ixia.session_quarantined)
        self.assertIsNone(self.ixia._packet_capture_phase)
        with self.assertRaises(IxiaSessionQuarantinedError):
            self._start_three_port_phase("drain")
        self.start_capture.assert_called_once_with()
        self.ixia.ixnetwork.StopCapture.assert_not_called()

    def test_finish_verifies_slow_ports_outside_stop_and_export_budgets(self) -> None:
        self._set_up_capture_phase()
        phase = self._start_three_port_phase("drain")
        clock = [0.0]
        read_timeouts = []
        stop = self.ixia.ixnetwork.StopCapture.side_effect
        idle = self.ixia._require_capture_phase_idle
        save = self.save_capture_files.side_effect

        def slow_stop() -> None:
            clock[0] += 85.0
            stop()

        def slow_read(*_args, **kwargs):
            read_timeouts.append(kwargs["timeout"])
            if kwargs["timeout"] < 29.7:
                raise TimeoutError("simulated stopped-capture read deadline")
            clock[0] += 29.7
            return SimpleNamespace(status_code=200)

        def verify_stopped(vports) -> None:
            for _ in range(7):
                self.ixia._send_with_deadline(slow_read, (), {})
            idle(vports)

        def slow_save(name):
            clock[0] += 85.0
            return save(name)

        self.ixia.ixnetwork.StopCapture.side_effect = slow_stop
        self.save_capture_files.side_effect = slow_save
        with (
            patch(
                "neteng.test_infra.dne.taac.ixia.ixia.time.monotonic",
                side_effect=lambda: clock[0],
            ),
            patch.object(
                self.ixia, "_require_capture_phase_idle", side_effect=verify_stopped
            ),
        ):
            paths = self.ixia.finish_packet_capture_phase(
                phase, timeout_seconds=90, verification_timeout_seconds=480
            )
        self.assertEqual(3, len(set(paths.values())))
        self.assertEqual([60.0] * 7, read_timeouts)
        self.ixia.ixnetwork.StopCapture.assert_called_once_with()
        self.save_capture_files.assert_called_once_with(phase.export_name)
        self.assertIsNone(self.ixia._packet_capture_phase)
        self.assertIsNone(self.ixia._request_deadline_state.request_ceiling)
        self.assertFalse(self.ixia.session_quarantined)

    def test_finish_read_timeout_retains_phase_without_reposting_stop(self) -> None:
        self._set_up_capture_phase()
        phase = self._start_three_port_phase("drain")
        primary = IxiaOperationTimeoutError("stopped-capture read timed out")
        with patch.object(
            self.ixia, "_require_capture_phase_idle", side_effect=primary
        ):
            with self.assertRaises(IxiaOperationTimeoutError) as raised:
                self.ixia.finish_packet_capture_phase(
                    phase, timeout_seconds=90, verification_timeout_seconds=480
                )
        self.assertIs(primary, raised.exception)
        self.assertIs(phase, self.ixia._packet_capture_phase)
        self.assertTrue(self.ixia.session_quarantined)
        with self.assertRaises(IxiaSessionQuarantinedError):
            self.ixia.finish_packet_capture_phase(phase, timeout_seconds=90)
        self.ixia.ixnetwork.StopCapture.assert_called_once_with()
        self.save_capture_files.assert_not_called()

    def test_finish_verification_budget_does_not_extend_stop_or_export_deadline(
        self,
    ) -> None:
        for operation in ("stop", "export"):
            with self.subTest(operation=operation):
                self._set_up_capture_phase()
                phase = self._start_three_port_phase("drain")
                clock = [0.0]
                target = (
                    self.ixia.ixnetwork.StopCapture
                    if operation == "stop"
                    else self.save_capture_files
                )
                normal = target.side_effect

                def expire(*args, clock=clock, normal=normal):
                    clock[0] += 91.0
                    return normal(*args)

                target.side_effect = expire
                with patch(
                    "neteng.test_infra.dne.taac.ixia.ixia.time.monotonic",
                    side_effect=lambda clock=clock: clock[0],
                ):
                    with self.assertRaises(IxiaOperationTimeoutError):
                        self.ixia.finish_packet_capture_phase(
                            phase, timeout_seconds=90, verification_timeout_seconds=480
                        )
                self.assertIs(phase, self.ixia._packet_capture_phase)
                self.assertTrue(self.ixia.session_quarantined)
                self.ixia.ixnetwork.StopCapture.assert_called_once_with()
                if operation == "stop":
                    self.save_capture_files.assert_not_called()
                else:
                    self.save_capture_files.assert_called_once_with(phase.export_name)
                self.save_capture_files.reset_mock()

    def test_capture_phase_rejects_unowned_session_before_worker_or_rpc(self) -> None:
        for flag, value in (
            ("force_take_port_ownership", True),
            ("is_existing_session", True),
            ("teardown_session", False),
        ):
            with self.subTest(flag=flag):
                self._set_up_capture_phase()
                self.ixia._lifecycle_fence = IxiaLifecycleFence()
                setattr(self.ixia, flag, value)
                with self.assertRaisesRegex(IxiaOperationStateError, "run-owned"):
                    self._start_three_port_phase("drain")
                self.ixia._remote_session_identity.assert_not_called()
                self.vports.find.assert_not_called()
                self.start_capture.assert_not_called()
                self.assertIsNone(self.ixia._packet_capture_phase)
                self.assertFalse(self.ixia._lifecycle_fence.seal_for_cleanup())

    def test_capture_phase_rejects_missing_port_before_mutation(self) -> None:
        vports = self._set_up_capture_phase()
        self.vports.find.return_value = vports[:-1]
        with self.assertRaisesRegex(IxiaOperationStateError, "every session vport"):
            self._start_three_port_phase("drain")
        self.assertFalse(any(hasattr(vport, "RxMode") for vport in vports))
        self.start_capture.assert_not_called()

    def test_capture_phase_does_not_accept_inactive_control_capture(self) -> None:
        vports = self._set_up_capture_phase()
        start = self.start_capture.side_effect

        def drop_one_control_capture() -> None:
            start()
            vports[-1].Capture.IsControlCaptureRunning = "false"

        self.start_capture.side_effect = drop_one_control_capture
        with self.assertRaisesRegex(ValueError, "not active on every requested vport"):
            self._start_three_port_phase("drain")
        self.assertTrue(self.ixia.session_quarantined)
        with self.assertRaises(IxiaSessionQuarantinedError):
            self._start_three_port_phase("undrain")
        self.start_capture.assert_called_once_with()
        self.save_capture_files.assert_not_called()

    def test_capture_phase_will_not_stop_a_rebound_vport(self) -> None:
        vports = self._set_up_capture_phase()
        phase = self._start_three_port_phase("drain")
        vports[-1].href = "/vport/4"
        with self.assertRaisesRegex(IxiaOperationStateError, "identity changed"):
            self.ixia.finish_packet_capture_phase(phase, timeout_seconds=10)
        self.ixia.ixnetwork.StopCapture.assert_not_called()
        self.save_capture_files.assert_not_called()
        self.assertTrue(self.ixia.session_quarantined)

    def test_capture_export_502_never_invokes_automatic_recovery(self) -> None:
        self._set_up_capture_phase()
        self.ixia._attempt_inband_recovery = MagicMock(return_value=True)
        phase = self._start_three_port_phase("drain")
        self.save_capture_files.side_effect = RuntimeError("HTTP 502 Bad Gateway")
        with self.assertRaisesRegex(ValueError, "502 Bad Gateway"):
            self.ixia.finish_packet_capture_phase(phase, timeout_seconds=10)
        self.ixia._attempt_inband_recovery.assert_not_called()
        self.save_capture_files.assert_called_once_with(phase.export_name)
        self.assertTrue(self.ixia.session_quarantined)

    def test_capture_phase_never_substitutes_a_similarly_named_port_file(self) -> None:
        self._set_up_capture_phase()
        phase = self._start_three_port_phase("drain")
        self.save_capture_files.side_effect = None
        self.save_capture_files.return_value = [
            f"captures/{phase.export_name}/VPORT_BAG012.ASH6-ETHERNET3-36-{index}_SW.cap"
            for index in (1, 2, 30)
        ]
        with self.assertRaisesRegex(ValueError, "exactly one saved capture"):
            self.ixia.finish_packet_capture_phase(phase, timeout_seconds=10)
        self.ixia.ixnetwork.StopCapture.assert_called_once_with()
        self.save_capture_files.assert_called_once_with(phase.export_name)
        self.assertTrue(self.ixia.session_quarantined)

    def test_batch_save_rejects_missing_or_ambiguous_vport_file(self) -> None:
        self.vports.find.return_value = [self.vport]
        for saved_files in (
            ["captures/obs/OTHER_SW.cap"],
            [
                "captures/obs/VPORT_BAG012.ASH6-ETHERNET3-36-1_SW.cap",
                "captures/obs/VPORT_BAG012.ASH6-ETHERNET3-36-1_HW.cap",
            ],
        ):
            with self.subTest(saved_files=saved_files):
                self.save_capture_files.return_value = saved_files
                with self.assertRaisesRegex(ValueError, "exactly one"):
                    self.ixia.save_packet_captures(
                        vport_hrefs={"Ethernet3/36/1": "/vport/1"},
                        capture_name="observer_123",
                    )


class BgpSessionAddressBulkLookupTest(unittest.TestCase):
    def setUp(self) -> None:
        with patch.object(Ixia, "__init__", lambda self: None):
            self.ixia: Any = Ixia()
        self.ixia.logger = MagicMock()
        self.peer = SimpleNamespace(
            Name="EB-FA-V4",
            DutIp=SimpleNamespace(Values=["192.0.2.1", "192.0.2.3", "192.0.2.5"]),
            parent=SimpleNamespace(
                Address=SimpleNamespace(Values=["192.0.2.2", "192.0.2.4", "192.0.2.6"])
            ),
        )
        self.second_peer = SimpleNamespace(
            Name="EB-FA-V6",
            DutIp=SimpleNamespace(Values=["2001:db8::1", "2001:db8::3"]),
            parent=SimpleNamespace(
                Address=SimpleNamespace(Values=["2001:db8::2", "2001:db8::4"])
            ),
        )
        self.ixia.find_bgp_peers = MagicMock(return_value=[self.peer])

    def test_bulk_lookup_scans_once_and_returns_requested_slice(self) -> None:
        addresses = self.ixia.get_bgp_session_addresses_bulk(
            regex="EB-FA-V4",
            session_start_index=2,
            session_count=2,
        )
        self.assertEqual(
            addresses,
            [("192.0.2.4", "192.0.2.3"), ("192.0.2.6", "192.0.2.5")],
        )
        self.ixia.find_bgp_peers.assert_called_once_with("EB-FA-V4", False)

    def test_bulk_lookup_rejects_ambiguous_peer_regex(self) -> None:
        self.ixia.find_bgp_peers.return_value = [self.peer, self.peer]
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.ixia.get_bgp_session_addresses_bulk(
                regex="EB-FA",
                session_start_index=1,
                session_count=1,
            )

    def test_bulk_lookup_reports_one_based_out_of_range(self) -> None:
        with self.assertRaisesRegex(ValueError, "Session range 2-4"):
            self.ixia.get_bgp_session_addresses_bulk(
                regex="EB-FA-V4",
                session_start_index=2,
                session_count=3,
            )

    def test_multi_range_lookup_scans_once_and_preserves_request_order(self) -> None:
        self.ixia.find_bgp_peers.return_value = [self.second_peer, self.peer]

        addresses = self.ixia.get_bgp_session_address_ranges(
            [
                (r"^EB-FA-V4$", 2, 2),
                (r"^EB-FA-V6$", 1, 1),
            ]
        )

        self.assertEqual(
            addresses,
            [
                [("192.0.2.4", "192.0.2.3"), ("192.0.2.6", "192.0.2.5")],
                [("2001:db8::2", "2001:db8::1")],
            ],
        )
        self.ixia.find_bgp_peers.assert_called_once_with()

    def test_multi_range_lookup_contextualizes_ambiguous_regex(self) -> None:
        self.ixia.find_bgp_peers.return_value = [self.peer, self.second_peer]

        with self.assertRaisesRegex(ValueError, r"observer_groups\[0\].*exactly one"):
            self.ixia.get_bgp_session_address_ranges(
                [(r"^EB-FA-", 1, 1)],
                request_label="observer_groups",
            )

    def test_multi_range_lookup_contextualizes_out_of_range(self) -> None:
        self.ixia.find_bgp_peers.return_value = [self.peer, self.second_peer]

        with self.assertRaisesRegex(
            ValueError, r"observer_groups\[1\].*Session range 2-4"
        ):
            self.ixia.get_bgp_session_address_ranges(
                [
                    (r"^EB-FA-V6$", 1, 1),
                    (r"^EB-FA-V4$", 2, 3),
                ],
                request_label="observer_groups",
            )

    def test_multi_range_lookup_validates_all_requests_before_scan(self) -> None:
        with self.assertRaisesRegex(ValueError, r"observer_groups\[1\].*invalid regex"):
            self.ixia.get_bgp_session_address_ranges(
                [
                    (r"^EB-FA-V4$", 1, 1),
                    ("(", 1, 1),
                ],
                request_label="observer_groups",
            )

        self.ixia.find_bgp_peers.assert_not_called()
