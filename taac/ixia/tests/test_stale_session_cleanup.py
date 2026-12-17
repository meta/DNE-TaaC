# Copyright (c) Meta Platforms, Inc. and affiliates.

import logging
import threading
import unittest
from collections.abc import Iterator
from dataclasses import dataclass
from types import SimpleNamespace
from unittest.mock import patch

from ixia.ixia import types as ixia_types
from ixnetwork_restpy.assistants.sessions.sessionassistant import SessionAssistant
from ixnetwork_restpy.errors import IxNetworkError
from ixnetwork_restpy.testplatform.sessions.sessions import Sessions
from ixnetwork_restpy.testplatform.testplatform import TestPlatform
from taac.ixia.ixia import (
    Ixia,
    IxiaLifecycleFence,
    IxiaSessionRemovalError,
    remove_session,
)
from taac.utils.oss_taac_constants import (
    IxiaSessionUnavailableError,
)

DUT = "gtsw007.l1001.c085.ash6"
CHASSIS = "2401:db00:2066:31fb::3023"
DUT_PORT = f"{CHASSIS};1;37"
ABNORMALLY_STOPPED = "ABNORMALLY STOPPED"


@dataclass
class _Session:
    Id: int
    Name: str
    locations: tuple[str, ...] = ()
    State: str = "ACTIVE"
    stuck: bool = False
    remove_raises: bool = False

    @property
    def Ixnetwork(self) -> SimpleNamespace:
        vports = [SimpleNamespace(Location=location) for location in self.locations]
        return SimpleNamespace(Vport=SimpleNamespace(find=lambda: vports))


class _Sessions(Sessions):
    """Sessions of an API server kept in memory. Like IxNetwork, stopping
    removes only an active session and DELETE only a stopped one."""

    def __init__(self, live: list[_Session], found: list[_Session]) -> None:
        self.live = live
        self.found = found

    def __len__(self) -> int:
        return len(self.found)

    def __iter__(self) -> Iterator["_Sessions"]:
        return (_Sessions(self.live, [session]) for session in self.found)

    @property
    def Id(self) -> int:
        return self.found[0].Id

    @property
    def State(self) -> str:
        return self.found[0].State

    @property
    def Ixnetwork(self) -> SimpleNamespace:
        return self.found[0].Ixnetwork

    @property
    def Name(self) -> str:
        return self.found[0].Name

    @Name.setter
    def Name(self, value: str) -> None:
        self.found[0].Name = value

    def find(self, Id: int | None = None, Name: str | None = None) -> "_Sessions":
        return _Sessions(self.live, [s for s in self.live if Id in (None, s.Id)])

    def remove(self) -> None:
        for session in self.found:
            if session.State == "ACTIVE" and not session.stuck:
                self.live.remove(session)
            if session.remove_raises:
                raise TypeError("exceptions must derive from BaseException")

    def _delete(self) -> None:
        for session in self.found:
            if session.State != "ACTIVE" and not session.stuck:
                self.live.remove(session)


class _TestPlatform(TestPlatform):
    def __init__(self, live: list[_Session]) -> None:
        self.live = live

    @property
    def Sessions(self) -> _Sessions:
        return _Sessions(self.live, list(self.live))


class _SessionAssistant(SessionAssistant):
    def __init__(self, session: _Sessions) -> None:
        self._session = session

    @property
    def Session(self) -> _Sessions:
        return self._session


class _SessionCreated(Exception):
    pass


class _EndedGroups:
    """Basset as the sweep sees it: groups whose reservations all ended."""

    def __init__(self, ended: set[str]) -> None:
        self.ended = ended
        self.asked: list[tuple[str, str]] = []

    def __call__(self, unixname: str, group_prefix: str) -> bool:
        self.asked.append((unixname, group_prefix))
        return group_prefix in self.ended


def _ixia(
    reserved: frozenset[str] = frozenset({DUT}),
    ended_groups: _EndedGroups | None = None,
) -> Ixia:
    with patch.object(Ixia, "__init__", lambda self: None):
        ixia = Ixia()
    ixia.logger = logging.getLogger(__name__)
    ixia.is_uhd_chassis = False
    ixia.session_id = None
    ixia.session_name = "root:GTSW_CONFIG:4c"
    ixia.reserved_hostnames = reserved
    ixia.group_reservation_ended = ended_groups or _EndedGroups(set())
    ixia.ixia_config = ixia_types.IxiaConfig(port_configs=_port_configs())
    return ixia


def _port_configs() -> list[ixia_types.PortConfig]:
    return [
        ixia_types.PortConfig(
            port_name=f"{DUT}:eth1/1/{port}",
            phy_port_config=ixia_types.PhyPortConfig(
                chassis_ip=CHASSIS, slot_number=1, port_number=36 + port
            ),
        )
        for port in (1, 3)
    ]


class RemoveStaleSessionsTest(unittest.TestCase):
    def _run(self, ixia: Ixia, test_platform: _TestPlatform) -> None:
        with patch.object(
            ixia, "_independent_test_platform", return_value=test_platform
        ):
            ixia._remove_stale_sessions()

    def test_removes_an_earlier_run_of_this_test_on_reserved_ports(self) -> None:
        own = _Session(10, "root:GTSW_CONFIG:4c", (DUT_PORT,))
        expanded = "2401:db00:2066:31fb:0:0:0:3023;1;39"
        stale = _Session(2777, "root:GTSW_CONFIG:7a", (expanded,))
        other_test = _Session(2778, "root:OTHER_CONFIG:7a", (DUT_PORT,))
        human = _Session(2779, "alice:GTSW_CONFIG:7a", (DUT_PORT,))
        other_ports = _Session(2780, "root:GTSW_CONFIG:9b", (f"{CHASSIS};1;5",))
        test_platform = _TestPlatform([own, stale, other_test, human, other_ports])

        self._run(_ixia(), test_platform)

        self.assertEqual(test_platform.live, [own, other_test, human, other_ports])

    def test_a_run_that_keeps_its_session_removes_an_earlier_run(self) -> None:
        ixia = _ixia()
        ixia.session_name = "root:GTSW_CONFIG:4c:kept"
        stale = _Session(2777, "root:GTSW_CONFIG:7a", (DUT_PORT,))
        test_platform = _TestPlatform([stale])

        self._run(ixia, test_platform)

        self.assertEqual(test_platform.live, [])

    def test_leaves_a_session_on_ports_of_an_unreserved_dut(self) -> None:
        stale = _Session(2777, "root:GTSW_CONFIG:7a", (DUT_PORT,))
        test_platform = _TestPlatform([stale])

        self._run(_ixia(reserved=frozenset({"other"})), test_platform)

        self.assertEqual(test_platform.live, [stale])

    def test_leaves_a_session_that_also_holds_ports_outside_this_run(self) -> None:
        stale = _Session(2777, "root:GTSW_CONFIG:7a", (DUT_PORT, f"{CHASSIS};1;5"))
        test_platform = _TestPlatform([stale])

        self._run(_ixia(), test_platform)

        self.assertEqual(test_platform.live, [stale])

    def test_removes_taac_sessions_whose_group_reservation_ended(self) -> None:
        ended = _Session(2801, "root:FSW_QOS_CONFIG:5b237e6b")
        live = _Session(2802, "root:FSW_QOS_CONFIG:bcdf32be")
        unknown = _Session(2803, "alice:debugging:12345678")
        truncated = _Session(
            2804, "root:A_TEST_CONFIG_NAME_LONG_ENOUGH_TO_CUT_THE_GROUP:4c"
        )
        person = _Session(2805, "IxNetwork Test 2805")
        ended_groups = _EndedGroups({"5b237e6b"})
        test_platform = _TestPlatform([ended, live, unknown, truncated, person])

        self._run(_ixia(ended_groups=ended_groups), test_platform)

        self.assertEqual(test_platform.live, [live, unknown, truncated, person])
        self.assertEqual(
            ended_groups.asked,
            [("root", "5b237e6b"), ("root", "bcdf32be"), ("alice", "12345678")],
        )

    def test_removes_abnormally_stopped_sessions(self) -> None:
        own = _Session(10, "root:GTSW_CONFIG:4c", State=ABNORMALLY_STOPPED)
        dead = _Session(2901, "IxNetwork Test 2901", State=ABNORMALLY_STOPPED)
        stopped = _Session(2902, "IxNetwork Test 2902", State="STOPPED")
        running = _Session(2903, "IxNetwork Test 2903")
        test_platform = _TestPlatform([own, dead, stopped, running])

        self._run(_ixia(), test_platform)

        self.assertEqual(test_platform.live, [own, stopped, running])

    def test_leaves_a_session_a_run_kept_on_purpose(self) -> None:
        kept = _Session(2801, "root:FSW_QOS_CONFIG:5b237e6b:kept")
        ended_groups = _EndedGroups({"5b237e6b"})
        test_platform = _TestPlatform([kept])

        self._run(_ixia(ended_groups=ended_groups), test_platform)

        self.assertEqual(test_platform.live, [kept])
        self.assertEqual(ended_groups.asked, [])

    def test_a_failed_removal_does_not_stop_the_others(self) -> None:
        stuck = _Session(
            2901, "IxNetwork Test 2901", State=ABNORMALLY_STOPPED, stuck=True
        )
        dead = _Session(2902, "IxNetwork Test 2902", State=ABNORMALLY_STOPPED)
        test_platform = _TestPlatform([stuck, dead])

        with self.assertLogs(__name__, logging.WARNING) as logs:
            self._run(_ixia(), test_platform)

        self.assertEqual(test_platform.live, [stuck])
        self.assertIn("Could not remove session 2901", logs.output[0])
        self.assertIn("Removed session 2902", logs.output[1])


class ConnectTest(unittest.TestCase):
    def setUp(self) -> None:
        self.ixia = _ixia()
        self.ixia.primary_chassis_ip = CHASSIS
        self.ixia.cleanup_config = True
        self.ixia.is_existing_session = False
        self.ixia.username = "admin"
        self.ixia.password = "password"
        self.ixia.ApiKey = None
        self.ixia.ixia_recovery = None
        self.ixia._ixia_recovery_attempts_remaining = 0
        self.create_session = self.enterContext(
            patch(
                "neteng.test_infra.dne.taac.ixia.ixia.IxnSessionAssistant",
                side_effect=_SessionCreated,
            )
        )

    def test_cleanup_failure_does_not_stop_session_creation(self) -> None:
        with (
            patch.object(
                self.ixia,
                "_remove_stale_sessions",
                side_effect=IxNetworkError("Cannot list sessions"),
            ),
            self.assertRaises(IxiaSessionUnavailableError) as raised,
        ):
            self.ixia._connect()

        self.assertIsInstance(raised.exception.__cause__, _SessionCreated)
        self.create_session.assert_called_once()

    def test_oss_removes_nothing(self) -> None:
        with (
            patch("neteng.test_infra.dne.taac.ixia.ixia.TAAC_OSS", True),
            patch.object(self.ixia, "_remove_stale_sessions") as remove_stale,
            self.assertRaises(IxiaSessionUnavailableError),
        ):
            self.ixia._connect()

        remove_stale.assert_not_called()

    def test_reconnecting_to_its_session_removes_nothing(self) -> None:
        self.ixia.session_id = 2795
        with (
            patch.object(self.ixia, "_remove_stale_sessions") as remove_stale,
            self.assertRaises(IxiaSessionUnavailableError),
        ):
            self.ixia._connect()

        remove_stale.assert_not_called()


class RemoveSessionTest(unittest.TestCase):
    def test_refuses_a_session_whose_name_differs(self) -> None:
        session = _Session(2777, "root:GTSW_CONFIG:7a")
        test_platform = _TestPlatform([session])
        with self.assertRaisesRegex(IxiaSessionRemovalError, "Refusing"):
            remove_session(test_platform, 2777, "root:GTSW_CONFIG:4c")
        self.assertEqual(test_platform.live, [session])

    def test_checks_the_server_when_restpy_raises_on_stop(self) -> None:
        session = _Session(2777, "root:GTSW_CONFIG:7a", remove_raises=True)
        test_platform = _TestPlatform([session])

        remove_session(test_platform, 2777, "root:GTSW_CONFIG:7a")

        self.assertEqual(test_platform.live, [])

    def test_reports_a_session_restpy_failed_to_stop(self) -> None:
        session = _Session(2777, "root:GTSW_CONFIG:7a", stuck=True, remove_raises=True)
        test_platform = _TestPlatform([session])

        with self.assertRaisesRegex(IxiaSessionRemovalError, "still exists"):
            remove_session(test_platform, 2777, "root:GTSW_CONFIG:7a")

    def test_deletes_a_stopped_session_that_stopping_leaves(self) -> None:
        session = _Session(2901, "IxNetwork Test 2901", State=ABNORMALLY_STOPPED)
        test_platform = _TestPlatform([session])

        remove_session(test_platform, 2901, "IxNetwork Test 2901")

        self.assertEqual(test_platform.live, [])


class RemoveStatisticsRetainedSessionTest(unittest.TestCase):
    def setUp(self) -> None:
        with patch.object(Ixia, "__init__", lambda self: None):
            self.ixia = Ixia()
        self.ixia.logger = logging.getLogger(__name__)
        self.ixia.is_uhd_chassis = False
        self.ixia.is_existing_session = False
        self.ixia.teardown_session = True
        self.ixia._teardown_complete = False
        self.ixia._request_deadline_state = threading.local()
        self.ixia._scenario_quarantine_state_lock = threading.RLock()
        self.ixia._session_quarantine_reason = None
        self.ixia._scenario_quarantine_record = None
        self.ixia._scenario_quarantine_pending = threading.Event()
        self.fence = IxiaLifecycleFence()
        self.ixia._lifecycle_fence = self.fence
        self.own = _Session(2777, "root:GTSW_CONFIG:4c")
        self.test_platform = _TestPlatform([self.own])
        self.ixia.session = _SessionAssistant(
            _Sessions(self.test_platform.live, [self.own])
        )
        self.enterContext(
            patch.object(
                self.ixia,
                "_independent_test_platform",
                return_value=self.test_platform,
            )
        )

    def test_teardown_removes_a_session_only_statistics_retain(self) -> None:
        self.fence.retain("statistics", statistics_only=True)

        self.ixia.tear_down()

        self.assertEqual(self.test_platform.live, [])
        self.assertTrue(self.ixia.teardown_complete)
        self.assertTrue(self.ixia.remove_statistics_retained_session())

    def test_keeps_a_session_another_cause_retains(self) -> None:
        self.fence.retain("statistics", statistics_only=True)
        self.fence.retain("EBB-14 cleanup ORIGIN restoration could not be verified")

        self.assertFalse(self.ixia.remove_statistics_retained_session())
        self.assertEqual(self.test_platform.live, [self.own])

    def test_keeps_a_session_while_a_worker_is_active(self) -> None:
        with self.assertRaises(RuntimeError):
            with self.fence.worker():
                self.fence.retain("statistics", statistics_only=True)
                self.assertFalse(self.ixia.remove_statistics_retained_session())
        self.assertEqual(self.test_platform.live, [self.own])

    def test_keeps_a_retained_session_this_run_did_not_create(self) -> None:
        self.ixia.is_existing_session = True
        self.fence.retain("statistics", statistics_only=True)

        self.assertFalse(self.ixia.remove_statistics_retained_session())
        self.assertEqual(self.test_platform.live, [self.own])
