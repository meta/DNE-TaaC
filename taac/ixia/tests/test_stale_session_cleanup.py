# Copyright (c) Meta Platforms, Inc. and affiliates.

import logging
import threading
import unittest
from collections.abc import Iterator
from dataclasses import dataclass
from types import SimpleNamespace
from typing import NoReturn
from unittest.mock import patch

from ixia.ixia import types as ixia_types
from ixnetwork_restpy.assistants.sessions.sessionassistant import SessionAssistant
from ixnetwork_restpy.testplatform.sessions.sessions import Sessions
from ixnetwork_restpy.testplatform.testplatform import TestPlatform
from taac.ixia.ixia import (
    Ixia,
    IxiaLifecycleFence,
    IxiaSessionRemovalError,
    remove_session,
)

DUT = "gtsw007.l1001.c085.ash6"
CHASSIS = "2401:db00:2066:31fb::3023"
DUT_PORT = f"{CHASSIS};1;37"


@dataclass
class _Session:
    Id: int
    Name: str
    locations: tuple[str, ...] = ()

    @property
    def Ixnetwork(self) -> SimpleNamespace:
        vports = [SimpleNamespace(Location=location) for location in self.locations]
        return SimpleNamespace(Vport=SimpleNamespace(find=lambda: vports))


class _Sessions(Sessions):
    """Sessions of an API server kept in memory."""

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


class _PortMapReached(Exception):
    pass


class _PortMapSessionAssistant(SessionAssistant):
    def __init__(self) -> None:
        pass

    def PortMapAssistant(self) -> NoReturn:
        raise _PortMapReached


def _ixia(session_name: str, reserved: frozenset[str]) -> Ixia:
    with patch.object(Ixia, "__init__", lambda self: None):
        ixia = Ixia()
    ixia.logger = logging.getLogger(__name__)
    ixia.is_uhd_chassis = False
    ixia.session_id = 10
    ixia.session_name = session_name
    ixia.reserved_hostnames = reserved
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
            ixia._remove_stale_sessions(_port_configs())

    def test_removes_only_an_earlier_run_of_this_test_on_reserved_ports(self) -> None:
        own = _Session(10, "root:GTSW_CONFIG:4c", (DUT_PORT,))
        expanded = "2401:db00:2066:31fb:0:0:0:3023;1;39"
        stale = _Session(2777, "root:GTSW_CONFIG:7a", (expanded,))
        other_test = _Session(2778, "root:OTHER_CONFIG:7a", (DUT_PORT,))
        human = _Session(2779, "alice:GTSW_CONFIG:7a", (DUT_PORT,))
        other_ports = _Session(2780, "root:GTSW_CONFIG:9b", (f"{CHASSIS};1;5",))
        test_platform = _TestPlatform([own, stale, other_test, human, other_ports])

        self._run(_ixia("root:GTSW_CONFIG:4c", frozenset({DUT})), test_platform)

        self.assertEqual(test_platform.live, [own, other_test, human, other_ports])

    def test_leaves_a_session_on_ports_of_an_unreserved_dut(self) -> None:
        stale = _Session(2777, "root:GTSW_CONFIG:7a", (DUT_PORT,))
        test_platform = _TestPlatform([stale])

        self._run(_ixia("root:GTSW_CONFIG:4c", frozenset({"other"})), test_platform)

        self.assertEqual(test_platform.live, [stale])

    def test_leaves_a_session_that_also_holds_ports_outside_this_run(self) -> None:
        stale = _Session(2777, "root:GTSW_CONFIG:7a", (DUT_PORT, f"{CHASSIS};1;5"))
        test_platform = _TestPlatform([stale])

        self._run(_ixia("root:GTSW_CONFIG:4c", frozenset({DUT})), test_platform)

        self.assertEqual(test_platform.live, [stale])

    def test_cleanup_failure_does_not_stop_port_assignment(self) -> None:
        ixia = _ixia("root:GTSW_CONFIG:4c", frozenset({DUT}))
        ixia.session = _PortMapSessionAssistant()
        with patch.object(
            ixia,
            "_remove_stale_sessions",
            side_effect=IxiaSessionRemovalError("still exists"),
        ):
            with self.assertRaises(_PortMapReached):
                ixia.assign_ports(_port_configs())

    def test_does_nothing_when_the_name_carries_no_group_prefix(self) -> None:
        ixia = _ixia("root:CONFIG_NAME_TRUNCATED_AT_SIXTY_FOUR", frozenset({DUT}))
        with patch.object(ixia, "_independent_test_platform") as test_platform:
            ixia._remove_stale_sessions(_port_configs())
        test_platform.assert_not_called()


class RemoveSessionTest(unittest.TestCase):
    def test_refuses_a_session_whose_name_differs(self) -> None:
        session = _Session(2777, "root:GTSW_CONFIG:7a")
        test_platform = _TestPlatform([session])
        with self.assertRaisesRegex(IxiaSessionRemovalError, "Refusing"):
            remove_session(test_platform, 2777, "root:GTSW_CONFIG:4c")
        self.assertEqual(test_platform.live, [session])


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
