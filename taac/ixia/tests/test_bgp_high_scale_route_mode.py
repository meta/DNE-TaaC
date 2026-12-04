# Copyright (c) Meta Platforms, Inc. and affiliates.

import typing as t
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from taac.ixia.ixia import Ixia


class _GlobalMultivalue:
    """Behavioral fake of one per-port IxNetwork global Multivalue."""

    def __init__(self, values: list[str], *, update_on_write: bool = True) -> None:
        self._values = values
        self.update_on_write = update_on_write
        self.single_calls: list[object] = []

    @property
    def PatternType(self) -> str:
        return "singleValue"

    @property
    def Pattern(self) -> str:
        return self._values[0]

    @property
    def Values(self) -> list[str]:
        return list(self._values)

    def Single(self, *, value: object) -> None:
        self.single_calls.append(value)
        if self.update_on_write:
            self._values = [str(value).lower()] * len(self._values)


def _ixia(
    *, enabled: bool, v4: _GlobalMultivalue, v6: _GlobalMultivalue
) -> tuple[Ixia, list[str]]:
    with patch.object(Ixia, "__init__", lambda self: None):
        ixia = Ixia()
    calls: list[str] = []
    ixia.logger = MagicMock()
    ixia._tracer = None
    ixia.teardown_session = True
    ixia.bgp_high_scale_route_mode = enabled
    ixia.ixnetwork = t.cast(
        t.Any,
        SimpleNamespace(
            Globals=SimpleNamespace(
                Topology=SimpleNamespace(
                    BgpIpv4Peer=SimpleNamespace(HighScaleRouteMode=v4),
                    BgpIpv6Peer=SimpleNamespace(HighScaleRouteMode=v6),
                )
            ),
            StartAllProtocols=lambda Arg1: calls.append(f"start:{Arg1}"),
        ),
    )
    return ixia, calls


class BgpHighScaleRouteModeTest(unittest.TestCase):
    def test_disabled_leaves_globals_untouched_and_starts_protocols(self) -> None:
        v4, v6 = _GlobalMultivalue(["false"] * 3), _GlobalMultivalue(["false"] * 3)
        ixia, calls = _ixia(enabled=False, v4=v4, v6=v6)

        ixia.start_protocols()

        self.assertEqual(["start:sync"], calls)
        self.assertEqual([], v4.single_calls)
        self.assertEqual([], v6.single_calls)

    def test_enabled_sets_both_families_before_starting_protocols(self) -> None:
        v4, v6 = _GlobalMultivalue(["false"] * 3), _GlobalMultivalue(["false"] * 3)
        ixia, calls = _ixia(enabled=True, v4=v4, v6=v6)

        ixia.start_protocols()

        self.assertEqual([True], v4.single_calls)
        self.assertEqual([True], v6.single_calls)
        self.assertEqual(["true"] * 3, v4.Values)
        self.assertEqual(["start:sync"], calls)

    def test_already_enabled_is_not_rewritten(self) -> None:
        v4, v6 = _GlobalMultivalue(["true"] * 3), _GlobalMultivalue(["true"] * 3)
        ixia, calls = _ixia(enabled=True, v4=v4, v6=v6)

        ixia.start_protocols()

        self.assertEqual([], v4.single_calls)
        self.assertEqual([], v6.single_calls)
        self.assertEqual(["start:sync"], calls)

    def test_readback_that_stays_disabled_fails_before_protocols_start(self) -> None:
        v4 = _GlobalMultivalue(["false"] * 3, update_on_write=False)
        v6 = _GlobalMultivalue(["false"] * 3)
        ixia, calls = _ixia(enabled=True, v4=v4, v6=v6)

        with self.assertRaisesRegex(RuntimeError, "BgpIpv4Peer HighScaleRouteMode"):
            ixia.start_protocols()

        self.assertEqual([True], v4.single_calls)
        self.assertEqual([], calls)
