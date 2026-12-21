# Copyright (c) Meta Platforms, Inc. and affiliates.

import re
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from taac.ixia.ixia import Ixia


def _ixia(pools: list[SimpleNamespace]) -> tuple[Ixia, MagicMock, MagicMock]:
    """Return an Ixia whose prefix pool lookup returns `pools`, plus its
    `get_prefix_pools` and `apply_changes` mocks."""
    with patch.object(Ixia, "__init__", lambda self: None):
        ixia = Ixia()
    get_prefix_pools = MagicMock(return_value=pools)
    apply_changes = MagicMock()
    ixia.logger = MagicMock()
    ixia.get_prefix_pools = get_prefix_pools
    ixia.apply_changes = apply_changes
    return ixia, get_prefix_pools, apply_changes


def _pool(name: str) -> tuple[SimpleNamespace, MagicMock]:
    """Return a prefix pool named `name` and the mock of its Active flag."""
    active = MagicMock()
    prop = SimpleNamespace(Name=f"{name}_route", Active=SimpleNamespace(Single=active))
    pool = SimpleNamespace(
        Name=name, BgpV6IPRouteProperty=SimpleNamespace(find=lambda: [prop])
    )
    return pool, active


class ActivateDeactivateBgpPrefixTest(unittest.TestCase):
    def test_prefix_pool_regex_withdraws_only_matching_pools(self) -> None:
        dc1, dc1_active = _pool("VIP_V6_DC1")
        dc2, dc2_active = _pool("VIP_V6_DC2")
        ixia, get_prefix_pools, apply_changes = _ixia([])
        # The IXIA lookup returns the pools whose name matches the regex.
        get_prefix_pools.side_effect = lambda regex: [
            pool for pool in (dc1, dc2) if re.search(regex, pool.Name)
        ]

        ixia.activate_deactivate_bgp_prefix(
            active=False, prefix_pool_name_regex="^VIP_V6_DC1$", require_match=True
        )

        get_prefix_pools.assert_called_once_with("^VIP_V6_DC1$")
        dc1_active.assert_called_once_with(value=False)
        dc2_active.assert_not_called()
        apply_changes.assert_called_once_with()

    def test_require_match_raises_without_pools(self) -> None:
        ixia, _get_prefix_pools, apply_changes = _ixia([])

        with self.assertRaises(ValueError):
            ixia.activate_deactivate_bgp_prefix(
                active=False, prefix_pool_name_regex="^NONE$", require_match=True
            )
        apply_changes.assert_not_called()

    def test_no_match_without_require_match_is_a_no_op(self) -> None:
        ixia, _get_prefix_pools, apply_changes = _ixia([])

        ixia.activate_deactivate_bgp_prefix(
            active=True, prefix_pool_name_regex="^NONE$"
        )
        apply_changes.assert_called_once_with()
