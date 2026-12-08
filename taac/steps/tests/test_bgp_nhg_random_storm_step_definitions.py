# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

import json
import typing as t
import unittest

from taac.steps.step_definitions import (
    create_bgp_nhg_random_storm_step,
)
from taac.test_as_a_config import types as taac_types


def _ixia_items() -> dict[str, dict[str, t.Any]]:
    return {
        afi: {
            "logical_device_group": f"dg_ebgp_{suffix}",
            "logical_route_advertisement": f"dg_ebgp_{suffix}_routes",
            "device_group_item": f"DEVICE_GROUP_{afi.upper()}_EBGP",
            "peer_item": f"BGP_PEER_{afi.upper()}_EBGP",
            "route_item": f"PREFIX_POOL_{afi.upper()}_EBGP",
            "expected_peer_count": 140,
            "expected_routes_per_peer": 1000,
            "target_prefix_count": 1000,
        }
        for afi, suffix in (("ipv4", "v4"), ("ipv6", "v6"))
    }


def _params(step: taac_types.Step) -> dict[str, t.Any]:
    params = step.step_params
    return json.loads((params.json_params if params else None) or "{}")


class BgpNhgRandomStormStepDefinitionsTest(unittest.TestCase):
    def _step(self, **budgets: t.Any) -> taac_types.Step:
        return create_bgp_nhg_random_storm_step(
            hostname="nrqeb009.ash6",
            ixia_items_by_afi=_ixia_items(),
            target_membership_width=25,
            minimum_distinct_memberships_per_afi=1000,
            **budgets,
        )

    def test_omitted_ixia_budgets_keep_the_step_defaults(self) -> None:
        params = _params(self._step())

        self.assertEqual("bgp_nhg_random_storm", params["custom_step_name"])
        self.assertNotIn("ixia_apply_timeout_seconds", params)
        self.assertNotIn("ixia_operation_timeout_seconds", params)

    def test_ixia_budgets_are_serialized(self) -> None:
        params = _params(
            self._step(
                ixia_apply_timeout_seconds=360,
                ixia_operation_timeout_seconds=540,
            )
        )

        self.assertEqual(360, params["ixia_apply_timeout_seconds"])
        self.assertEqual(540, params["ixia_operation_timeout_seconds"])

    def test_ixia_budgets_must_be_positive_integers(self) -> None:
        for budgets in (
            {"ixia_apply_timeout_seconds": 0},
            {"ixia_apply_timeout_seconds": True},
            {"ixia_operation_timeout_seconds": 540.0},
        ):
            with self.subTest(budgets=budgets):
                with self.assertRaisesRegex(
                    ValueError, "IXIA budgets must be positive integers"
                ):
                    self._step(**budgets)

    def test_entry_stage_prefix_count_is_serialized_only_when_set(self) -> None:
        self.assertNotIn("entry_stage_prefix_count", _params(self._step()))
        self.assertEqual(
            150,
            _params(self._step(entry_stage_prefix_count=150))[
                "entry_stage_prefix_count"
            ],
        )
        for value in (0, True, 1.5):
            with self.subTest(value=value):
                with self.assertRaisesRegex(
                    ValueError, "entry_stage_prefix_count must be a positive integer"
                ):
                    self._step(entry_stage_prefix_count=value)

    def test_epoch_budget_must_exceed_the_apply_budget(self) -> None:
        with self.assertRaisesRegex(
            ValueError,
            "ixia_operation_timeout_seconds must exceed ixia_apply_timeout_seconds",
        ):
            self._step(
                ixia_apply_timeout_seconds=360,
                ixia_operation_timeout_seconds=360,
            )
