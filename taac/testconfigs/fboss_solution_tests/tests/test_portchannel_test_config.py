# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

import json
import typing as t
import unittest

from taac.testconfigs.fboss_solution_tests.portchannel_test_config import (
    FAN_FAN_LAG_TEST_CONFIG,
    KODIAK3_CI_CD_LAG_TEST_CONFIG,
)
from taac.test_as_a_config import types as taac_types

_BGP_CONFIGS = {"bgpcpp", "bgp", "bgpcpp_softdrain", "bgpcpp_drain"}


def _bgp_register_params(config: taac_types.TestConfig) -> list[dict[str, t.Any]]:
    params = [
        json.loads(task.params.json_params)
        for task in config.setup_tasks or []
        if task.task_name == "coop_register_patcher"
        and task.params.json_params is not None
    ]
    return [
        p
        for p in params
        if p.get("config_name") in _BGP_CONFIGS
        or set(p.get("config_names") or []) & _BGP_CONFIGS
    ]


class PortchannelTestConfigTest(unittest.TestCase):
    def test_bgp_patchers_reach_softdrain_on_drainable_hosts(self) -> None:
        """Every BGP patcher on the FX devices also goes to bgpcpp_softdrain, so
        the peers registered there never name a missing peer group or policy."""
        params = _bgp_register_params(FAN_FAN_LAG_TEST_CONFIG)
        self.assertGreater(len(params), 0)
        for p in params:
            with self.subTest(patcher=p["patcher_name"], host=p["hostname"]):
                self.assertNotIn("config_name", p)
                self.assertEqual(p["config_names"], ["bgpcpp", "bgpcpp_softdrain"])

    def test_both_lag_configs_cover_the_same_bgp_patchers(self) -> None:
        """The KODIAK3 config is built by the same function, so it registers the
        same BGP patchers in the same configs."""
        for config in (KODIAK3_CI_CD_LAG_TEST_CONFIG, FAN_FAN_LAG_TEST_CONFIG):
            with self.subTest(config=config.name):
                for p in _bgp_register_params(config):
                    self.assertIn("bgpcpp_softdrain", p["config_names"])
