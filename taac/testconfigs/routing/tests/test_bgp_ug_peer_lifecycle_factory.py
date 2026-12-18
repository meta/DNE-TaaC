# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.
# pyre-unsafe
"""Construction test for the Spec 2.2 Peer Lifecycle (TC2) UG TestConfig.

Exercises the full factory build on EB03_LAB_ASH6, which
also constructs all three 2.2 playbooks -- catching any bad step/health-check
kwarg at test time rather than at runtime discovery.
"""

import json
import unittest

from taac.abstractions.physical_inventory import EB03_LAB_ASH6
from taac.testconfigs.routing.factories.qual_bgp_update_group.tc2_peer_lifecycle import (
    create_bgp_ug_peer_lifecycle_test_config,
)


class BgpUgPeerLifecycleFactoryTest(unittest.TestCase):
    def test_constructs_with_expected_name_and_playbooks(self) -> None:
        config = create_bgp_ug_peer_lifecycle_test_config(EB03_LAB_ASH6)
        # --test-config resolves against .name; must match the sibling UG
        # convention (e.g. EB03_LAB_ASH6_BGP_UG_EDGE_CASES_TEST), NOT the
        # _derive_test_config_name form.
        self.assertEqual(config.name, "EB03_LAB_ASH6_BGP_UG_PEER_LIFECYCLE_TEST")
        # 2.2.1 + 2.2.2 + 2.2.3 are all wired; select with --regex at runtime.
        self.assertEqual(
            [pb.name for pb in config.playbooks],
            [
                "bgp_ug_peer_down_remaining_unaffected",
                "bgp_ug_peer_reconnect_shadow_rib",
                "bgp_ug_sustained_group_membership_churn",
            ],
        )
        for playbook in config.playbooks:
            capacity_checks = [
                check
                for check in playbook.prechecks or []
                if check.check_id == "startup_hardware_capacity_baseline"
            ]
            self.assertEqual(1, len(capacity_checks), playbook.name)
            check_params = capacity_checks[0].check_params
            assert check_params is not None and check_params.json_params is not None
            payload = json.loads(check_params.json_params)
            self.assertEqual(25_000, payload["fec_threshold"], playbook.name)
            self.assertFalse(payload["check_ecmp_levels"], playbook.name)


if __name__ == "__main__":
    unittest.main()
