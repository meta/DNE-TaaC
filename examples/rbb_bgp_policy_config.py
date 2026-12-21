# Copyright (c) Meta Platforms, Inc. and affiliates.
"""Run the RBB BGP policy lifecycle suite.

Set TAAC_RBB_LOG_ROUTE_VALUES=1 for a standalone verification report. When
using the Docker launcher, set TAAC_RBB_EVIDENCE_UID to the host user's numeric
UID so they can read the private report from the shared /tmp directory.
"""

from taac.testconfigs.routing.factories.qual_rbb.rbb_bgp_policy_test_config import (
    create_rbb_bgp_policy_test_config,
)

test_config = create_rbb_bgp_policy_test_config()
