# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.
# pyre-unsafe
"""CTE UCMP feature testconfigs (ad-hoc — not on the CICD conveyor).

This is an ``adhoc_`` lifecycle binding module. Both TestConfigs and their
Python constant names are grandfathered from
``testconfigs/routing/test_config_cte_ucmp{,_stand_alone}.py`` (Wave 2C
hierarchical move only). The internal ``TestConfig.name`` field is preserved
verbatim via the factory ``name=`` kwarg so the golden manifest stays
byte-wise identical.

External consumers import from this member module directly; see
``fbcode/neteng/test_infra/routing_qualification/docs/taac/TESTCONFIGS.md``.
"""

from taac.abstractions.physical_inventory import (
    CTE_UCMP_QZD_PHYSICAL_INVENTORY,
    CTE_UCMP_RSW_STAND_ALONE_PHYSICAL_INVENTORY,
    CTE_UCMP_SSW_QZR_STAND_ALONE_PHYSICAL_INVENTORY,
    CTE_UCMP_SSW_STAND_ALONE_PHYSICAL_INVENTORY,
    CTE_UCMP_STAND_ALONE_PHYSICAL_INVENTORY,
)
from taac.testconfigs.routing.factories.cte_ucmp import (
    create_cte_ucmp_qzd_test_config,
    create_cte_ucmp_ssw_stand_alone_test_config,
    create_cte_ucmp_stand_alone_test_config,
    RSW_BGP_CONFIG_NAMES,
    RSW_HW_ECMP_WIDTH,
    RSW_IXIA_PORT_SPEED_PROFILE,
    RSW_PERF_DC_PREFIX_COUNT,
)

# The perf_* playbooks, which run at production scale in their own TestConfig.
# perf_prod measures the production policy shape; to measure production bgpd,
# install it and run only perf_prod (`--regex perf_prod`). perf_no_fit and
# perf_fit need a bgpd built from the zero-weight and hardware-aware stacks.
_PERF_PLAYBOOKS = ["perf_prod", "perf_no_fit", "perf_fit"]
_RSW_OPTIONS = {
    "bgp_config_names": RSW_BGP_CONFIG_NAMES,
    "ixia_port_speed_profile": RSW_IXIA_PORT_SPEED_PROFILE,
    "hw_ecmp_width": RSW_HW_ECMP_WIDTH,
    "perf_dc_prefix_count": RSW_PERF_DC_PREFIX_COUNT,
}


CTE_UCMP_QZD_TEST = create_cte_ucmp_qzd_test_config(
    CTE_UCMP_QZD_PHYSICAL_INVENTORY, name="CTE_UCMP_QZD_TEST"
)
CTE_UCMP_STAND_ALONE = create_cte_ucmp_stand_alone_test_config(
    CTE_UCMP_STAND_ALONE_PHYSICAL_INVENTORY, name="CTE_UCMP_STAND_ALONE"
)
# Stand-alone on an SSW: the existing CTE UCMP playbooks (policy fields unset,
# production behaviour), the zw_* zero-weight playbooks and the hw_* hardware
# ECMP fit playbooks, one test case each.
CTE_UCMP_SSW_STAND_ALONE = create_cte_ucmp_ssw_stand_alone_test_config(
    CTE_UCMP_SSW_STAND_ALONE_PHYSICAL_INVENTORY, name="CTE_UCMP_SSW_STAND_ALONE"
)
CTE_UCMP_SSW_PERF = create_cte_ucmp_ssw_stand_alone_test_config(
    CTE_UCMP_SSW_STAND_ALONE_PHYSICAL_INVENTORY,
    name="CTE_UCMP_SSW_PERF",
    playbooks_selected=_PERF_PLAYBOOKS,
)
# The same on ssw004.s001.m001.qzr1, for when ssw002 is not available.
CTE_UCMP_SSW_QZR_STAND_ALONE = create_cte_ucmp_ssw_stand_alone_test_config(
    CTE_UCMP_SSW_QZR_STAND_ALONE_PHYSICAL_INVENTORY,
    name="CTE_UCMP_SSW_QZR_STAND_ALONE",
)
CTE_UCMP_SSW_QZR_PERF = create_cte_ucmp_ssw_stand_alone_test_config(
    CTE_UCMP_SSW_QZR_STAND_ALONE_PHYSICAL_INVENTORY,
    name="CTE_UCMP_SSW_QZR_PERF",
    playbooks_selected=_PERF_PLAYBOOKS,
)
# The same on a Wedge100S RSW (rsw004.p003.f01.qzd1): width 64, CWDM4 IXIA
# optics, one COOP BGP config, and the VIP scale its route table holds.
CTE_UCMP_RSW_STAND_ALONE = create_cte_ucmp_ssw_stand_alone_test_config(
    CTE_UCMP_RSW_STAND_ALONE_PHYSICAL_INVENTORY,
    name="CTE_UCMP_RSW_STAND_ALONE",
    **_RSW_OPTIONS,
)
CTE_UCMP_RSW_PERF = create_cte_ucmp_ssw_stand_alone_test_config(
    CTE_UCMP_RSW_STAND_ALONE_PHYSICAL_INVENTORY,
    name="CTE_UCMP_RSW_PERF",
    playbooks_selected=_PERF_PLAYBOOKS,
    **_RSW_OPTIONS,
)


__all__ = [
    "CTE_UCMP_QZD_TEST",
    "CTE_UCMP_RSW_PERF",
    "CTE_UCMP_RSW_STAND_ALONE",
    "CTE_UCMP_SSW_PERF",
    "CTE_UCMP_SSW_QZR_PERF",
    "CTE_UCMP_SSW_QZR_STAND_ALONE",
    "CTE_UCMP_SSW_STAND_ALONE",
    "CTE_UCMP_STAND_ALONE",
]
