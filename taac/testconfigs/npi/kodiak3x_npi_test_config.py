# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe
"""Kodiak3X NPI vendor-qualification TestConfigs.

One TestConfig per class of tests in the Kodiak3X test plan, each built from
an existing shared TAAC factory. Every device-specific value comes from
`kodiak3x_constants.py`. The suite runs in the vendor's lab without Basset
reservation (run with --skip-basset-reservation).

Classes of tests:
    - Snake tests (SNAK_002..019)                  <-- implemented below
    - Interface flaps (INTF_001..006)              (TODO)
    - Process restart & crash simulation (PRCS)    (TODO)
    - L2/NDP/ARP hardening (LNAR)                  (TODO)
    - Thrift hardening (THRF)                      (TODO)
    - CPU queue: Generic FE + BE (CPUQ)            (TODO)
    - BGP hardening (BGPH)                         (TODO)
    - DLB and ECMP hardening (DLEH)                (TODO)
    - LAG                                          (TODO)
"""

from ixia.ixia import types as ixia_types
from taac.testconfigs.npi import (  # oss-rewrite-touch
    kodiak3x_constants as kodiak3x,
)
from taac.testconfigs.snake.test_test_config import (
    gen_snake_test_config,
)
from taac.test_as_a_config import types as taac_types


# ===========================================================================
# Snake tests (SNAK_002..019)
# ===========================================================================
# The default gen_snake_playbooks suite covers SNAK_002..018 (1min / 10min /
# 1hr / 72hr longevity, thrift and qsfp_util interface toggles, qsfp reset,
# agent warmboot / coldboot / crash, qsfp_service restart / crash, BMC and
# microserver reboots); include_link_flap_longevity adds SNAK_019.
def _kodiak3x_snake_test_config(
    name: str,
    loops: list[tuple[str, str, str, str]],
    traffic_item_name: str,
) -> taac_types.TestConfig:
    hostname = kodiak3x.KODIAK3X_SNAKE_DEVICE_NAME
    return gen_snake_test_config(
        name=name,
        hostname=hostname,
        basset_pool=kodiak3x.KODIAK3X_STANDALONE_BASSET_POOL,
        snake_configs=[
            taac_types.SnakeConfig(
                source=f"{hostname}:{source_interface}",
                destination=f"{hostname}:{destination_interface}",
                source_ip=source_ip,
                destination_ip=destination_ip,
            )
            for source_interface, destination_interface, source_ip, destination_ip in loops
        ],
        line_rate=kodiak3x.KODIAK3X_SNAKE_LINE_RATE,
        traffic_item_name=traffic_item_name,
        frame_size_settings=ixia_types.FrameSize(
            type=ixia_types.FrameSizeType.CUSTOM_IMIX,
            imix_weight=kodiak3x.KODIAK3X_SNAKE_IMIX_WEIGHT,
        ),
        iteration=kodiak3x.KODIAK3X_SNAKE_ITERATION,
        include_link_flap_longevity=True,
    )


KODIAK3X_SNAKE_800G_TEST_CONFIG = _kodiak3x_snake_test_config(
    name="KODIAK3X_SNAKE_800G_TEST_CONFIG",
    loops=kodiak3x.KODIAK3X_SNAKE_800G_LOOPS,
    traffic_item_name="KODIAK3X_800G_IMIX",
)

KODIAK3X_SNAKE_400G_TEST_CONFIG = _kodiak3x_snake_test_config(
    name="KODIAK3X_SNAKE_400G_TEST_CONFIG",
    loops=kodiak3x.KODIAK3X_SNAKE_400G_LOOPS,
    traffic_item_name="KODIAK3X_400G_IMIX",
)


# ===========================================================================
# Registry
# ===========================================================================
# The one symbol testconfigs/internal imports from this module; append each
# new Kodiak3X TestConfig here.
KODIAK3X_TEST_CONFIGS = [
    KODIAK3X_SNAKE_800G_TEST_CONFIG,
    KODIAK3X_SNAKE_400G_TEST_CONFIG,
]
