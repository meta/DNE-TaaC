# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe
"""Kodiak3X NPI device and topology constants.

Single source of truth for every device-specific value the Kodiak3X NPI
TestConfigs in `kodiak3x_npi_test_config.py` consume. The lab testbed is not
assigned yet, so values marked `TODO(kodiak3x)` are placeholders kept
syntactically valid so the configs build before the hardware exists. When the DUTs are racked and cabled, this is
the only file that should need device-specific edits.
"""

# ===========================================================================
# Device identity
# ===========================================================================
# TODO(kodiak3x): real DUT hostname once the device is in the lab / netwhoami.
KODIAK3X_DUT1_DEVICE_NAME = "kodiak3x001.TODO.example"

# ===========================================================================
# Snake tests (SNAK_002..019)
# ===========================================================================
# Single-DUT loopback: each loop is (source_interface, destination_interface,
# source_ip, destination_ip), where source and destination are the IXIA-facing
# head and tail ports of the snake; the jumpered ports in between are
# discovered at run time. One TestConfig per speed grade so a failure names the
# speed it happened at.
# TODO(kodiak3x): real IXIA-facing head/tail ports once the DUT is cabled.
KODIAK3X_SNAKE_DEVICE_NAME = KODIAK3X_DUT1_DEVICE_NAME
# The dne.standalone pool is what puts the runner in standalone mode, which
# builds the topology from the snake loops instead of Skynet circuits. It is
# kept in the vendor lab too; run with --skip-basset-reservation there.
KODIAK3X_STANDALONE_BASSET_POOL = "dne.standalone"
KODIAK3X_SNAKE_800G_LOOPS = [
    ("eth1/1/1", "eth1/64/1", "5000:1::1/64", "5000:1::2/64"),
]
KODIAK3X_SNAKE_400G_LOOPS = [
    ("eth1/1/1", "eth1/64/5", "5000:1::1/64", "5000:1::2/64"),
]

# 99% rather than 100%: IXIA overspeed rounding reports false loss at line
# rate (T227297634).
KODIAK3X_SNAKE_LINE_RATE = 99
KODIAK3X_SNAKE_ITERATION = 10
KODIAK3X_SNAKE_IMIX_WEIGHT = {
    94: 1,
    96: 18,
    192: 3,
    512: 1,
    1200: 1,
    4600: 76,
    9000: 76,
}
