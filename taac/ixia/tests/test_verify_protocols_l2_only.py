# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-strict

"""`verify_protocols` skips all-L2-only setups."""

import unittest
from unittest.mock import MagicMock, patch

from ixia.ixia import types as ixia_types
from taac.ixia.ixia import Ixia

_MODULE = "neteng.test_infra.dne.taac.ixia.ixia"


def _create_ixia() -> Ixia:
    """An Ixia with mocked session/logger and no real transport."""
    with patch.object(Ixia, "__init__", lambda self: None):
        ixia = Ixia()
    ixia.logger = MagicMock()
    ixia.ixnetwork = MagicMock()
    ixia.skip_ixia_protocol_verification = False
    ixia.ixia_protocol_verification_timeout = 0
    ixia.is_uhd_chassis = False
    return ixia


def _device_group(l2_only: bool) -> ixia_types.DeviceGroupConfig:
    return ixia_types.DeviceGroupConfig(device_group_index=0, l2_only=l2_only)


def _config(*device_groups: ixia_types.DeviceGroupConfig) -> ixia_types.IxiaConfig:
    return ixia_types.IxiaConfig(
        port_configs=[
            ixia_types.PortConfig(
                port_name="dut:eth1/1/1",
                device_group_configs=list(device_groups),
            )
        ]
    )


class VerifyProtocolsL2OnlyTest(unittest.TestCase):
    def test_all_l2_only_detected(self) -> None:
        ixia = _create_ixia()
        ixia.ixia_config = _config(_device_group(True), _device_group(True))
        self.assertTrue(ixia._all_device_groups_l2_only())

    def test_mixed_device_groups_not_all_l2_only(self) -> None:
        ixia = _create_ixia()
        ixia.ixia_config = _config(_device_group(True), _device_group(False))
        self.assertFalse(ixia._all_device_groups_l2_only())

    def test_no_l2_only_groups_not_all_l2_only(self) -> None:
        ixia = _create_ixia()
        ixia.ixia_config = _config(_device_group(False))
        self.assertFalse(ixia._all_device_groups_l2_only())

    def test_no_device_groups_not_all_l2_only(self) -> None:
        ixia = _create_ixia()
        ixia.ixia_config = _config()
        self.assertFalse(ixia._all_device_groups_l2_only())

    def test_no_config_not_all_l2_only(self) -> None:
        ixia = _create_ixia()
        ixia.ixia_config = None
        self.assertFalse(ixia._all_device_groups_l2_only())

    def test_verify_protocols_skips_when_all_l2_only(self) -> None:
        ixia = _create_ixia()
        logger_mock = MagicMock()
        ixia.logger = logger_mock
        ixia.ixia_config = _config(_device_group(True))
        with patch(
            f"{_MODULE}.IxnStatViewAssistant",
            side_effect=AssertionError(
                "Stat view must not be read for all-L2-only setups"
            ),
        ):
            ixia.verify_protocols()
        logger_mock.info.assert_called_once()


if __name__ == "__main__":
    unittest.main()
