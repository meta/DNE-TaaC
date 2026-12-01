# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe

"""Module-global registry mapping traffic item names to custom IxNetwork frame
payload byte patterns (hex string).

Lets a test config inject a structurally valid protocol body (e.g. a 28-byte
ARP request) into the trailing bytes of a RAW traffic item without extending
the TAAC Thrift schema. After the IxNetwork traffic item is created, the
wrapper calls `FramePayload.update(Type="custom", CustomPattern=<hex>)` for
any registered name, overriding the default `incrementByte` pattern.

Today the only consumer is the CPU-queue test config for the 3 ARP traffic
items. If usage grows, promote this to a `frame_payload_custom_hex` field on
`BasicTrafficItemConfig` in `configerator/source/neteng/taac/test_as_a_config.thrift`.
"""

from __future__ import annotations


ARP_REQUEST_BODY_HEX: str = "00010800060400010011010000010a00fe010000000000000a00fefe"
ARP_RESPONSE_BODY_HEX: str = "00010800060400020011010000010a00fe010011010000020a00fefe"
_CUSTOM_FRAME_PAYLOADS: dict[str, str] = {}


def register_builtin_arp_payloads() -> None:
    for name, payload in (
        ("TEST_RAW_ARP_REQUEST_TRAFFIC", ARP_REQUEST_BODY_HEX),
        ("TEST_RAW_ARP_RESPONSE_TRAFFIC", ARP_RESPONSE_BODY_HEX),
        ("TEST_RAW_ARP_RESPONSE_BCAST_TRAFFIC", ARP_RESPONSE_BODY_HEX),
    ):
        _CUSTOM_FRAME_PAYLOADS.setdefault(name, payload)


def register_custom_frame_payload(traffic_item_name: str, hex_pattern: str) -> None:
    """Register a custom IxNetwork FramePayload pattern keyed by traffic item name.

    Args:
        traffic_item_name: The `name` field of the BasicTrafficItemConfig.
        hex_pattern: Hex byte string (e.g. "0001080006040001...") to use as the
            IxNetwork CustomPattern. Bytes are placed at the start of the frame
            payload; IxNetwork pads the remaining bytes with zeros.
    """
    _CUSTOM_FRAME_PAYLOADS[traffic_item_name] = hex_pattern


def get_custom_frame_payload(traffic_item_name: str) -> str | None:
    """Return the registered custom hex pattern for this traffic item, or None."""
    return _CUSTOM_FRAME_PAYLOADS.get(traffic_item_name)
