# Copyright (c) Meta Platforms, Inc. and affiliates.

"""Deterministic IPv6 forwarding across the 13 M1/M2/M3 400G circuits."""

from ixia.ixia import types as ixia_types
from taac.health_checks.healthcheck_definitions import (
    create_ixia_packet_loss_check,
    create_ixia_traffic_rate_check,
    create_port_state_check,
)
from taac.playbooks.playbook_definitions import (
    gen_snake_longevity_playbook,
)
from taac.task_definitions import create_apply_l2_snake_task
from taac.testconfigs.snake.test_test_config import (
    gen_snake_test_config,
)
from taac.utils.packet_header_utils import (
    create_field,
    create_packet_header,
)
from taac.health_check.health_check import types as hc_types
from taac.test_as_a_config import types as taac_types


IXIA17 = "2401:db00:2076:3089:21a:c5ff:fe04:c01c"
XSW = "xsw003.x001.qzr1"
M2 = "ssw001.s001.m002.qzr1"
M3 = "ssw003.s001.m001.qzr1"


def _raw_ipv6_headers(vlan: int, reverse: bool) -> list[taac_types.PacketHeader]:
    source, destination = (
        ("fd00:294:3::2", "fd00:294:3::1")
        if reverse
        else ("fd00:294:3::1", "fd00:294:3::2")
    )
    mac_source, mac_destination = (
        ("02:29:46:52:03:02", "02:29:46:52:03:01")
        if reverse
        else ("02:29:46:52:03:01", "02:29:46:52:03:02")
    )

    def field(name, value):
        return create_field(name, {"ValueType": "singleValue", "SingleValue": value})

    return [
        create_packet_header(
            "^ethernet$",
            fields=[
                field("Source MAC Address", mac_source),
                field("Destination MAC Address", mac_destination),
            ],
        ),
        create_packet_header("^vlan$", "^ethernet$", fields=[field("VLAN-ID", vlan)]),
        create_packet_header(
            "^ipv6$",
            "^vlan$",
            fields=[
                field("Source Address", source),
                field("Destination Address", destination),
                field("Hop Limit", 64),
            ],
        ),
    ]


def gen_m123_lossless_config(
    groups_by_host: dict[str, list[dict]],
) -> taac_types.TestConfig:
    head, tail, loop = f"{XSW}:eth1/63/1", f"{M2}:eth1/63/1", f"{M3}:eth1/62/5"
    snake = taac_types.SnakeConfig(
        source=head,
        destination=tail,
        source_ip="fd00:294:1::1/64",
        destination_ip="fd00:294:1::2/64",
    )
    loop_snake = taac_types.SnakeConfig(
        source=loop,
        destination=loop,
        source_ip="fd00:294:3::1/64",
        destination_ip="fd00:294:3::2/64",
    )
    config = gen_snake_test_config(
        name="M123_13_CIRCUIT_LOSSLESS_IPV6",
        hostname=XSW,
        basset_pool="dne.test",
        snake_configs=[snake, loop_snake],
        line_rate=1,
        iteration=1,
        include_ptp=False,
        use_ipv6_ping=False,
        skip_ixia_protocol_verification=True,
        ixia_protocol_verification_timeout=5,
        playbooks_to_include=["test_one_min_longevity"],
    )
    frame = ixia_types.FrameSize(type=ixia_types.FrameSizeType.FIXED, fixed_size=1024)
    traffic = []
    for reverse in [False, True]:
        src, dst = (tail, head) if reverse else (head, tail)
        traffic.append(
            taac_types.BasicTrafficItemConfig(
                name="M12_Z_TO_A" if reverse else "M12_A_TO_Z",
                src_endpoints=[
                    taac_types.TrafficEndpoint(name=src, device_group_index=0)
                ],
                dest_endpoints=[
                    taac_types.TrafficEndpoint(name=dst, device_group_index=0)
                ],
                traffic_type=ixia_types.TrafficType.IPV6,
                line_rate=1,
                bidirectional=False,
                frame_size_settings=frame,
            )
        )
        traffic.append(
            taac_types.BasicTrafficItemConfig(
                name="M3_Z_TO_A" if reverse else "M3_A_TO_Z",
                src_endpoints=[
                    taac_types.TrafficEndpoint(name=loop, device_group_index=0)
                ],
                dest_endpoints=[
                    taac_types.TrafficEndpoint(name=loop, device_group_index=0)
                ],
                traffic_type=ixia_types.TrafficType.RAW,
                tracking_types=[
                    ixia_types.TrafficStatsTrackingType.TRAFFIC_ITEM,
                    ixia_types.TrafficStatsTrackingType.FLOW_GROUP,
                ],
                line_rate=1,
                bidirectional=False,
                allow_self_destined=True,
                frame_size_settings=frame,
                packet_headers=_raw_ipv6_headers(3104 if reverse else 3100, reverse),
            )
        )
    names = [item.name for item in traffic if item.name is not None]
    assert len(names) == 4
    ports = [
        {"switch_name": host, "interface_name": port}
        for host, groups in groups_by_host.items()
        for port in sorted({p for group in groups for p in group["ports"]})
    ]
    loss = create_ixia_packet_loss_check(
        thresholds=[
            hc_types.PacketLossThreshold(
                names=[name],
                metric=hc_types.PacketLossMetric.DURATION,
                str_value="0",
                comparison=hc_types.ComparisonType.EQUAL_TO,
            )
            for name in names
        ],
        clear_traffic_stats=False,
        sleep_time=60,
    )(check_params=taac_types.Params(json_params='{"skip_clear_stats_at_end": true}'))
    rate = create_ixia_traffic_rate_check(
        thresholds=[
            hc_types.TrafficRateThreshold(
                names=[name], value=3, threshold_type=hc_types.ThresholdType.ABSOLUTE
            )
            for name in names
        ],
        base_bandwidth_gbps=400,
    )
    checks = [create_port_state_check(additional_interfaces=ports), rate, loss]
    playbook = gen_snake_longevity_playbook(
        "test_m123_120s_lossless_ipv6", 120, prechecks=checks, postchecks=checks
    )(traffic_items_to_start=names, device_regexes=[f"^{XSW}$"])
    endpoints = []
    for host, interface, ixia_port in [
        (XSW, "eth1/63/1", "1/1"),
        (M2, "eth1/63/1", "1/4"),
        (M3, "eth1/62/5", "1/5"),
    ]:
        endpoints.append(
            taac_types.Endpoint(
                name=host,
                dut=host == XSW,
                ixia_needed=True,
                ixia_ports=[interface],
                direct_ixia_connections=[
                    taac_types.DirectIxiaConnection(
                        interface=interface,
                        ixia_chassis_ip=IXIA17,
                        ixia_port=ixia_port,
                        is_logical_port=True,
                    )
                ],
            )
        )
    endpoints.extend(
        taac_types.Endpoint(name=host, dut=False, ixia_needed=False)
        for host in groups_by_host
        if host not in [XSW, M2, M3]
    )
    return config(
        endpoints=endpoints,
        ignore_circuit_fbnet_status=True,
        basic_traffic_item_configs=traffic,
        playbooks=[playbook],
        traffic_items_to_start=names,
        setup_tasks=[
            create_apply_l2_snake_task(host, groups)
            for host, groups in groups_by_host.items()
        ],
    )


M123_LOSSLESS_TEST_CONFIG = gen_m123_lossless_config(
    {
        "xsw003.x001.qzr1": [
            {"vlan": 3000, "ports": ["eth1/63/1", "eth1/1/5"], "tagged_ports": []},
            {"vlan": 3008, "ports": ["eth1/2/5", "eth1/3/5"], "tagged_ports": []},
        ],
        "ssw001.s001.m002.qzr1": [
            {"vlan": 3001, "ports": ["eth1/18/1", "eth1/13/1"], "tagged_ports": []},
            {"vlan": 3003, "ports": ["eth1/13/5", "eth1/15/1"], "tagged_ports": []},
            {"vlan": 3005, "ports": ["eth1/15/5", "eth1/10/1"], "tagged_ports": []},
            {"vlan": 3007, "ports": ["eth1/10/5", "eth1/20/1"], "tagged_ports": []},
            {"vlan": 3009, "ports": ["eth1/22/1", "eth1/63/1"], "tagged_ports": []},
        ],
        "fsw004.p001.m002.qzr1": [
            {"vlan": 3002, "ports": ["eth1/1/1", "eth1/1/5"], "tagged_ports": []}
        ],
        "fsw004.p003.m002.qzr1": [
            {"vlan": 3004, "ports": ["eth2/1/1", "eth2/3/1"], "tagged_ports": []}
        ],
        "fsw003.p002.m002.qzr1": [
            {"vlan": 3006, "ports": ["eth2/1/1", "eth2/3/1"], "tagged_ports": []}
        ],
        "ssw003.s001.m001.qzr1": [
            {
                "vlan": 3100,
                "ports": ["eth1/62/5", "eth1/15/1"],
                "tagged_ports": ["eth1/62/5"],
            },
            {"vlan": 3102, "ports": ["eth1/15/5", "eth1/3/1"], "tagged_ports": []},
            {
                "vlan": 3104,
                "ports": ["eth1/3/5", "eth1/62/5"],
                "tagged_ports": ["eth1/62/5"],
            },
        ],
        "fsw004.p003.m001.qzr1": [
            {"vlan": 3101, "ports": ["eth2/5/1", "eth2/3/1"], "tagged_ports": []}
        ],
        "fsw001.p003.m001.qzr1": [
            {"vlan": 3103, "ports": ["eth2/5/1", "eth2/3/1"], "tagged_ports": []}
        ],
    }
)
