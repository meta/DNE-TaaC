# Copyright (c) Meta Platforms, Inc. and affiliates.

"""One-port-per-side RoCEv2 longevity smoke for the ASH7 BAG-to-BAG NPI.

Uses the existing EOS IXIA peers and route filters. Do not change BAG drain
state or routing policy to make the precheck pass.
"""

import json

from ixia.ixia import types as ixia_types
from taac.health_checks.healthcheck_definitions import (
    create_ixia_packet_loss_check,
    create_ixia_traffic_rate_check,
)
from taac.playbooks.playbook_definitions import (
    create_dsf_proto_ipv6_traffic_config,
    create_longevity_playbook,
    IXIA_ENABLE_PFC_PORT_CONFIG,
)
from taac.testconfigs.hyperport.hyperport_snc_bag_test_configs import (
    create_basic_port_config,
)
from taac.health_check.health_check import types as hc_types
from taac.test_as_a_config.types import (
    DirectIxiaConnection,
    Endpoint,
    PointInTimeHealthCheck,
    TestConfig,
    TrafficEndpoint,
)

_IXIA_CHASSIS = "2401:db00:2076:30f1::d"
_INTERFACE = "Ethernet3/9/1"
_A_END = "bag001.qzp1"
_Z_END = "bag010.qzq1"
_TRAFFIC = "QCR_BAG_RDMA_A_TO_Z"


def _create_receive_rate_check() -> PointInTimeHealthCheck:
    check = create_ixia_traffic_rate_check(
        thresholds=[
            hc_types.TrafficRateThreshold(
                names=[_TRAFFIC],
                value=50,
                metric=hc_types.TrafficRateMetric.RX_RATE,
            )
        ],
        base_bandwidth_gbps=400,
        rate_tolerance_percent=10,
    )
    params = check.check_params
    assert params is not None
    # The legacy metric field alone does not select RX at runtime.
    rate_params = json.loads(params.json_params or "{}")
    rate_params["rate_metrics"] = ["rx_rate"]
    return check(check_params=params(json_params=json.dumps(rate_params)))


def _create_config() -> TestConfig:
    port_configs = [
        create_basic_port_config(
            endpoint=f"{device}:{_INTERFACE}",
            starting_ip=f"fd58:7d4b:309e:{side}::1",
            gateway_ip=f"fd58:7d4b:309e:{side}::",
            local_as=ixia_as,
            bgp_peer_type=ixia_types.BgpPeerType.EBGP,
            starting_prefixes=f"fd58:7d4b:309e:{side}01::",
            # EOS advances the BAG A hop-1 community on inter-BAG export.
            bgp_communities=["65441:65"],
            prefix_count=1,
            l1_config=IXIA_ENABLE_PFC_PORT_CONFIG.l1_config,
        )
        for device, side, ixia_as in (
            (_A_END, 1, 4200001001),
            (_Z_END, 2, 4200001002),
        )
    ]
    return TestConfig(
        name="BAG_QCR_RDMA_LONGEVITY_TEST_CONFIG",
        endpoints=[
            Endpoint(
                name=device,
                dut=device == _A_END,
                direct_ixia_connections=[
                    DirectIxiaConnection(
                        interface=_INTERFACE,
                        ixia_port=ixia_port,
                        ixia_chassis_ip=_IXIA_CHASSIS,
                        is_logical_port=True,
                    )
                ],
            )
            for device, ixia_port in ((_A_END, "1/9"), (_Z_END, "1/17"))
        ],
        basic_port_configs=port_configs,
        basic_traffic_item_configs=[
            create_dsf_proto_ipv6_traffic_config(
                proto="RDMA_IB",
                src_endpoints=[
                    TrafficEndpoint(
                        name=f"{_A_END}:{_INTERFACE}",
                        device_group_index=0,
                        network_group_index=0,
                    )
                ],
                dest_endpoints=[
                    TrafficEndpoint(
                        name=f"{_Z_END}:{_INTERFACE}",
                        device_group_index=0,
                        network_group_index=0,
                    )
                ],
                name=_TRAFFIC,
                line_rate=50,
            )
        ],
        playbooks=[
            create_longevity_playbook(
                playbook_name="test_bag_qcr_rdma_longevity",
                longevity_duration=600,
                traffic_items_to_start=[_TRAFFIC],
                prechecks=[_create_receive_rate_check()],
                postchecks=[
                    create_ixia_packet_loss_check(
                        thresholds=[
                            hc_types.PacketLossThreshold(
                                str_value="0",
                                metric=hc_types.PacketLossMetric.DURATION,
                            )
                        ],
                        sleep_time=60,
                    )
                ],
            )
        ],
    )


BAG_QCR_RDMA_LONGEVITY_TEST_CONFIG = _create_config()
