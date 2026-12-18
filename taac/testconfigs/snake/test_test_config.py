# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe

"""TAAC ``snake`` (loopback) standalone TestConfig builders.

This module assembles the ``SNAKE_TEST_CONFIGS`` list -- a family of
single-DUT ``TestConfig`` objects that loop physical ports of a Minipack3
or Kodiak3 chassis back into themselves via fiber jumpers (a "snake"
topology). Each ``SnakeConfig`` declares one source/destination port pair
on the same DUT plus point-to-point IPv6 addressing; the framework
generates IXIA traffic across the loop and runs PTP + a suite of snake
playbooks (link toggles, service disruptions, stress cases, etc.) plus the standard
``gen_common_hcs`` health-check set.

Each module-level constant (``MINIPACK3_STANDALONE_*``,
``KODIAK3_STANDALONE_*``) exercises a different speed grade
(100/200/400/800G, ZR4 800G, mixed 200G+400G); ``SNAKE_TEST_CONFIGS``
collects them for ``testconfigs/internal/all.py``.

Note: despite the ``test_*`` filename prefix this is a TAAC test-config
definition file, not a unit test (per the TAAC repo convention).
"""

import typing as t

from ixia.ixia import types as ixia_types
from taac.health_checks.healthcheck_definitions import (
    create_device_core_dumps_check,
    create_ixia_packet_loss_check,
    create_lldp_check,
    create_port_state_check,
    create_systemctl_active_state_check,
)
from taac.playbooks.playbook_definitions import (
    gen_common_hcs,
    gen_eos_snake_playbooks,
    gen_snake_playbooks,
    ixia_traffic_item_identifiers,
    SNAKE_BENCHMARK_PACKET_SIZES,
)
from taac.health_check.health_check import types as hc_types
from taac.test_as_a_config import types as taac_types


BENCHMARK_TRAFFIC_ITEM_PREFIX = "SNAKE_BENCHMARK_"

# Preamble + SFD (8B) and minimum inter-frame gap (12B) per Ethernet frame.
_ETHERNET_L1_OVERHEAD_BYTES = 20

# Benchmark items keep BasicTrafficItemConfig's default bidirectional=True, and the
# IXIA "Traffic Item Statistics" row sums Tx/Rx over both directions.
_BENCHMARK_TRAFFIC_DIRECTIONS = 2


def gen_benchmark_min_rate_gbps(
    link_speed_gbps: int,
    line_rate: int,
    packet_size: int,
    min_rate_percent: int,
) -> int:
    """Minimum Tx/Rx rate (Gbps) a FIXED-size benchmark item must sustain.

    IXIA applies ``line_rate`` at L1 (frame plus preamble and inter-frame gap),
    while ``IXIA_TRAFFIC_RATE_CHECK`` reads the L2 ``Tx/Rx Rate (Mbps)`` columns,
    which exclude that overhead and sum both directions of the bidirectional
    item. The expected rate is therefore
    ``2 * link_speed * line_rate * size / (size + 20)``; the threshold is
    ``min_rate_percent`` of it, floored to whole Gbps (the check's unit). Losing
    either direction drops the item below the threshold.
    """
    expected_l2_gbps = (
        _BENCHMARK_TRAFFIC_DIRECTIONS
        * link_speed_gbps
        * (line_rate / 100.0)
        * packet_size
        / (packet_size + _ETHERNET_L1_OVERHEAD_BYTES)
    )
    return int(expected_l2_gbps * min_rate_percent / 100.0)


def gen_basic_traffic_item_configs(
    snake_configs: t.List[taac_types.SnakeConfig],
    line_rate: int,
    name: t.Optional[str] = None,
    frame_size_settings: t.Optional[ixia_types.FrameSize] = None,
) -> t.List[taac_types.BasicTrafficItemConfig]:
    """Build one IPv6 IXIA traffic item per ``SnakeConfig``.

    Each generated ``BasicTrafficItemConfig`` runs from
    ``snake_config.source`` to ``snake_config.destination`` (both on the
    same DUT -- the "snake" loop) at ``line_rate`` percent line rate.

    Args:
        snake_configs: Loop topology entries; each contributes one
            traffic item.
        line_rate: Per-traffic-item line rate as a percentage (0-100).
        name: Optional shared name applied to every generated traffic
            item. When ``None`` the name field is left unset and the
            framework auto-derives it.
        frame_size_settings: Optional IXIA frame-size policy (e.g.
            ``CUSTOM_IMIX``); when ``None`` the IXIA default is used.

    Returns:
        ``list[BasicTrafficItemConfig]`` of length ``len(snake_configs)``.
    """
    basic_traffic_item_configs = [
        taac_types.BasicTrafficItemConfig(
            name=name,
            src_endpoints=[
                taac_types.TrafficEndpoint(
                    name=snake_config.source,
                    device_group_index=0,
                )
            ],
            dest_endpoints=[
                taac_types.TrafficEndpoint(
                    name=snake_config.destination,
                    device_group_index=0,
                )
            ],
            traffic_type=ixia_types.TrafficType.IPV6,
            line_rate=line_rate,
            frame_size_settings=frame_size_settings,
        )
        for snake_config in snake_configs
    ]

    return basic_traffic_item_configs


def gen_snake_ptp_configs(
    snake_configs: t.List[taac_types.SnakeConfig],
) -> t.List[ixia_types.PTPConfig]:
    """One IXIA PTP unicast two-step master/slave pair per snake loop."""
    return [
        ixia_types.PTPConfig(
            server_endpoint=ixia_types.PTPEndpoint(
                name=snake_config.source,
                device_group_index=0,
            ),
            client_endpoints=[
                ixia_types.PTPEndpoint(
                    name=snake_config.destination,
                    device_group_index=0,
                ),
            ],
            communication_mode=ixia_types.PTPCommunicationMode.UNICAST,
            step_mode=ixia_types.PTPStepMode.TWO_STEP,
        )
        for snake_config in snake_configs
    ]


def gen_benchmark_traffic_item_configs(
    snake_configs: t.List[taac_types.SnakeConfig],
    packet_sizes: t.List[int],
    line_rate: int = 100,
) -> t.Tuple[t.List[taac_types.BasicTrafficItemConfig], t.Dict[int, str]]:
    """Build one FIXED-frame-size traffic item per benchmark packet size.

    IXIA frame size is pinned on the traffic item when the config is built,
    so a packet-size sweep needs one traffic item per size rather than a
    runtime resize. Each size gets one item per snake, named
    ``SNAKE_BENCHMARK_<size>B`` for the first snake and ``... #N`` for the
    rest (``ixia_traffic_item_identifiers``); the returned map of bare names
    feeds ``gen_snake_playbooks`` so every benchmark playbook starts only its
    own size.

    Args:
        snake_configs: Loop topology entries; each contributes one traffic
            item per packet size.
        packet_sizes: Frame sizes in bytes.
        line_rate: Per-traffic-item line rate as a percentage.

    Returns:
        ``(traffic_item_configs, {packet_size: traffic_item_name})``.
    """
    traffic_item_configs: t.List[taac_types.BasicTrafficItemConfig] = []
    name_by_packet_size: t.Dict[int, str] = {}
    for packet_size in packet_sizes:
        traffic_item_name = f"{BENCHMARK_TRAFFIC_ITEM_PREFIX}{packet_size}B"
        name_by_packet_size[packet_size] = traffic_item_name
        # Each snake needs a distinct name: the IXIA layer skips a traffic item
        # whose name already exists, so a shared name would benchmark only the
        # first snake. These are the identifiers the benchmark playbooks expect.
        per_snake_names = ixia_traffic_item_identifiers(
            traffic_item_name, len(snake_configs)
        )
        for snake_config, per_snake_name in zip(snake_configs, per_snake_names):
            traffic_item_configs.extend(
                gen_basic_traffic_item_configs(
                    [snake_config],
                    line_rate,
                    name=per_snake_name,
                    frame_size_settings=ixia_types.FrameSize(
                        type=ixia_types.FrameSizeType.FIXED,
                        fixed_size=packet_size,
                    ),
                )
            )
    return traffic_item_configs, name_by_packet_size


def gen_snake_test_config(
    name: str,
    hostname: str,
    basset_pool: str,
    snake_configs: t.List[taac_types.SnakeConfig],
    direct_ixia_connections: t.Optional[t.List[taac_types.DirectIxiaConnection]] = None,
    skip_lldp_check: bool = False,
    line_rate: int = 50,
    iteration: int = 10,
    traffic_item_name: t.Optional[str] = None,
    frame_size_settings: t.Optional[ixia_types.FrameSize] = None,
    playbooks_to_skip: t.Optional[t.List[str]] = None,
    include_link_flap_longevity: bool = False,
    link_flap_longevity_duration_s: int = 3 * 3600,
    link_flap_longevity_up_timeout_s: int = 300,
    link_flap_longevity_disable_delay_s: int = 30,
    link_flap_longevity_enable_delay_s: int = 20,
    link_flap_longevity_soak_s: int = 3600,
    link_flap_longevity_interface_slice: t.Optional[str] = None,
    include_rapid_a_end_flap_stress: bool = False,
    rapid_a_end_flap_duration_s: int = 3600,
    rapid_a_end_flap_interval_s: int = 6,
    rapid_a_end_flap_rest_s: int = 120,
    rapid_a_end_flap_longevity_s: int = 300,
    include_split_agent_warmboot: bool = False,
    manual_test_interfaces: t.Optional[t.List[str]] = None,
    ixia_ports: t.Optional[t.List[str]] = None,
    precheck_packet_loss_clear_stats: bool = False,
    packet_loss_sleep_time: int = 10,
    include_benchmark: bool = False,
    benchmark_packet_sizes: t.Optional[t.List[int]] = None,
    # 99, not 100: LLDP multicast every 5s contends for the same egress, so a
    # 100% item has nowhere to put it and tail-drops.
    benchmark_line_rate: int = 99,
    benchmark_link_speed_gbps: t.Optional[int] = None,
    benchmark_min_rate_percent: int = 98,
    benchmark_allowed_loss_packet_sizes: t.Optional[t.Set[int]] = None,
    use_ipv6_ping: bool = True,
    additional_dut_hostnames: t.Optional[t.List[str]] = None,
    playbooks_to_include: t.Optional[t.List[str]] = None,
    primary_endpoint_is_dut: bool = True,
    use_cross_device_half_interface_toggle: bool = False,
    postcheck_port_state_retry_count: t.Optional[int] = None,
    postcheck_port_state_retry_delay_seconds: float = 10.0,
    qsfp_service_restart_use_recovery_window: bool = False,
    rapid_a_end_flap_neighbor_hostnames: t.Optional[t.List[str]] = None,
    flap_recovery_check_retry_count: t.Optional[int] = None,
    flap_recovery_check_retry_delay_seconds: float = 10.0,
    half_toggle_check_retry_count: t.Optional[int] = None,
    half_toggle_check_retry_delay_seconds: float = 2.0,
    include_ptp: bool = True,
    skip_ixia_protocol_verification: bool = False,
    ixia_protocol_verification_timeout: int = 90,
    default_ixia_l1_config: t.Optional[ixia_types.L1Config] = None,
    postcheck_systemctl_services: t.Optional[t.List[hc_types.Service]] = None,
    postcheck_systemctl_min_active_seconds: t.Optional[int] = None,
    include_48hr_longevity: bool = False,
    optics_recovery_wait_s: int = 300,
    precheck_port_state_retry_count: t.Optional[int] = None,
    precheck_port_state_retry_delay_seconds: float = 10.0,
) -> taac_types.TestConfig:
    """Build a snake/loopback ``TestConfig``.

    Generates IXIA traffic items + per-loop PTP unicast (two-step)
    configs from the supplied ``snake_configs``, then composes the full
    snake playbook suite via ``gen_snake_playbooks`` (with common link and
    traffic checks shared between prechecks and postchecks, plus post-only
    core-dump validation).

    Args:
        name: Name registered in ``TestConfig.name``.
        hostname: Primary IXIA-connected DUT hostname (e.g.
            ``"fboss150.99.snc1"``).
        basset_pool: Basset reservation pool (typically
            ``"dne.standalone"``).
        snake_configs: Source/destination loop pairs on the DUT plus
            their /64 IPv6 addressing.

        IXIA + endpoint shape:
            direct_ixia_connections: Optional explicit IXIA wiring;
                when omitted, topology discovery (LLDP / optical
                switch) is used.
            skip_lldp_check: When True, drop the LLDP health check from
                ``gen_common_hcs``.
            ixia_ports: Optional allowlist of local DUT interfaces (bare
                names, e.g. ``["eth1/1/1", "eth1/64/1"]``) to use as the
                IXIA endpoints. When set, LLDP-discovered IXIA ports not
                in this list are ignored (``select_ixia_assets``). Use
                when the device is cabled to more IXIA ports than the
                snake actually traverses.

        Traffic shape:
            line_rate: Per-traffic-item line rate as percent (default
                50%).
            traffic_item_name: Optional shared traffic-item name.
            frame_size_settings: Optional IXIA frame-size policy
                (``RANDOM`` / ``CUSTOM_IMIX`` / ...).

        Playbook control:
            iteration: Iterations passed to ``gen_snake_playbooks``
                (default 10).
            playbooks_to_skip: Test-case names to drop from the
                generated playbook list.
            include_48hr_longevity: When True, include the
                ``test_48hr_longevity`` soak (172800s) alongside the
                standard 1m/10m/1h/72h longevity playbooks. Opt-in since
                it adds two more days of runtime on top of the 72hr soak.
            additional_dut_hostnames: Optional DUTs that share the
                primary DUT's IXIA traffic path without owning IXIA ports.
            playbooks_to_include: Optional exact allowlist of generated
                playbook names. When set, only these playbooks are retained.
            primary_endpoint_is_dut: Whether the IXIA-connected primary
                endpoint is also a DUT. Set False when it only supplies IXIA
                connectivity for an additional DUT's test case.
            use_cross_device_half_interface_toggle: Replace the loopback-circuit
                half-toggle playbook with per-DUT interface slicing suitable for
                a cross-device snake.
            postcheck_port_state_retry_count: Optional number of post-test
                retries for PORT_STATE_CHECK and LLDP_CHECK (both read the
                same recovering links; the name predates LLDP's inclusion).
            postcheck_port_state_retry_delay_seconds: Fixed delay between
                post-test retries.
            precheck_port_state_retry_count: Optional number of pre-test
                retries for PORT_STATE_CHECK and LLDP_CHECK. Unset =
                single-shot. The port-state check surfaces a wedge_agent
                thrift stall as ERROR once its driver-level retry is spent;
                the framework retries ERROR for every check when
                retry_count > 0, so this rides out a stall that outlives the
                driver retry.
            precheck_port_state_retry_delay_seconds: Fixed delay between
                pre-test port-state retries.
            half_toggle_check_retry_count: Optional number of retries for the
                half-interface-toggle LLDP and port-state checks that run
                after interfaces are re-enabled. None keeps them single-shot.
            half_toggle_check_retry_delay_seconds: Fixed delay between those
                retries.
            qsfp_service_restart_use_recovery_window: Clear IXIA counters after
                QSFP service recovery so its postcheck measures a fresh
                ``packet_loss_sleep_time`` recovery window instead of the
                service-restart disruption interval.
            rapid_a_end_flap_neighbor_hostnames: Optional explicit peer devices
                used to select DUT-local endpoints in a cross-device snake.
            include_link_flap_longevity: When True, include the long
                link-flap longevity playbook variant.
            link_flap_longevity_duration_s / _up_timeout_s / _soak_s /
                _interface_slice: Tuning knobs for that playbook (3 hours of
                back-to-back flaps, each link-up timed and required within
                ``_up_timeout_s``, then a 1-hour soak). ``_interface_slice`` is a positional slice
                expression (e.g. ``":3"`` = first 3 interfaces) to flap a
                subset; ``None`` flaps all. ``_disable_delay_s`` /
                ``_enable_delay_s`` also set the post-batch settle of the
                thrift-toggle and qsfp_util tx-disable playbooks (the
                ``delay`` is one sleep after all interfaces are flapped,
                not per-interface spacing). ``_enable_delay_s`` defaults
                to 10s; ZR optics need ~5 minutes to relock, so the ZR4
                800G configs pass 300.
            optics_recovery_wait_s: Post-flap wait for the playbooks that
                reinitialise the transceiver (qsfp_util low-power exit and
                qsfp reset). Kept separate from ``_enable_delay_s`` so a
                short link-flap-longevity loop never starves module
                relock; 800G DR4/FR4 modules can take minutes to relink.
                Defaults to 300s.
            include_rapid_a_end_flap_stress: When True, include the
                ``test_snake_rapid_a_end_flap_stress`` playbook -- a rapid
                optical (wedge_qsfp_util tx_disable/tx_enable) flap of every
                snake circuit's A-end, run continuously for
                ``rapid_a_end_flap_duration_s`` with
                ``rapid_a_end_flap_interval_s`` between flaps, then a
                ``rapid_a_end_flap_rest_s`` rest, a stats clear, a mid-test
                validation, and a ``rapid_a_end_flap_longevity_s`` soak.
                Defaults: 1h continuous / 6s gap / 2m rest / 5m soak.
            include_split_agent_warmboot: When True, include
                ``test_snake_sw_agent_warmboot`` and
                ``test_snake_hw_agent_warmboot``, which restart
                ``fboss_sw_agent`` and ``fboss_hw_agent@0`` separately. Only
                for platforms that run a split agent.
            manual_test_interfaces: Optional explicit interface list
                forwarded to ``gen_snake_playbooks`` for tests that
                need an operator-pinned target set.
            include_ptp: Whether to create per-loop IXIA PTP master/slave
                stacks. Defaults to True to preserve existing snake configs.
            benchmark_link_speed_gbps: Snake port speed. When set (with
                ``include_benchmark``), each benchmark playbook's traffic-rate
                check requires its item to sustain ``benchmark_min_rate_percent``
                of the expected L2 rate (see ``gen_benchmark_min_rate_gbps``).
                When ``None`` the rate check has no thresholds.
            benchmark_min_rate_percent: Percent of the expected L2 rate a
                benchmark item must sustain (default 98).
            skip_ixia_protocol_verification: Skip IXIA's protocol-summary gate.
                The traffic precheck still verifies end-to-end forwarding.
            ixia_protocol_verification_timeout: Settle time used when protocol
                verification is skipped.
            postcheck_systemctl_services: When set, every playbook postchecks
                that these units are active, retried like the port-state check.
            postcheck_systemctl_min_active_seconds: Minimum time each of those
                units must have been active, so a crash loop FAILs.

    Returns:
        A ``TestConfig`` ready to slot into ``SNAKE_TEST_CONFIGS``.

    Example:
        >>> gen_snake_test_config(
        ...     name="MINIPACK3_STANDALONE",
        ...     hostname="fboss150.99.snc1",
        ...     basset_pool="dne.standalone",
        ...     snake_configs=[SnakeConfig(...)],
        ...     line_rate=99,
        ...     traffic_item_name="MP3_800G_IMIX",
        ... )
    """
    basic_traffic_item_configs = gen_basic_traffic_item_configs(
        snake_configs, line_rate, traffic_item_name, frame_size_settings
    )

    # Benchmark sweep: one extra FIXED-frame-size traffic item per packet size.
    # Each benchmark playbook selects its own item via `traffic_items_to_start`;
    # the standard playbooks set none and fall back to the TestConfig-level regex
    # below, which keeps the benchmark items disabled while they run.
    benchmark_name_by_packet_size = None
    benchmark_min_rate_gbps_by_packet_size = None
    traffic_items_to_start = None
    if include_benchmark:
        benchmark_traffic_item_configs, benchmark_name_by_packet_size = (
            gen_benchmark_traffic_item_configs(
                snake_configs,
                benchmark_packet_sizes or SNAKE_BENCHMARK_PACKET_SIZES,
                benchmark_line_rate,
            )
        )
        basic_traffic_item_configs = (
            basic_traffic_item_configs + benchmark_traffic_item_configs
        )
        # The runner uses playbook.traffic_items_to_start or this value, and None
        # enables every traffic item. Matched with re.match, so this selects every
        # item whose name does not start with the benchmark prefix.
        traffic_items_to_start = [f"(?!{BENCHMARK_TRAFFIC_ITEM_PREFIX})"]
        if benchmark_link_speed_gbps is not None:
            benchmark_min_rate_gbps_by_packet_size = {
                packet_size: gen_benchmark_min_rate_gbps(
                    benchmark_link_speed_gbps,
                    benchmark_line_rate,
                    packet_size,
                    benchmark_min_rate_percent,
                )
                for packet_size in benchmark_name_by_packet_size
            }

    common_hcs = gen_common_hcs(skip_lldp_check)

    # Optionally override the IXIA_PACKET_LOSS_CHECK on pre/post checks:
    #  * precheck_packet_loss_clear_stats: clear IXIA stats first so the PRE-check
    #    measures STEADY-STATE loss (excludes the NDP/MAC startup transient).
    #    This is ONLY ever applied to the pre-check. The post-check is ALWAYS
    #    clear_traffic_stats=False -- clearing it would discard exactly the
    #    test/disruption-window loss the post-check exists to catch.
    #  * packet_loss_sleep_time: seconds between stop_traffic and sampling stats
    #    (the in-flight drain window); a longer drain lets all in-flight frames
    #    arrive before measuring. Applies to both pre and post checks.
    def _override_packet_loss(hcs, clear_traffic_stats):
        return [
            (
                create_ixia_packet_loss_check(
                    clear_traffic_stats=clear_traffic_stats,
                    sleep_time=packet_loss_sleep_time,
                )
                if hc.name == hc_types.CheckName.IXIA_PACKET_LOSS_CHECK
                else hc
            )
            for hc in hcs
        ]

    common_prechecks = common_hcs
    common_postchecks = common_hcs

    def _with_link_recovery_retry(
        hcs: t.List[taac_types.PointInTimeHealthCheck],
        retry_count: int,
        retry_delay_seconds: float,
    ) -> t.List[taac_types.PointInTimeHealthCheck]:
        """Give PORT_STATE_CHECK *and* LLDP_CHECK the same retry budget.

        Both read the same recovering links, and LLDP is the stricter of the
        two: it raises on a mismatch and has only a short internal retry, so
        retrying PORT_STATE alone can leave LLDP to ERROR while its sibling
        passes on a later attempt. The common checks are built bare, so
        recreating them here drops no parameters.
        """
        retry_kwargs = {
            "retry_count": retry_count,
            "retry_delay_seconds": retry_delay_seconds,
            "retry_delay_multiplier": 1.0,
        }
        out = []
        for hc in hcs:
            if hc.name == hc_types.CheckName.PORT_STATE_CHECK:
                out.append(create_port_state_check(**retry_kwargs))
            elif hc.name == hc_types.CheckName.LLDP_CHECK:
                out.append(create_lldp_check(**retry_kwargs))
            else:
                out.append(hc)
        return out

    if postcheck_port_state_retry_count is not None:
        common_postchecks = _with_link_recovery_retry(
            common_hcs,
            postcheck_port_state_retry_count,
            postcheck_port_state_retry_delay_seconds,
        )
    if precheck_port_state_retry_count is not None:
        common_prechecks = _with_link_recovery_retry(
            common_hcs,
            precheck_port_state_retry_count,
            precheck_port_state_retry_delay_seconds,
        )
    # Layer on top of the retry-rewritten lists, not common_hcs: rebuilding
    # from common_hcs here would discard the pre/post retry knobs above
    # whenever a config also sets precheck_packet_loss_clear_stats.
    if precheck_packet_loss_clear_stats or packet_loss_sleep_time != 10:
        common_prechecks = _override_packet_loss(
            common_prechecks, clear_traffic_stats=precheck_packet_loss_clear_stats
        )
    if packet_loss_sleep_time != 10:
        # post-check: keep clear_traffic_stats=False, only adjust the drain window
        common_postchecks = _override_packet_loss(
            common_postchecks, clear_traffic_stats=False
        )
    if postcheck_systemctl_services:
        common_postchecks = common_postchecks + [
            create_systemctl_active_state_check(
                services=postcheck_systemctl_services,
                retry_count=postcheck_port_state_retry_count or 6,
                retry_delay_seconds=postcheck_port_state_retry_delay_seconds,
                retry_delay_multiplier=1.0,
                min_active_seconds=postcheck_systemctl_min_active_seconds,
            )
        ]

    common_postchecks = [*common_postchecks, create_device_core_dumps_check()]

    qsfp_service_restart_postchecks = None
    if qsfp_service_restart_use_recovery_window:
        qsfp_service_restart_postchecks = _override_packet_loss(
            common_postchecks, clear_traffic_stats=True
        )

    ptp_configs = gen_snake_ptp_configs(snake_configs) if include_ptp else []

    playbooks = gen_snake_playbooks(
        "{dut}" if additional_dut_hostnames else hostname,
        iteration,
        playbooks_to_skip,
        include_link_flap_longevity,
        link_flap_longevity_duration_s=link_flap_longevity_duration_s,
        link_flap_longevity_up_timeout_s=link_flap_longevity_up_timeout_s,
        link_flap_longevity_disable_delay_s=link_flap_longevity_disable_delay_s,
        link_flap_longevity_enable_delay_s=link_flap_longevity_enable_delay_s,
        link_flap_longevity_soak_s=link_flap_longevity_soak_s,
        link_flap_longevity_interface_slice=link_flap_longevity_interface_slice,
        include_rapid_a_end_flap_stress=include_rapid_a_end_flap_stress,
        rapid_a_end_flap_duration_s=rapid_a_end_flap_duration_s,
        rapid_a_end_flap_interval_s=rapid_a_end_flap_interval_s,
        rapid_a_end_flap_rest_s=rapid_a_end_flap_rest_s,
        rapid_a_end_flap_longevity_s=rapid_a_end_flap_longevity_s,
        common_prechecks=common_prechecks,
        common_postchecks=common_postchecks,
        manual_test_interfaces=manual_test_interfaces,
        benchmark_traffic_item_name_by_packet_size=benchmark_name_by_packet_size,
        benchmark_min_rate_gbps_by_packet_size=benchmark_min_rate_gbps_by_packet_size,
        benchmark_allowed_loss_packet_sizes=benchmark_allowed_loss_packet_sizes,
        # One benchmark item per snake, named by gen_benchmark_traffic_item_configs;
        # the loss exemption, rate check and report have to name each one.
        benchmark_traffic_item_instances=len(snake_configs),
        include_48hr_longevity=include_48hr_longevity,
        optics_recovery_wait_s=optics_recovery_wait_s,
        use_ipv6_ping=use_ipv6_ping,
        use_cross_device_half_interface_toggle=use_cross_device_half_interface_toggle,
        qsfp_service_restart_postchecks=qsfp_service_restart_postchecks,
        rapid_a_end_flap_neighbor_hostnames=rapid_a_end_flap_neighbor_hostnames,
        flap_recovery_check_retry_count=flap_recovery_check_retry_count,
        flap_recovery_check_retry_delay_seconds=(
            flap_recovery_check_retry_delay_seconds
        ),
        half_toggle_check_retry_count=half_toggle_check_retry_count,
        half_toggle_check_retry_delay_seconds=half_toggle_check_retry_delay_seconds,
        skip_lldp_check=skip_lldp_check,
        include_split_agent_warmboot=include_split_agent_warmboot,
    )
    if playbooks_to_include is not None:
        included_playbooks = set(playbooks_to_include)
        known_playbooks = {playbook.name for playbook in playbooks}
        unknown_playbooks = included_playbooks - known_playbooks
        if unknown_playbooks:
            raise ValueError(
                "Unknown snake playbooks in playbooks_to_include: "
                f"{sorted(unknown_playbooks)}"
            )
        playbooks = [
            playbook for playbook in playbooks if playbook.name in included_playbooks
        ]

    test_config = taac_types.TestConfig(
        name=name,
        basset_pool=basset_pool,
        skip_ixia_protocol_verification=skip_ixia_protocol_verification,
        ixia_protocol_verification_timeout=ixia_protocol_verification_timeout,
        snake_configs=snake_configs,
        basic_traffic_item_configs=basic_traffic_item_configs,
        traffic_items_to_start=traffic_items_to_start,
        ptp_configs=ptp_configs,
        endpoints=[
            taac_types.Endpoint(
                name=hostname,
                dut=primary_endpoint_is_dut,
                ixia_needed=True,
                direct_ixia_connections=direct_ixia_connections or [],
                ixia_ports=ixia_ports,
            ),
            *[
                taac_types.Endpoint(
                    name=dut_hostname,
                    dut=True,
                    ixia_needed=False,
                )
                for dut_hostname in (additional_dut_hostnames or [])
            ],
        ],
        # Deprecated - define at playbook level
        # postchecks=common_hcs,
        # Deprecated - define at playbook level
        # prechecks=common_hcs,
        playbooks=playbooks,
        # Explicitly retain the cache-free IXIA setup path.
        # Snake tests do single-DUT loopback bring-up that exercises
        # `create_basic_setup` itself (per-loop SnakeConfig + PTP unicast
        # endpoints) -- caching the post-setup ixncfg would obscure regressions
        # in that very code path. Every snake run pays the cold cost on
        # purpose so any drift in topology assembly surfaces immediately.
        ixia_config_cache=taac_types.IxiaConfigCache(enabled=False),
        default_basic_port_config=(
            taac_types.BasicPortConfig(l1_config=default_ixia_l1_config)
            if default_ixia_l1_config is not None
            else None
        ),
    )
    return test_config


def gen_eos_snake_test_config(
    name: str,
    hostname: str,
    basset_pool: str,
    snake_configs: t.List[taac_types.SnakeConfig],
    direct_ixia_connections: t.List[taac_types.DirectIxiaConnection],
    linecards: t.List[int],
    neighbor_hostnames: t.Optional[t.List[str]] = None,
    line_rate: int = 50,
    iteration: int = 10,
    traffic_item_name: t.Optional[str] = None,
    frame_size_settings: t.Optional[ixia_types.FrameSize] = None,
    port_state_retry_count: int = 6,
    port_state_retry_delay_seconds: float = 10.0,
    disable_delay_s: int = 30,
    enable_delay_s: int = 20,
    agent_recovery_wait_s: int = 120,
    reload_recovery_wait_s: int = 300,
    include_link_flap_longevity: bool = False,
    link_flap_longevity_duration_s: int = 3 * 3600,
    link_flap_longevity_up_timeout_s: int = 300,
    link_flap_longevity_soak_s: int = 3600,
    tx_disable_via_cmis: bool = False,
    include_ptp: bool = True,
    playbooks_to_include: t.Optional[t.List[str]] = None,
    playbooks_to_skip: t.Optional[t.List[str]] = None,
) -> taac_types.TestConfig:
    """Build a snake ``TestConfig`` whose DUT is an Arista EOS switch.

    The EOS counterpart of ``gen_snake_test_config``: the snake VLANs and the
    IXIA ports live on ``hostname`` (an EOS box whose snake circuits are
    listed in its static topology), and ``gen_eos_snake_playbooks`` disrupts
    it with EOS-native operations. The far end of every circuit is
    ``neighbor_hostnames``; those devices are declared as non-DUT endpoints so
    every playbook also validates their ports and core dumps, but nothing is
    done to them.

    Args:
        name: Name registered in ``TestConfig.name``.
        hostname: The EOS DUT, e.g. ``"bag004.qzq1"``.
        basset_pool: Basset reservation pool.
        snake_configs: IXIA source/destination ports on the DUT plus their
            /64 IPv6 addressing.
        direct_ixia_connections: IXIA wiring of the DUT's snake endpoints.
        linecards: Linecard slots carrying the snake ports; their per-linecard
            agents are the ones restarted.
        neighbor_hostnames: Devices at the far end of the snake circuits.
        port_state_retry_count / port_state_retry_delay_seconds: Retries of
            the post-test and post-flap port-state checks; EOS ports take
            longer than an FBOSS agent to relink.
        disable_delay_s / enable_delay_s: Wait after each shut / no-shut.
        agent_recovery_wait_s / reload_recovery_wait_s: Traffic run after an
            agent restart/crash or a reload, once the snake has relinked and
            IXIA has resent NDP and cleared its stats, before the postchecks.
        include_link_flap_longevity: Add the link-flap longevity playbook
            (``link_flap_longevity_duration_s`` of back-to-back shut/no-shut
            cycles with every link-up timed, then a soak).
        tx_disable_via_cmis: Disable transmitters through the CMIS Tx Disable
            register instead of `transceiver transmitter disabled`, which EOS
            refuses for non-coherent optics such as FR4.
        playbooks_to_include: Optional exact allowlist of playbook names.
        playbooks_to_skip: Optional playbook names to drop, e.g. the reload
            playbooks when the snake config is not saved to the startup-config
            (EOS reloads into it).
    """
    port_state_check = create_port_state_check(
        retry_count=port_state_retry_count,
        retry_delay_seconds=port_state_retry_delay_seconds,
        retry_delay_multiplier=1.0,
    )
    prechecks = [
        create_port_state_check(),
        create_ixia_packet_loss_check(clear_traffic_stats=True),
    ]
    postchecks = [
        port_state_check,
        create_ixia_packet_loss_check(clear_traffic_stats=False),
        create_device_core_dumps_check(),
    ]
    playbooks = gen_eos_snake_playbooks(
        hostname=hostname,
        iteration=iteration,
        linecards=linecards,
        prechecks=prechecks,
        postchecks=postchecks,
        flap_recovery_checks=[port_state_check],
        disable_delay_s=disable_delay_s,
        enable_delay_s=enable_delay_s,
        agent_recovery_wait_s=agent_recovery_wait_s,
        reload_recovery_wait_s=reload_recovery_wait_s,
        include_link_flap_longevity=include_link_flap_longevity,
        link_flap_longevity_duration_s=link_flap_longevity_duration_s,
        link_flap_longevity_up_timeout_s=link_flap_longevity_up_timeout_s,
        link_flap_longevity_soak_s=link_flap_longevity_soak_s,
        tx_disable_via_cmis=tx_disable_via_cmis,
    )
    known_playbooks = {playbook.name for playbook in playbooks}
    for option, names in (
        ("playbooks_to_include", playbooks_to_include),
        ("playbooks_to_skip", playbooks_to_skip),
    ):
        unknown_playbooks = set(names or []) - known_playbooks
        if unknown_playbooks:
            raise ValueError(
                f"Unknown EOS snake playbooks in {option}: {sorted(unknown_playbooks)}"
            )
    if playbooks_to_include is not None:
        playbooks = [
            playbook for playbook in playbooks if playbook.name in playbooks_to_include
        ]
    if playbooks_to_skip:
        playbooks = [
            playbook for playbook in playbooks if playbook.name not in playbooks_to_skip
        ]

    return taac_types.TestConfig(
        name=name,
        basset_pool=basset_pool,
        snake_configs=snake_configs,
        basic_traffic_item_configs=gen_basic_traffic_item_configs(
            snake_configs, line_rate, traffic_item_name, frame_size_settings
        ),
        ptp_configs=gen_snake_ptp_configs(snake_configs) if include_ptp else [],
        endpoints=[
            taac_types.Endpoint(
                name=hostname,
                dut=True,
                ixia_needed=True,
                direct_ixia_connections=direct_ixia_connections,
                ixia_ports=[
                    connection.interface for connection in direct_ixia_connections
                ],
            ),
            *[
                taac_types.Endpoint(name=neighbor, dut=False, ixia_needed=False)
                for neighbor in (neighbor_hostnames or [])
            ],
        ],
        playbooks=playbooks,
        # Same cold IXIA setup as `gen_snake_test_config`.
        ixia_config_cache=taac_types.IxiaConfigCache(enabled=False),
    )


MINIPACK3_STANDALONE_TEST_CONFIG = gen_snake_test_config(
    name="MINIPACK3_STANDALONE",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss123.99.snc1:eth9/15/1",
            destination="fboss123.99.snc1:eth2/1/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    hostname="fboss123.99.snc1",
)


MINIPACK3_STANDALONE_TEST_CONFIG_100G = gen_snake_test_config(
    name="MINIPACK3_STANDALONE_TEST_CONFIG_100G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss150.99.snc1:eth1/1/1",
            destination="fboss150.99.snc1:eth1/64/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
        taac_types.SnakeConfig(
            source="fboss150.99.snc1:eth1/1/5",
            destination="fboss150.99.snc1:eth1/64/5",
            source_ip="4000:1::1/64",
            destination_ip="4000:1::2/64",
        ),
    ],
    hostname="fboss150.99.snc1",
)

MINIPACK3_STANDALONE_TEST_CONFIG_200G = gen_snake_test_config(
    name="MINIPACK3_STANDALONE_TEST_CONFIG_200G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss151.99.snc1:eth1/1/1",
            destination="fboss151.99.snc1:eth1/64/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
        taac_types.SnakeConfig(
            source="fboss151.99.snc1:eth1/1/5",
            destination="fboss151.99.snc1:eth1/64/5",
            source_ip="4000:1::1/64",
            destination_ip="4000:1::2/64",
        ),
    ],
    hostname="fboss151.99.snc1",
)


MINIPACK3_STANDALONE_TEST_CONFIG_400G = gen_snake_test_config(
    name="MINIPACK3_STANDALONE_TEST_CONFIG_400G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss152.99.snc1:eth1/1/1",
            destination="fboss152.99.snc1:eth1/64/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
        taac_types.SnakeConfig(
            source="fboss152.99.snc1:eth1/1/5",
            destination="fboss152.99.snc1:eth1/64/5",
            source_ip="4000:1::1/64",
            destination_ip="4000:1::2/64",
        ),
    ],
    hostname="fboss152.99.snc1",
)


MINIPACK3_STANDALONE_TEST_CONFIG_200G_400G = gen_snake_test_config(
    name="MINIPACK3_STANDALONE_TEST_CONFIG_200G_400G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss153.99.snc1:eth1/1/1",
            destination="fboss153.99.snc1:eth1/64/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
        taac_types.SnakeConfig(
            source="fboss153.99.snc1:eth1/1/5",
            destination="fboss153.99.snc1:eth1/64/5",
            source_ip="4000:1::1/64",
            destination_ip="4000:1::2/64",
        ),
    ],
    hostname="fboss153.99.snc1",
)

MINIPACK3_STANDALONE_TEST_CONFIG_800G = gen_snake_test_config(
    name="MINIPACK3_STANDALONE_TEST_CONFIG_800G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss161.99.snc1:eth1/1/1",
            destination="fboss161.99.snc1:eth1/64/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    hostname="fboss161.99.snc1",
    # TODO: Use 100% line rate once T227297634 is resolved
    line_rate=99,
    traffic_item_name="MP3_800G_IMIX",
    frame_size_settings=ixia_types.FrameSize(
        type=ixia_types.FrameSizeType.CUSTOM_IMIX,
        imix_weight={94: 1, 96: 18, 192: 3, 512: 1, 1200: 1, 4600: 76},
    ),
    # NOTE: test_snake_half_interface_toggle_with_thrift_api is no longer skipped.
    # It used to be skipped because the old positional ::4/2::4 slicing split a
    # jumper's two ends across waves and forced a circuit's partner DOWN while the
    # check still expected it UP -- a guaranteed false failure on a loopback snake.
    # The playbook now selects whole snake circuits and disables only the A-end, so
    # disabling "even circuits" downs exactly the even circuits and the check passes.
    # Specify the number of iterations required for the endurance testing (e.g., 100) rather than the default below
    iteration=10,
)

MINIPACK3_STANDALONE_TEST_CONFIG_ZR4_800G = gen_snake_test_config(
    name="MINIPACK3_STANDALONE_TEST_CONFIG_ZR4_800G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss151.99.ash7:eth1/2/1",
            destination="fboss151.99.ash7:eth1/64/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    hostname="fboss151.99.ash7",
    line_rate=99,
    traffic_item_name="MP3_800G_IMIX",
    frame_size_settings=ixia_types.FrameSize(
        type=ixia_types.FrameSizeType.CUSTOM_IMIX,
        imix_weight={94: 1, 96: 18, 192: 3, 512: 1, 1200: 1, 4600: 76, 9000: 76},
    ),
    iteration=10,
    include_link_flap_longevity=True,
    link_flap_longevity_enable_delay_s=300,
    link_flap_longevity_up_timeout_s=600,
)

KODIAK3_STANDALONE_TEST_CONFIG_100G = gen_snake_test_config(
    name="KODIAK3_STANDALONE_TEST_CONFIG_100G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss156.99.qzr1:eth1/1/1",
            destination="fboss156.99.qzr1:eth1/64/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
        taac_types.SnakeConfig(
            source="fboss156.99.qzr1:eth1/1/5",
            destination="fboss156.99.qzr1:eth1/64/5",
            source_ip="4000:1::1/64",
            destination_ip="4000:1::2/64",
        ),
    ],
    hostname="fboss156.99.qzr1",
    line_rate=20,
)

KODIAK3_STANDALONE_TEST_CONFIG_200G = gen_snake_test_config(
    name="KODIAK3_STANDALONE_TEST_CONFIG_200G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss157.99.qzr1:eth1/1/1",
            destination="fboss157.99.qzr1:eth1/64/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
        taac_types.SnakeConfig(
            source="fboss157.99.qzr1:eth1/1/5",
            destination="fboss157.99.qzr1:eth1/64/5",
            source_ip="4000:1::1/64",
            destination_ip="4000:1::2/64",
        ),
    ],
    hostname="fboss157.99.qzr1",
    line_rate=25,
)

KODIAK3_STANDALONE_TEST_CONFIG_400G = gen_snake_test_config(
    name="KODIAK3_STANDALONE_TEST_CONFIG_400G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss158.99.qzr1:eth1/1/1",
            destination="fboss158.99.qzr1:eth1/64/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
        taac_types.SnakeConfig(
            source="fboss158.99.qzr1:eth1/1/5",
            destination="fboss158.99.qzr1:eth1/64/5",
            source_ip="4000:1::1/64",
            destination_ip="4000:1::2/64",
        ),
    ],
    hostname="fboss158.99.qzr1",
    line_rate=50,
)

KODIAK3_STANDALONE_TEST_CONFIG_200G_400G = gen_snake_test_config(
    name="KODIAK3_STANDALONE_TEST_CONFIG_200G_400G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss159.99.qzr1:eth1/1/1",
            destination="fboss159.99.qzr1:eth1/64/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
        taac_types.SnakeConfig(
            source="fboss159.99.qzr1:eth1/1/5",
            destination="fboss159.99.qzr1:eth1/64/5",
            source_ip="4000:1::1/64",
            destination_ip="4000:1::2/64",
        ),
    ],
    hostname="fboss159.99.qzr1",
    line_rate=30,
)

KODIAK3_STANDALONE_TEST_CONFIG_400G_200G = gen_snake_test_config(
    name="KODIAK3_STANDALONE_TEST_CONFIG_400G_200G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss160.99.qzr1:eth1/1/1",
            destination="fboss160.99.qzr1:eth1/64/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
        taac_types.SnakeConfig(
            source="fboss160.99.qzr1:eth1/1/5",
            destination="fboss160.99.qzr1:eth1/64/5",
            source_ip="4000:1::1/64",
            destination_ip="4000:1::2/64",
        ),
    ],
    hostname="fboss160.99.qzr1",
    line_rate=10,
)

KODIAK3_STANDALONE_TEST_CONFIG_ZR4_800G = gen_snake_test_config(
    name="KODIAK3_STANDALONE_TEST_CONFIG_ZR4_800G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss152.99.ash7:eth1/2/1",
            destination="fboss152.99.ash7:eth1/64/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    hostname="fboss152.99.ash7",
    line_rate=99,
    traffic_item_name="MP3_800G_IMIX",
    frame_size_settings=ixia_types.FrameSize(
        type=ixia_types.FrameSizeType.CUSTOM_IMIX,
        imix_weight={94: 1, 96: 18, 192: 3, 512: 1, 1200: 1, 4600: 76, 9000: 76},
    ),
    iteration=10,
    include_link_flap_longevity=True,
    link_flap_longevity_enable_delay_s=300,
    link_flap_longevity_up_timeout_s=600,
)


# fboss159.99.ash6 -- Minipack3 (montblanc) 800G DR4 gearbox serpentine snake
# (NPI T267419633): 2x400G DR4 optics per module driven through the gearbox (800G/module).
# The on-box config is a SINGLE serpentine chain with exactly
# two clean IXIA endpoints (verified via VLAN membership on /etc/coop/agent/current):
#   ingress eth1/1/1 (VLAN 2000, bridged with first hop eth1/2/1)
#   egress  eth1/64/1 (VLAN 2094, bridged with last hop eth1/63/7)
# The device is also cabled to eth1/1/5 and eth1/64/5, but those two IXIA taps dangle
# (not part of the snake chain), so we pin ixia_ports to the two real endpoints and let
# select_ixia_assets ignore the extra LLDP-discovered taps. No topology/device change.
# Scoped to the stable-state baseline only (test_one_min_longevity).
MINIPACK3_STANDALONE_TEST_CONFIG_FBOSS159_800G_DR4_GEARBOX = gen_snake_test_config(
    name="MINIPACK3_STANDALONE_TEST_CONFIG_FBOSS159_800G_DR4_GEARBOX",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss159.99.ash6:eth1/1/1",
            destination="fboss159.99.ash6:eth1/64/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    hostname="fboss159.99.ash6",
    # 45% is the qualified lossless operating point for these DR4 gearbox optics at 400B
    # frames. Repeatable 0% loss requires all three of: the FIXED 400B frame (below),
    # isolating the dangling eth1/1/5 tap out of snake VLAN 2004 (configerator
    # fboss159_99_ash6 fix -- removes a flood sink), and a warmed snake (MACs learned so
    # traffic is unicast, not flooded). With those in place, 45% is lossless; lower rates
    # do NOT help the residual loss (it was flood/convergence, not a congestion cap).
    line_rate=45,
    # Pin a FIXED 400B frame -- the qualified DR4-gearbox operating point. Without an
    # explicit setting, frame_size_settings=None lets IXIA fall back to a small
    # control-plane frame size (UseControlPlaneFrameSize=True), whose ~6x higher packet
    # rate at 45% line rate overruns the gearbox pipeline (which is pps-limited) and
    # tail-drops ~46% of frames as ingress discards distributed around the loop
    # (Input Discards >> 0, Input Errors = 0 -- congestion, not optics). Pinning 400B
    # restores the lossless packet rate characterized in the June baseline.
    frame_size_settings=ixia_types.FrameSize(
        type=ixia_types.FrameSizeType.FIXED,
        fixed_size=400,
    ),
    # Use only the two clean IXIA endpoints; ignore the dangling eth1/1/5, eth1/64/5 taps.
    ixia_ports=["eth1/1/1", "eth1/64/1"],
    # Bypass IXIA LLDP asset discovery (IXIA LLDP is not a meaningful signal for this
    # snake NPI, and it drops after any ixnetworkweb restart on this hand-brought-up box).
    # Pin the tap->chassis/port mapping explicitly so setup never depends on IXIA LLDP;
    # the snake device-to-device circuits are unaffected. ixia16.netcastle.ash6.
    direct_ixia_connections=[
        taac_types.DirectIxiaConnection(
            interface="eth1/1/1",
            ixia_chassis_ip="2401:db00:2066:304b::3004",
            ixia_port="1/21",
        ),
        taac_types.DirectIxiaConnection(
            interface="eth1/64/1",
            ixia_chassis_ip="2401:db00:2066:304b::3004",
            ixia_port="1/23",
        ),
    ],
    # LLDP_CHECK enabled: D109171150 (eth1/34<->eth1/35 lane-swap) has LANDED, so the
    # check's expected neighbor (read from the landed static topology) now matches the
    # real swapped cabling. LLDP is validated, not skipped.
    skip_lldp_check=False,
    # Measure STEADY-STATE packet loss (clear IXIA stats after convergence) so the precheck
    # doesn't fail on the harmless NDP/MAC startup transient.
    precheck_packet_loss_clear_stats=True,
    # Wait 30s (not the default 10s) between stop_traffic and sampling stats, so all
    # in-flight frames fully drain on this 96-hop snake before the loss measurement.
    packet_loss_sleep_time=30,
    # Enabled: Phase 1 (test_one_min_longevity) + Phase 3 (link-event/lane re-sync) +
    # Enabled: Phase 3 (link-event) + Phase 4 (service resilience) -- "all non-longevity"
    # that can run on this box. Skipped, with reason:
    #  * test_ten_min_longevity: ENABLED as a steady-state soak with the port-state
    #    collector (gen_snake_longevity_playbook collect_port_state=True). It polls every
    #    port every 5s for 10 min and FAILS on any flap -- surfacing the spontaneous
    #    ~60s gearbox link flaps (T283020514) instead of riding through them.
    #  * remaining longevity (1m/1h/72h): out of scope for this run.
    #  * transceiver/fiber removal: require physical optic/fiber manipulation at the rack.
    # The three system-reboot playbooks (bmc_full / bmc_microserver / microserver) are
    # now ENABLED. They were skipped out of concern that this hand-brought-up box (no
    # COOP to re-provision it) would not come back cleanly, but all three passed on
    # 2026-08-16 with 0.0% packet loss: wedge_agent and qsfp_service are systemd-enabled
    # and the agent config + packages live on disk, so the snake restores itself on boot
    # (agent config sha unchanged across all three reboots, 193/193 links back up).
    playbooks_to_skip=[
        "test_one_min_longevity",
        "test_one_hour_longevity",
        "test_72hr_longevity",
        "test_snake_transceiver_removal",
        "test_snake_fiber_removal",
    ],
    # iteration=1 for the first full Phase 3/4 sweep (validate each disruption once);
    # bump later once a clean single-iteration sweep is confirmed.
    iteration=1,
    # test_snake_link_flap_with_longevity: full production timeline. The small first-pass
    # (1 cycle / first 3 interfaces / 2m recovery / 2m soak) passed cleanly with 0 packet
    # loss on 2026-08-12, so this now runs the real test at the playbook defaults: 33 flap
    # cycles over ALL interfaces (30s disable / 10s enable per-interface spacing),
    # then a 1-hour longevity soak.
    include_link_flap_longevity=True,
    # test_snake_rapid_a_end_flap_stress: rapid OPTICAL flap (wedge_qsfp_util
    # tx_disable/tx_enable) of every snake circuit's A-end, continuously for 1 hour
    # of wall time with a 6s hold between flaps, then a 2-minute rest, a device+IXIA
    # stats clear, a mid-test validation (all links UP + LLDP), and a 5-minute
    # longevity soak measured clean. Complements the admin-disable (thrift) link-flap
    # test with an optical-laser stress on one end per circuit (gearbox sibling-lane
    # safe). Values are the playbook defaults (3600s / 6s / 120s / 300s).
    # The flap COUNT is not 3600/6: each flap also pays two wedge_qsfp_util
    # invocations across all A-ends, measured at ~18.7s/flap on this box's 94
    # A-ends, so expect roughly 190 flaps in the hour rather than 600.
    include_rapid_a_end_flap_stress=True,
)


ICEPACK_STANDALONE_TEST_CONFIG_FR4_800G = gen_snake_test_config(
    name="ICEPACK_STANDALONE_TEST_CONFIG_FR4_800G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss335776657.ash6:eth1/1/1",
            destination="fboss335776657.ash6:eth1/64/5",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    direct_ixia_connections=[
        taac_types.DirectIxiaConnection(
            interface="eth1/1/1",
            ixia_chassis_ip="2401:db00:2066:31fb::3025",
            ixia_port="1/7",
        ),
        taac_types.DirectIxiaConnection(
            interface="eth1/64/5",
            ixia_chassis_ip="2401:db00:2066:31fb::3025",
            ixia_port="1/8",
        ),
    ],
    hostname="fboss335776657.ash6",
    line_rate=99,
    frame_size_settings=ixia_types.FrameSize(
        type=ixia_types.FrameSizeType.CUSTOM_IMIX,
        imix_weight={94: 1, 96: 18, 192: 3, 512: 1, 1200: 1, 4600: 76, 9000: 76},
    ),
    iteration=10,
    include_link_flap_longevity=True,
    link_flap_longevity_enable_delay_s=300,
    link_flap_longevity_up_timeout_s=600,
)


ICEPACK_STANDALONE_TEST_CONFIG_FR4_400G = gen_snake_test_config(
    name="ICEPACK_STANDALONE_TEST_CONFIG_FR4_400G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss336803613.ash6:eth1/1/1",
            destination="fboss336803613.ash6:eth1/64/5",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    hostname="fboss336803613.ash6",
    line_rate=49,
    frame_size_settings=ixia_types.FrameSize(
        type=ixia_types.FrameSizeType.CUSTOM_IMIX,
        imix_weight={94: 1, 96: 18, 192: 3, 512: 1, 1200: 1, 4600: 76, 9000: 76},
    ),
    iteration=10,
    include_link_flap_longevity=True,
)


ICEPACK_MP3_CROSS_DEVICE_SNAKE_TEST_CONFIG = gen_snake_test_config(
    name="ICEPACK_MP3_CROSS_DEVICE_SNAKE_TEST_CONFIG",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss336024506.ash6:eth1/1/1",
            destination="fboss336024506.ash6:eth1/64/5",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    hostname="fboss336024506.ash6",
    precheck_packet_loss_clear_stats=True,
    skip_lldp_check=True,
    direct_ixia_connections=[
        taac_types.DirectIxiaConnection(
            interface="eth1/1/1",
            ixia_chassis_ip="2401:db00:2066:3223::3027",
            ixia_port="1/49",
        ),
        taac_types.DirectIxiaConnection(
            interface="eth1/64/5",
            ixia_chassis_ip="2401:db00:2066:3223::3027",
            ixia_port="1/53",
        ),
    ],
    ixia_ports=["eth1/1/1", "eth1/64/5"],
    playbooks_to_skip=[
        "test_snake_half_interface_toggle_with_thrift_api",
        "test_snake_interface_toggle_with_qsfp_util_low_power",
    ],
    iteration=1,
)


ICEPACK_MP3_CROSS_DEVICE_ICEPACK_THRIFT_FLAP_TEST_CONFIG = gen_snake_test_config(
    name="ICEPACK_MP3_CROSS_DEVICE_ICEPACK_THRIFT_FLAP_TEST_CONFIG",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss336024506.ash6:eth1/1/1",
            destination="fboss336024506.ash6:eth1/64/5",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    hostname="fboss336024506.ash6",
    precheck_packet_loss_clear_stats=True,
    skip_lldp_check=True,
    direct_ixia_connections=[
        taac_types.DirectIxiaConnection(
            interface="eth1/1/1",
            ixia_chassis_ip="2401:db00:2066:3223::3027",
            ixia_port="1/49",
        ),
        taac_types.DirectIxiaConnection(
            interface="eth1/64/5",
            ixia_chassis_ip="2401:db00:2066:3223::3027",
            ixia_port="1/53",
        ),
    ],
    ixia_ports=["eth1/1/1", "eth1/64/5"],
    playbooks_to_include=[
        "test_snake_interface_toggle_with_thrift_api",
        "test_snake_half_interface_toggle_with_thrift_api",
        "test_snake_interface_toggle_with_qsfp_util_disable",
        "test_snake_interface_toggle_with_qsfp_util_low_power",
        "test_snake_interface_reset_with_qsfp_reset",
        "test_snake_agent_warmboot",
        "test_snake_qsfp_service_restart",
        "test_snake_agent_coldboot",
        "test_snake_agent_crash",
        "test_snake_qsfp_service_crash",
        "test_snake_system_reboot_bmc_full",
        "test_snake_system_reboot_bmc_microserver",
        "test_snake_system_reboot_microserver",
        "test_snake_link_flap_with_longevity",
        "test_snake_rapid_a_end_flap_stress",
    ],
    use_cross_device_half_interface_toggle=True,
    postcheck_port_state_retry_count=6,
    qsfp_service_restart_use_recovery_window=True,
    include_link_flap_longevity=True,
    include_rapid_a_end_flap_stress=True,
    rapid_a_end_flap_neighbor_hostnames=["fboss334824744.ash6"],
    flap_recovery_check_retry_count=6,
    iteration=1,
)


ICEPACK_MP3_CROSS_DEVICE_MP3_THRIFT_FLAP_TEST_CONFIG = gen_snake_test_config(
    name="ICEPACK_MP3_CROSS_DEVICE_MP3_THRIFT_FLAP_TEST_CONFIG",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss336024506.ash6:eth1/1/1",
            destination="fboss336024506.ash6:eth1/64/5",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    hostname="fboss336024506.ash6",
    additional_dut_hostnames=["fboss334824744.ash6"],
    primary_endpoint_is_dut=False,
    precheck_packet_loss_clear_stats=True,
    skip_lldp_check=True,
    direct_ixia_connections=[
        taac_types.DirectIxiaConnection(
            interface="eth1/1/1",
            ixia_chassis_ip="2401:db00:2066:3223::3027",
            ixia_port="1/49",
        ),
        taac_types.DirectIxiaConnection(
            interface="eth1/64/5",
            ixia_chassis_ip="2401:db00:2066:3223::3027",
            ixia_port="1/53",
        ),
    ],
    ixia_ports=["eth1/1/1", "eth1/64/5"],
    playbooks_to_include=[
        "test_snake_interface_toggle_with_thrift_api",
        "test_snake_half_interface_toggle_with_thrift_api",
        "test_snake_interface_toggle_with_qsfp_util_disable",
        "test_snake_interface_toggle_with_qsfp_util_low_power",
        "test_snake_interface_reset_with_qsfp_reset",
        "test_snake_agent_warmboot",
        "test_snake_qsfp_service_restart",
        "test_snake_agent_coldboot",
        "test_snake_agent_crash",
        "test_snake_qsfp_service_crash",
        "test_snake_system_reboot_bmc_full",
        "test_snake_system_reboot_bmc_microserver",
        "test_snake_system_reboot_microserver",
        "test_snake_link_flap_with_longevity",
        "test_snake_rapid_a_end_flap_stress",
    ],
    use_cross_device_half_interface_toggle=True,
    postcheck_port_state_retry_count=6,
    include_link_flap_longevity=True,
    include_rapid_a_end_flap_stress=True,
    rapid_a_end_flap_neighbor_hostnames=["fboss336024506.ash6"],
    flap_recovery_check_retry_count=6,
    iteration=1,
)

# Throughput benchmark: the 10-point packet-size sweep at 100% line rate, 12
# mins per size (~2h). Kept as its own TestConfig rather than folded into
# MINIPACK3_STANDALONE so the standard snake suites keep their current runtime;
# the long soak playbooks are skipped here since the benchmark is the point.
MINIPACK3_STANDALONE_BENCHMARK_TEST_CONFIG = gen_snake_test_config(
    name="MINIPACK3_STANDALONE_BENCHMARK",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss123.99.snc1:eth9/15/1",
            destination="fboss123.99.snc1:eth2/1/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    hostname="fboss123.99.snc1",
    include_benchmark=True,
    playbooks_to_skip=[
        "test_one_hour_longevity",
        "test_72hr_longevity",
    ],
)


WEDGE800BACT_STANDALONE_TEST_CONFIG_200G = gen_snake_test_config(
    name="WEDGE800BACT_STANDALONE_TEST_CONFIG_200G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="fboss338826578.ash6:eth1/1/1",
            destination="fboss338826578.ash6:eth1/32/5",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    direct_ixia_connections=[
        taac_types.DirectIxiaConnection(
            interface="eth1/1/1",
            ixia_chassis_ip="2401:db00:2066:3091::3002",
            ixia_port="1/135",
        ),
        taac_types.DirectIxiaConnection(
            interface="eth1/32/5",
            ixia_chassis_ip="2401:db00:2066:3091::3002",
            ixia_port="1/136",
        ),
    ],
    hostname="fboss338826578.ash6",
    line_rate=99,
    traffic_item_name="W800_BACT_200G_SNAKE",
    include_benchmark=True,
    include_link_flap_longevity=True,
    include_rapid_a_end_flap_stress=True,
    playbooks_to_skip=[
        "test_snake_fsdb_restart",
        "test_snake_fsdb_crash",
    ],
)

ICEPACK_7808_CROSS_DEVICE_ICEPACK_TEST_CONFIG = gen_snake_test_config(
    name="ICEPACK_7808_CROSS_DEVICE_ICEPACK_TEST_CONFIG",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="bag003.qzq1:Ethernet5/7/1",
            destination="bag003.qzq1:Ethernet6/7/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    direct_ixia_connections=[
        taac_types.DirectIxiaConnection(
            interface="Ethernet5/7/1",
            ixia_chassis_ip="2401:db00:2066:3223:21a:c5ff:fe01:72b6",
            ixia_port="1/1",
        ),
        taac_types.DirectIxiaConnection(
            interface="Ethernet6/7/1",
            ixia_chassis_ip="2401:db00:2066:3223:21a:c5ff:fe01:72b6",
            ixia_port="1/2",
        ),
    ],
    hostname="bag003.qzq1",
    additional_dut_hostnames=["fboss336219714.ash6"],
    primary_endpoint_is_dut=False,
    precheck_packet_loss_clear_stats=True,
    skip_lldp_check=True,
    ixia_ports=["Ethernet5/7/1", "Ethernet6/7/1"],
    playbooks_to_include=[
        "test_snake_interface_toggle_with_thrift_api",
        "test_snake_half_interface_toggle_with_thrift_api",
        "test_snake_interface_toggle_with_qsfp_util_disable",
        "test_snake_interface_toggle_with_qsfp_util_low_power",
        "test_snake_interface_reset_with_qsfp_reset",
        "test_snake_agent_warmboot",
        "test_snake_qsfp_service_restart",
        "test_snake_agent_coldboot",
        "test_snake_agent_crash",
        "test_snake_qsfp_service_crash",
        "test_snake_system_reboot_bmc_full",
        "test_snake_system_reboot_bmc_microserver",
        "test_snake_system_reboot_microserver",
        "test_snake_link_flap_with_longevity",
        "test_snake_rapid_a_end_flap_stress",
    ],
    use_cross_device_half_interface_toggle=True,
    postcheck_port_state_retry_count=6,
    qsfp_service_restart_use_recovery_window=True,
    include_link_flap_longevity=True,
    include_rapid_a_end_flap_stress=True,
    rapid_a_end_flap_neighbor_hostnames=["bag003.qzq1"],
    flap_recovery_check_retry_count=6,
    iteration=5,
)

ICEPACK_7808_CROSS_DEVICE_ICEPACK_TEST_CONFIG_400G = gen_snake_test_config(
    name="ICEPACK_7808_CROSS_DEVICE_ICEPACK_TEST_CONFIG_400G",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="bag004.qzq1:Ethernet5/7/1",
            destination="bag004.qzq1:Ethernet6/7/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    direct_ixia_connections=[
        taac_types.DirectIxiaConnection(
            interface="Ethernet5/7/1",
            ixia_chassis_ip="2401:db00:2066:3223:21a:c5ff:fe01:72b6",
            ixia_port="1/13",
        ),
        taac_types.DirectIxiaConnection(
            interface="Ethernet6/7/1",
            ixia_chassis_ip="2401:db00:2066:3223:21a:c5ff:fe01:72b6",
            ixia_port="1/15",
        ),
    ],
    hostname="bag004.qzq1",
    additional_dut_hostnames=["fboss335774007.ash6"],
    primary_endpoint_is_dut=False,
    precheck_packet_loss_clear_stats=True,
    skip_lldp_check=True,
    ixia_ports=["Ethernet5/7/1", "Ethernet6/7/1"],
    playbooks_to_include=[
        "test_snake_interface_toggle_with_thrift_api",
        "test_snake_half_interface_toggle_with_thrift_api",
        "test_snake_interface_toggle_with_qsfp_util_disable",
        "test_snake_interface_toggle_with_qsfp_util_low_power",
        "test_snake_interface_reset_with_qsfp_reset",
        "test_snake_agent_warmboot",
        "test_snake_qsfp_service_restart",
        "test_snake_agent_coldboot",
        "test_snake_agent_crash",
        "test_snake_qsfp_service_crash",
        "test_snake_system_reboot_bmc_full",
        "test_snake_system_reboot_bmc_microserver",
        "test_snake_system_reboot_microserver",
        "test_snake_link_flap_with_longevity",
        "test_snake_rapid_a_end_flap_stress",
    ],
    use_cross_device_half_interface_toggle=True,
    postcheck_port_state_retry_count=6,
    qsfp_service_restart_use_recovery_window=True,
    include_link_flap_longevity=True,
    include_rapid_a_end_flap_stress=True,
    rapid_a_end_flap_neighbor_hostnames=["bag004.qzq1"],
    flap_recovery_check_retry_count=6,
    iteration=5,
)


# The 400G bed above with the roles swapped: the Arista 7808 is the DUT and
# the Icepack is only the far end of every snake circuit.
ICEPACK_7808_EOS_DUT_TEST_CONFIG_400G = gen_eos_snake_test_config(
    name="ICEPACK_7808_EOS_DUT_TEST_CONFIG_400G",
    hostname="bag004.qzq1",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="bag004.qzq1:Ethernet5/7/1",
            destination="bag004.qzq1:Ethernet6/7/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    direct_ixia_connections=[
        taac_types.DirectIxiaConnection(
            interface="Ethernet5/7/1",
            ixia_chassis_ip="2401:db00:2066:3223:21a:c5ff:fe01:72b6",
            ixia_port="1/13",
        ),
        taac_types.DirectIxiaConnection(
            interface="Ethernet6/7/1",
            ixia_chassis_ip="2401:db00:2066:3223:21a:c5ff:fe01:72b6",
            ixia_port="1/15",
        ),
    ],
    linecards=[5, 6],
    neighbor_hostnames=["fboss335774007.ash6"],
    # 2x400G FR4 optics: EOS refuses `transceiver transmitter disabled`.
    tx_disable_via_cmis=True,
    # EOS's egressFcTuner event handler re-tunes the FAPs 5 minutes after a
    # linecard ASIC re-init and drops ~60ms of traffic; outwait it.
    agent_recovery_wait_s=300,
    include_link_flap_longevity=True,
    iteration=10,
)


# The 800G counterpart of the bed above: bag003's 800G FR4 snake against
# fboss336219714.ash6.
ICEPACK_7808_EOS_DUT_TEST_CONFIG_800G = gen_eos_snake_test_config(
    name="ICEPACK_7808_EOS_DUT_TEST_CONFIG_800G",
    hostname="bag003.qzq1",
    basset_pool="dne.standalone",
    snake_configs=[
        taac_types.SnakeConfig(
            source="bag003.qzq1:Ethernet5/7/1",
            destination="bag003.qzq1:Ethernet6/7/1",
            source_ip="5000:1::1/64",
            destination_ip="5000:1::2/64",
        ),
    ],
    direct_ixia_connections=[
        taac_types.DirectIxiaConnection(
            interface="Ethernet5/7/1",
            ixia_chassis_ip="2401:db00:2066:3223:21a:c5ff:fe01:72b6",
            ixia_port="1/1",
        ),
        taac_types.DirectIxiaConnection(
            interface="Ethernet6/7/1",
            ixia_chassis_ip="2401:db00:2066:3223:21a:c5ff:fe01:72b6",
            ixia_port="1/2",
        ),
    ],
    linecards=[5, 6],
    neighbor_hostnames=["fboss336219714.ash6"],
    # 800G FR4 optics: EOS refuses `transceiver transmitter disabled`.
    tx_disable_via_cmis=True,
    agent_recovery_wait_s=300,
    include_link_flap_longevity=True,
    iteration=10,
)

SNAKE_TEST_CONFIGS = [
    MINIPACK3_STANDALONE_TEST_CONFIG_FBOSS159_800G_DR4_GEARBOX,
    MINIPACK3_STANDALONE_TEST_CONFIG,
    MINIPACK3_STANDALONE_BENCHMARK_TEST_CONFIG,
    MINIPACK3_STANDALONE_TEST_CONFIG_100G,
    MINIPACK3_STANDALONE_TEST_CONFIG_200G,
    MINIPACK3_STANDALONE_TEST_CONFIG_400G,
    MINIPACK3_STANDALONE_TEST_CONFIG_200G_400G,
    MINIPACK3_STANDALONE_TEST_CONFIG_800G,
    MINIPACK3_STANDALONE_TEST_CONFIG_ZR4_800G,
    KODIAK3_STANDALONE_TEST_CONFIG_100G,
    KODIAK3_STANDALONE_TEST_CONFIG_400G,
    KODIAK3_STANDALONE_TEST_CONFIG_200G_400G,
    KODIAK3_STANDALONE_TEST_CONFIG_400G_200G,
    KODIAK3_STANDALONE_TEST_CONFIG_200G,
    KODIAK3_STANDALONE_TEST_CONFIG_ZR4_800G,
    ICEPACK_MP3_CROSS_DEVICE_SNAKE_TEST_CONFIG,
    ICEPACK_MP3_CROSS_DEVICE_ICEPACK_THRIFT_FLAP_TEST_CONFIG,
    ICEPACK_MP3_CROSS_DEVICE_MP3_THRIFT_FLAP_TEST_CONFIG,
    ICEPACK_STANDALONE_TEST_CONFIG_FR4_400G,
    ICEPACK_STANDALONE_TEST_CONFIG_FR4_800G,
    ICEPACK_7808_CROSS_DEVICE_ICEPACK_TEST_CONFIG,
    ICEPACK_7808_CROSS_DEVICE_ICEPACK_TEST_CONFIG_400G,
    ICEPACK_7808_EOS_DUT_TEST_CONFIG_400G,
    ICEPACK_7808_EOS_DUT_TEST_CONFIG_800G,
    WEDGE800BACT_STANDALONE_TEST_CONFIG_200G,
]
