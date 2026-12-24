# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe

"""Centralized factories for `taac_types.Stage` constructions.

A `Stage` groups one or more `Step`s into a sequenced unit (with optional
`iteration` count) that runs inside a `Playbook`. This file is the single
canonical home for all module-level `Stage(...)` constructions across TAAC,
established in Phase 5 of the restructuring effort. The `tests/test_no_inline_stage_construction`
gate enforces the rule by walking `sys.modules` and flagging any `Stage(...)`
construction outside this file.

Conventions:
- Factory naming: `create_<descriptor>_stage(...)` returning `Stage`.
- For generic step-list stages, prefer `create_steps_stage(stage_id, steps, iteration=...)`.
- Domain-specific stages (warmboot iteration, NDP toggle, route churn shape, etc.)
  get their own named factory so call sites stay declarative.
- Factories should accept the smallest set of parameters they need; default
  values that match the most common test pattern are encouraged so call sites
  read cleanly.
- Pure data composition only — no I/O, no async. Stages compose Steps;
  Steps live in `steps/step_definitions.py`.

When migrating an inline `Stage(...)` site:
1. Grep for an existing factory that matches the shape (`grep ^def create_.*_stage stage_definitions.py`).
2. Reuse if a match exists; widen the existing factory with optional kwargs only if needed.
3. Otherwise add a new `create_<descriptor>_stage` factory here.
4. Replace the inline construction at the call site with the factory call.
5. Verify the 8-test gate suite passes (regen golden manifest only if structural counts match but content order changes).
"""

import json
import os
import random
import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence

from taac.abstractions.churn.attribute import AttributeChurn
from taac.abstractions.churn.session import SessionChurn
from taac.abstractions.churn.workloads import (
    IgpUnresolvableChurn,
    LongevityCommunityChurn,
    MultipathChurn,
)

TAAC_OSS = os.environ.get("TAAC_OSS", "").lower() in ("1", "true", "yes")

from taac.abstractions.churn.route import (  # oss-rewrite (force ShipIt re-export to taac.* root)
    RouteChurn,
    RouteStorm,
)
from taac.constants import (
    DEFAULT_LOCAL_LINK,
    DEFAULT_OTHER_LINK,
    OpenRRouteAction,
)
from taac.health_checks.healthcheck_definitions import (
    create_bgp_session_establish_check,
    create_ixia_packet_loss_check,
    create_next_hop_count_check,
)
from taac.steps.step_definitions import (
    create_advertise_withdraw_prefixes_step,
    create_bgp_attribute_churn_step,
    create_bgp_lifecycle_convergence_step,
    create_bgp_nhg_random_storm_step,
    create_bgp_prefixes_med_value_step,
    create_bgp_restoration_baseline_step,
    create_bgp_restoration_probe_step,
    create_bgp_restoration_verification_step,
    create_bgp_route_storm_step,
    create_change_as_path_length_step,
    create_clear_traffic_stats_step,
    create_configure_as_path_pool_step,
    create_configure_bgp_flap_step,
    create_configure_community_pool_step,
    create_configure_extended_community_pool_step,
    create_configure_prefix_length_step,
    create_configure_random_mask_step,
    create_consolidated_convergence_report_step,
    create_cpu_percentile_start_step,
    create_cpu_percentile_stop_step,
    create_daemon_control_step,
    create_drain_convergence_verification_step,
    create_fibagent_bgp_ready_step,
    create_igp_unresolvable_churn_step,
    create_interface_flap_step,
    create_interface_permanent_flap_step,
    create_ixia_device_group_toggle_step,
    create_ixia_gateway_resolution_step,
    create_ixia_packet_capture_step,
    create_longevity_community_churn_step,
    create_longevity_step,
    create_mark_bgp_update_trigger_step,
    create_modify_bgp_prefixes_origin_value_step,
    create_multipath_churn_step,
    create_multipath_nexthop_count_health_check_step,
    create_openr_route_action_step,
    create_randomize_prefix_local_preference_step,
    create_record_jq_timestamp_step,
    create_regenerate_traffic_step,
    create_register_port_channel_min_link_percentage_patcher_step,
    create_register_speed_flip_patcher_step_v2,
    create_restore_bgp_peer_ranges_step,
    create_revert_route_storm_attributes_step,
    create_route_churn_step,
    create_route_convergence_health_check_step,
    create_rss_start_step,
    create_rss_stop_step,
    create_run_task_step,
    create_service_convergence_step,
    create_service_interruption_step,
    create_session_churn_step,
    create_set_bgp_prefixes_local_preference_step,
    create_set_peer_groups_policy_step,
    create_set_route_filter_step,
    create_snapshot_bgp_update_sent_counter_step,
    create_snapshot_bgp_withdraw_sent_counter_step,
    create_start_stop_bgp_peers_step,
    create_start_traffic_step,
    create_stop_traffic_step,
    create_system_reboot_step,
    create_thread_cpu_monitoring_step,
    create_toggle_device_group_step,
    create_update_prefix_count_step,
    create_validated_bgp_route_oscillation_step,
    create_validated_bgp_session_oscillation_step,
    create_validation_step,
    create_verify_bgp_update_send_quiet_step,
    create_verify_bgp_withdraw_send_quiet_step,
    create_verify_openr_pnh_route_state_step,
    create_verify_port_operational_state_step,
    create_verify_port_speed_step_v2,
    create_verify_received_routes_step,
    create_wait_for_bgp_update_sent_step,
    DEFAULT_LINK_UP_WAIT_S,
)
from taac.utils.characterization import (
    characterization_session_key,
    characterization_summary_jq_var,
    CharacterizationConfig,
    KIND_CPU_PERCENTILE,
    KIND_RSS_DELTA,
    PHASE_CONVERGENCE,
)
from taac.health_check.health_check import types as hc_types
from taac.test_as_a_config import types as taac_types
from taac.test_as_a_config.types import (
    ConcurrentStep,
    Params,
    PointInTimeHealthCheck,
    Service,
    ServiceInterruptionTrigger,
    Stage,
    Step,
    StepName,
)


def create_bgp_restart_test_stage(
    device_name: str,
    daemon_name: str = "Bgpcpp",
    sleep_after_disable_seconds: int = 5,
    convergence_wait_seconds: int = 540,
    device_group_regex: str = ".*",
    enable_thread_cpu_monitoring: bool = False,
    thread_cpu_monitoring_interval_seconds: int = 5,
    thread_name_filter: list[str] | None = None,
    enable_bgp_events: bool = True,
    enable_perf_profiling: bool = False,
    enable_offcpu_profiling: bool = False,
    enable_socket_monitoring: bool = False,
    reactivate_device_groups: bool = True,
    cycle_device_groups_before_restart: bool = False,
    adaptive_convergence: bool = False,
    expected_established_sessions: int | None = None,
    parent_prefixes_to_ignore: list[str] | None = None,
    convergence_soft_threshold_seconds: float = 600,
    convergence_hard_timeout_seconds: float = 1200,
    convergence_poll_interval_seconds: float = 5,
) -> Stage:
    """
    Create a standard BGP restart test stage.

    This stage performs the following sequence:
    1. Disable BGP daemon
    2. Sleep for specified duration
    3. Optionally cycle or re-apply IXIA device groups
    4. Enable BGP daemon
    5. Monitor thread CPU during convergence (optional, starts immediately after BGP enable)
    6. For FibAgentBgp with adaptive convergence, wait until FibAgentBgp serves
       its route table, since BGP++ lifecycle convergence does not cover it

    Args:
        device_name: Name of the device
        daemon_name: Name of the daemon to restart (default: "Bgpcpp")
        sleep_after_disable_seconds: Sleep duration after disabling daemon
        convergence_wait_seconds: Wait time for BGP convergence (default: 540s)
        device_group_regex: Regex pattern for device groups to enable
        enable_thread_cpu_monitoring: Enable BGP++ thread CPU monitoring (default: False)
        thread_cpu_monitoring_interval_seconds: CPU sampling interval (default: 5s)
        thread_name_filter: List of thread names to monitor
                           - None (default): Plot top 10 threads by CPU
                           - ["bgpcpp-fiber_bg", "bgpcpp-peer_man", "bgpcpp-rib"]: Core BGP++ threads
                           - ["bgpcpp-fiber_bg"]: Only specific thread(s)
        enable_bgp_events: Enable BGP initialization event tracking (default: True)
                          Events are annotated on the CPU plot timeline
        enable_perf_profiling: Enable perf-based profiling (default: False)
                              Requires flamegraph tools on device
                              Generates flame graphs and top functions reports
                              Includes phased analysis sliced by BGP events
        enable_offcpu_profiling: Enable off-CPU profiling (default: False)
                                Requires enable_perf_profiling=True
                                Captures blocking/waiting time in addition to on-CPU time
                                Generates latency reports and time histograms
                                Thread-level profiling has 5-10% overhead
        reactivate_device_groups: Re-apply matching IXIA device groups before
            restarting the daemon.
        cycle_device_groups_before_restart: Force matching IXIA device groups
            inactive and verify readback before re-enabling them.

    Returns:
        Stage object for BGP restart test

    Note:
        When thread CPU monitoring is enabled, it runs for the entire convergence period.
        The monitoring starts immediately after BGP daemon is enabled to capture startup behavior.

        When perf profiling is enabled (enable_perf_profiling=True):
        - Profiling runs concurrently with CPU monitoring
        - Generates overall flame graph and top functions report
        - If enable_bgp_events=True, also generates phased analysis:
          * Separate flame graphs for each BGP convergence phase
          * Phase-specific top functions reports
          * Starts from PEER_INFO_LOADED onwards (skips early init phases)
    """
    if adaptive_convergence and expected_established_sessions is None:
        raise ValueError(
            "expected_established_sessions is required for adaptive convergence"
        )
    return Stage(
        steps=[
            # Step 1: Disable BGP daemon
            create_daemon_control_step(
                device_name=device_name,
                daemon_name=daemon_name,
                action="disable",
                description=f"Disable {daemon_name} daemon",
            ),
            # Step 2: Sleep after disable
            create_longevity_step(
                duration=sleep_after_disable_seconds,
                description=f"Sleep for {sleep_after_disable_seconds} seconds",
            ),
            *(
                [
                    create_ixia_device_group_toggle_step(
                        enable=False,
                        device_group_name_regex=device_group_regex,
                        description="Toggle all device groups to inactive",
                        require_match=True,
                        verify_readback=True,
                    ),
                    create_ixia_device_group_toggle_step(
                        enable=True,
                        device_group_name_regex=device_group_regex,
                        description="Toggle all device groups back to active",
                        require_match=True,
                        verify_readback=True,
                    ),
                ]
                if cycle_device_groups_before_restart
                else (
                    [
                        create_ixia_device_group_toggle_step(
                            enable=True,
                            device_group_name_regex=device_group_regex,
                            description="Toggle all device groups back to active",
                        )
                    ]
                    if reactivate_device_groups
                    else []
                )
            ),
            # Step 4: Enable BGP daemon
            create_daemon_control_step(
                device_name=device_name,
                daemon_name=daemon_name,
                action="enable",
                description=f"Enable {daemon_name} daemon",
            ),
            # Step 5: Record the daemon restart time for post-test restart detection.
            # This timestamp is used by SERVICE_RESTART_CHECK with
            # expected_restarted_services to detect silent crashes after the
            # intentional restart (uptime should match time since this point).
            Step(
                name=StepName.CUSTOM_STEP,
                description="Record daemon restart completion time",
                step_params=Params(
                    json_params=json.dumps(
                        {
                            "custom_step_name": "record_jq_timestamp",
                            "var_name": "daemon_restart_time",
                        }
                    )
                ),
            ),
            # Step 6: Monitor thread CPU during convergence (optional)
            # If enabled, this runs for the full convergence period and captures
            # CPU utilization from the moment BGP starts up through convergence
            *(
                [
                    create_thread_cpu_monitoring_step(
                        device_name=device_name,
                        duration_minutes=(
                            (int(convergence_hard_timeout_seconds) + 59) // 60
                            if adaptive_convergence
                            else convergence_wait_seconds // 60
                        ),
                        thread_cpu_monitoring_interval_seconds=thread_cpu_monitoring_interval_seconds,
                        thread_name_filter=thread_name_filter,
                        enable_bgp_events=enable_bgp_events,
                        enable_perf_profiling=enable_perf_profiling,
                        enable_offcpu_profiling=enable_offcpu_profiling,
                        enable_socket_monitoring=enable_socket_monitoring,
                        convergence_soft_threshold_seconds=(
                            convergence_soft_threshold_seconds
                            if adaptive_convergence
                            else None
                        ),
                        convergence_hard_timeout_seconds=(
                            convergence_hard_timeout_seconds
                            if adaptive_convergence
                            else None
                        ),
                        convergence_poll_interval_seconds=(
                            convergence_poll_interval_seconds
                            if adaptive_convergence
                            else None
                        ),
                        expected_established_sessions=(
                            expected_established_sessions
                            if adaptive_convergence
                            else None
                        ),
                        parent_prefixes_to_ignore=parent_prefixes_to_ignore,
                    )
                ]
                if enable_thread_cpu_monitoring
                else (
                    [
                        create_bgp_lifecycle_convergence_step(
                            device_name=device_name,
                            expected_established_sessions=(
                                expected_established_sessions or 0
                            ),
                            parent_prefixes_to_ignore=(parent_prefixes_to_ignore or ()),
                            convergence_soft_threshold_seconds=(
                                convergence_soft_threshold_seconds
                            ),
                            convergence_hard_timeout_seconds=(
                                convergence_hard_timeout_seconds
                            ),
                            convergence_poll_interval_seconds=(
                                convergence_poll_interval_seconds
                            ),
                        )
                    ]
                    if adaptive_convergence
                    else [
                        create_longevity_step(
                            duration=convergence_wait_seconds,
                            description=f"Wait for BGP convergence ({convergence_wait_seconds} seconds)",
                        )
                    ]
                )
            ),
            *(
                [
                    create_fibagent_bgp_ready_step(
                        device_name=device_name,
                        convergence_soft_threshold_seconds=(
                            convergence_soft_threshold_seconds
                        ),
                        convergence_hard_timeout_seconds=(
                            convergence_hard_timeout_seconds
                        ),
                        convergence_poll_interval_seconds=(
                            convergence_poll_interval_seconds
                        ),
                    )
                ]
                if daemon_name == "FibAgentBgp" and adaptive_convergence
                else []
            ),
        ],
    )


def create_cold_start_test_stage(
    device_name: str,
    daemon_name: str = "Bgpcpp",
    sleep_after_disable_seconds: int = 30,
    convergence_wait_seconds: int = 500,
    device_group_regex: str = ".*",
    enable_thread_cpu_monitoring: bool = False,
    thread_cpu_monitoring_interval_seconds: int = 5,
    thread_name_filter: list[str] | None = None,
    enable_bgp_events: bool = True,
    enable_perf_profiling: bool = False,
    enable_offcpu_profiling: bool = False,
    enable_socket_monitoring: bool = False,
    adaptive_convergence: bool = False,
    expected_established_sessions: int | None = None,
    parent_prefixes_to_ignore: list[str] | None = None,
    convergence_soft_threshold_seconds: float = 600,
    convergence_hard_timeout_seconds: float = 1200,
    convergence_poll_interval_seconds: float = 5,
    enable_cpu_percentile_characterization: bool = False,
    cpu_characterization_interval_seconds: float = 2.0,
    enable_rss_delta_characterization: bool = False,
    rss_characterization_interval_seconds: float = 3.0,
    characterization_playbook_name: str | None = None,
    gateway_resolution_device_group_names: Sequence[str] = (),
) -> Stage:
    """
    Create a BGP cold start test stage.

    This stage simulates a cold start scenario where BGP daemon initializes
    first without any peer sessions, then all device groups are enabled
    simultaneously to test session establishment from scratch.

    The sequence performed:
    1. Disable BGP daemon
    2. Sleep for specified duration
    3. Enable BGP daemon (initializes without sessions)
    4. Wait for BGP initial convergence to complete (no sessions active)
    5. Toggle all device groups to active (cold start - all sessions establish simultaneously)
    5b. Require every named IXIA gateway MAC (optional)
    6. Monitor thread CPU during convergence (optional)

    Args:
        device_name: Name of the device
        daemon_name: Name of the daemon to cold start (default: "Bgpcpp")
        sleep_after_disable_seconds: Sleep duration after disabling daemon
        convergence_wait_seconds: Wait time for BGP initialization without sessions
        device_group_regex: Regex pattern for device groups to enable for cold start
        enable_thread_cpu_monitoring: Enable BGP++ thread CPU monitoring (default: False)
        thread_cpu_monitoring_interval_seconds: CPU sampling interval (default: 5s)
        thread_name_filter: List of thread names to monitor
                           - None (default): Plot top 10 threads by CPU
                           - ["bgpcpp-fiber_bg", "bgpcpp-peer_man", "bgpcpp-rib"]: Core BGP++ threads
                           - ["bgpcpp-fiber_bg"]: Only specific thread(s)
        enable_bgp_events: Enable BGP initialization event tracking (default: True)
                          Events are annotated on the CPU plot timeline
        enable_perf_profiling: Enable perf-based profiling (default: False)
                              Requires flamegraph tools on device
                              Generates flame graphs and top functions reports
                              Includes phased analysis sliced by BGP events
        enable_offcpu_profiling: Enable off-CPU profiling (default: False)
                                Requires enable_perf_profiling=True
                                Captures blocking/waiting time in addition to on-CPU time
                                Generates latency reports and time histograms
                                Thread-level profiling has 5-10% overhead
        enable_socket_monitoring: Enable socket monitoring (default: False)
        enable_cpu_percentile_characterization: When True, bracket the
            convergence window with an embeddable bgpcpp CPU percentile
            START/STOP pair: START is inserted just before the cold-start toggle
            and STOP just after Step 6, so its background /proc sampler overlaps
            the entire convergence (including the portion during the toggle) and
            emits p70/p80/p95/p99 (raw + per-core). Fully sequential; the thread
            monitor stays a separate step. Default: False.
        cpu_characterization_interval_seconds: Sampling interval (seconds) for
            the CPU percentile START step (default: 2.0). Only used when
            enable_cpu_percentile_characterization is True.
        enable_rss_delta_characterization: When True, bracket the convergence
            with an embeddable bgpcpp RSS delta START/STOP pair: START just
            before the toggle (baseline = pre-convergence idle RSS) and STOP
            after Step 6 (current = post-convergence settled RSS; peak = max
            during convergence). Reported by RSS_DELTA_CHECK. Default: False.
        rss_characterization_interval_seconds: Background VmRSS sampling interval
            (seconds) for the RSS START step (default: 3.0). Only used when
            enable_rss_delta_characterization is True.
        characterization_playbook_name: Name of the calling playbook, embedded in
            the characterization session key and in every TAAC_CHAR log line.
            Required when either characterization flag is True, and deliberately
            has no default: this stage has more than one caller, and a wrong name
            files the run's measurements under another playbook. Ignored when
            both flags are False.
        gateway_resolution_device_group_names: IXIA device groups whose gateway
            MACs must resolve right after the Step 5 toggle, before Step 6
            observes convergence. Empty (default) adds no gate.

    Returns:
        Stage object for BGP cold start test.

    Raises:
        ValueError: Either characterization flag is True and
            characterization_playbook_name is unset.

    Note:
        When thread CPU monitoring is enabled, it runs for the entire convergence period
        after device groups are enabled. The monitoring captures the cold start session
        establishment behavior.

        When perf profiling is enabled (enable_perf_profiling=True):
        - Profiling runs concurrently with CPU monitoring
        - Generates overall flame graph and top functions report
        - If enable_bgp_events=True, also generates phased analysis:
          * Separate flame graphs for each BGP convergence phase
          * Phase-specific top functions reports
          * Starts from PEER_INFO_LOADED onwards (skips early init phases)
    """
    if adaptive_convergence and expected_established_sessions is None:
        raise ValueError(
            "expected_established_sessions is required for adaptive convergence"
        )
    # Sequential prefix: bring the daemon down and back up, then toggle the
    # device groups (the cold-start convergence trigger). This must run once,
    # before any convergence observer.
    prefix_steps = [
        # Step 1: Disable BGP daemon
        create_daemon_control_step(
            device_name=device_name,
            daemon_name=daemon_name,
            action="disable",
            description=f"Disable {daemon_name} daemon",
        ),
        # Step 2: Sleep after disable
        create_longevity_step(
            duration=sleep_after_disable_seconds,
            description=f"Sleep for {sleep_after_disable_seconds} seconds",
        ),
        # Step 3: Enable BGP daemon
        create_daemon_control_step(
            device_name=device_name,
            daemon_name=daemon_name,
            action="enable",
            description=f"Enable {daemon_name} daemon",
        ),
        # Step 4: Record the daemon restart time for post-test restart detection.
        Step(
            name=StepName.CUSTOM_STEP,
            description="Record daemon restart completion time",
            step_params=Params(
                json_params=json.dumps(
                    {
                        "custom_step_name": "record_jq_timestamp",
                        "var_name": "daemon_restart_time",
                    }
                )
            ),
        ),
        *(
            []
            if adaptive_convergence
            else [
                create_longevity_step(
                    duration=180,
                    description="Wait for BGP convergence (180 seconds)",
                )
            ]
        ),
        *(
            [
                create_record_jq_timestamp_step(
                    var_name="convergence_trigger_time",
                    description="Record IXIA peer-enable convergence trigger",
                )
            ]
            if adaptive_convergence
            else []
        ),
    ]
    # Step 5: Toggle device groups (cold start trigger). Kept separate from the
    # prefix so the optional RSS-delta and CPU percentile START brackets can be
    # inserted immediately before it (rss_start_steps then cpu_start_steps in the
    # steps list below) -- the background samplers then bracket the whole
    # convergence, including the portion that happens during the (multi-second)
    # toggle.
    toggle_step = create_ixia_device_group_toggle_step(
        enable=True,
        device_group_name_regex=device_group_regex,
        description="Toggle all device groups back to active",
        require_match=True,
        verify_readback=True,
    )
    # Step 5b: IXIA does not retry a gateway left unresolved when a re-enabled
    # session starts, so require every gateway MAC before observing convergence.
    gateway_steps = (
        [
            create_ixia_gateway_resolution_step(
                gateway_resolution_device_group_names,
                description="Re-resolve IXIA gateway MACs after re-enabling device groups",
            )
        ]
        if gateway_resolution_device_group_names
        else []
    )
    # Step 6: Monitor thread CPU OR wait for convergence.
    # If monitoring is enabled, it runs for the convergence duration and
    # captures CPU activity after the cold start trigger.
    tail_steps = [
        *(
            [
                create_thread_cpu_monitoring_step(
                    device_name=device_name,
                    duration_minutes=(
                        (int(convergence_hard_timeout_seconds) + 59) // 60
                        if adaptive_convergence
                        else convergence_wait_seconds // 60
                    ),
                    thread_cpu_monitoring_interval_seconds=thread_cpu_monitoring_interval_seconds,
                    thread_name_filter=thread_name_filter,
                    enable_bgp_events=enable_bgp_events,
                    enable_perf_profiling=enable_perf_profiling,
                    enable_offcpu_profiling=enable_offcpu_profiling,
                    enable_socket_monitoring=enable_socket_monitoring,
                    convergence_soft_threshold_seconds=(
                        convergence_soft_threshold_seconds
                        if adaptive_convergence
                        else None
                    ),
                    convergence_hard_timeout_seconds=(
                        convergence_hard_timeout_seconds
                        if adaptive_convergence
                        else None
                    ),
                    convergence_poll_interval_seconds=(
                        convergence_poll_interval_seconds
                        if adaptive_convergence
                        else None
                    ),
                    expected_established_sessions=(
                        expected_established_sessions if adaptive_convergence else None
                    ),
                    parent_prefixes_to_ignore=parent_prefixes_to_ignore,
                    convergence_trigger_time_jq_var=(
                        "convergence_trigger_time" if adaptive_convergence else None
                    ),
                )
            ]
            if enable_thread_cpu_monitoring
            else (
                [
                    create_bgp_lifecycle_convergence_step(
                        device_name=device_name,
                        expected_established_sessions=(
                            expected_established_sessions or 0
                        ),
                        parent_prefixes_to_ignore=(parent_prefixes_to_ignore or ()),
                        convergence_soft_threshold_seconds=(
                            convergence_soft_threshold_seconds
                        ),
                        convergence_hard_timeout_seconds=(
                            convergence_hard_timeout_seconds
                        ),
                        convergence_poll_interval_seconds=(
                            convergence_poll_interval_seconds
                        ),
                    )
                ]
                if adaptive_convergence
                else [
                    create_longevity_step(
                        duration=convergence_wait_seconds,
                        description=f"Wait for BGP convergence ({convergence_wait_seconds} seconds)",
                    ),
                ]
            )
        ),
    ]
    # Optional embeddable CPU percentile bracket. START goes right before the
    # toggle so its background sampler covers the entire convergence (including
    # during the toggle); STOP goes after Step 6, which blocks until convergence
    # completes -- so the window is exactly the convergence phase. Fully
    # sequential; the thread monitor stays a separate step.
    # Bound once, non-optional, so the session-key calls below take a str. Unused
    # when neither bracket is enabled, which is why the parameter stays optional.
    characterization_playbook: str = ""
    if enable_cpu_percentile_characterization or enable_rss_delta_characterization:
        if not characterization_playbook_name:
            # The name is embedded in the session key and every TAAC_CHAR log
            # line, so a wrong one silently files this run's numbers under
            # another playbook. Refuse rather than guess: there is no default
            # that is correct for more than one caller.
            raise ValueError(
                "characterization_playbook_name is required when cold-start "
                "CPU-percentile or RSS-delta characterization is enabled"
            )
        characterization_playbook = characterization_playbook_name

    cpu_start_steps = []
    cpu_stop_steps = []
    if enable_cpu_percentile_characterization:
        session_key = characterization_session_key(
            KIND_CPU_PERCENTILE,
            characterization_playbook,
            PHASE_CONVERGENCE,
            device_name,
        )
        cpu_start_steps = [
            create_cpu_percentile_start_step(
                device_name=device_name,
                session_key=session_key,
                interval_seconds=cpu_characterization_interval_seconds,
            )
        ]
        # jq-safe var name (no dots/colons) so a postcheck CPU_PERCENTILE_CHECK
        # can read the stashed summary via jq_params.
        cpu_stop_steps = [
            create_cpu_percentile_stop_step(
                session_key=session_key,
                summary_jq_var=characterization_summary_jq_var(
                    KIND_CPU_PERCENTILE, PHASE_CONVERGENCE
                ),
            )
        ]

    # RSS bracket: START pre-toggle (baseline = pre-convergence idle RSS), STOP
    # after the convergence observer (current = post-convergence settled RSS;
    # peak = max during convergence). Reported by RSS_DELTA_CHECK.
    rss_start_steps = []
    rss_stop_steps = []
    if enable_rss_delta_characterization:
        rss_session_key = characterization_session_key(
            KIND_RSS_DELTA,
            characterization_playbook,
            PHASE_CONVERGENCE,
            device_name,
        )
        rss_start_steps = [
            create_rss_start_step(
                device_name=device_name,
                session_key=rss_session_key,
                interval_seconds=rss_characterization_interval_seconds,
            )
        ]
        rss_stop_steps = [
            create_rss_stop_step(
                session_key=rss_session_key,
                summary_jq_var=characterization_summary_jq_var(
                    KIND_RSS_DELTA, PHASE_CONVERGENCE
                ),
            )
        ]

    return Stage(
        steps=[
            *prefix_steps,
            *rss_start_steps,
            *cpu_start_steps,
            toggle_step,
            *gateway_steps,
            *tail_steps,
            *cpu_stop_steps,
            *rss_stop_steps,
        ]
    )


def create_bgp_session_oscillation_stage(
    ipv4_peer_regex: str,
    ipv6_peer_regex: str,
    test_duration_seconds: int = 3600,
    uptime_seconds: int = 30,
    downtime_seconds: int = 30,
    sessions_per_cycle: int | None = None,
    ipv4_session_count: int | None = None,
    ipv6_session_count: int | None = None,
) -> Stage:
    """
    Create BGP session oscillation stage with two modes:

    Mode 1 - Continuous flapping: IPv4/IPv6 sessions flap continuously
    Usage: create_bgp_session_oscillation_stage(
           ipv4_peer_regex=".*IPV4_EBGP.*",
           ipv6_peer_regex=".*IPV6_EBGP.*"
       )

    Mode 2 - Cycle-based disruption: Different subsets of IPv4/IPv6 sessions disrupted each cycle
    Usage: create_bgp_session_oscillation_stage(
        sessions_per_cycle=64,
        ipv4_peer_regex=".*IPV4_EBGP.*",
        ipv6_peer_regex=".*IPV6_EBGP.*",
        ipv4_session_count=100,
        ipv6_session_count=100,
    )

    Args:
        test_duration_seconds: Total test duration (default: 1 hour)
        uptime_seconds: Session up time per cycle (default: 30s)
        downtime_seconds: Session down time per cycle (default: 30s)
        ipv4_peer_regex: Regex to match IPv4 BGP peers (required for both modes)
        ipv6_peer_regex: Regex to match IPv6 BGP peers (required for both modes)
        sessions_per_cycle: Number of sessions to disrupt per cycle (cycle-based mode)
        ipv4_session_count: Total IPv4 sessions available (cycle-based mode)
        ipv6_session_count: Total IPv6 sessions available (cycle-based mode)

    Returns:
        Stage with BGP oscillation steps
    """
    if not ipv4_peer_regex or not ipv6_peer_regex:
        raise ValueError("Both ipv4_peer_regex and ipv6_peer_regex are required")

    if sessions_per_cycle is not None:
        # Cycle-based disruption mode - requires session counts
        if not ipv4_session_count or not ipv6_session_count:
            raise ValueError(
                "Cycle-based disruption requires both ipv4_session_count and ipv6_session_count"
            )

        return create_cycle_based_session_disruption_stage(
            ipv4_peer_regex=ipv4_peer_regex,
            ipv6_peer_regex=ipv6_peer_regex,
            test_duration_seconds=test_duration_seconds,
            uptime_seconds=uptime_seconds,
            downtime_seconds=downtime_seconds,
            sessions_per_cycle=sessions_per_cycle,
            ipv4_session_count=ipv4_session_count,
            ipv6_session_count=ipv6_session_count,
        )
    else:
        # Continuous flapping mode - IPv4/IPv6 dual regex
        return Stage(
            steps=[
                # Step 1: Enable IPv4 session flapping
                create_configure_bgp_flap_step(
                    peer_regex=ipv4_peer_regex,
                    enable=True,
                    uptime_seconds=uptime_seconds,
                    downtime_seconds=downtime_seconds,
                    description=f"Enable IPv4 BGP flapping: {uptime_seconds}s up, {downtime_seconds}s down",
                ),
                # Step 2: Enable IPv6 session flapping
                create_configure_bgp_flap_step(
                    peer_regex=ipv6_peer_regex,
                    enable=True,
                    uptime_seconds=uptime_seconds,
                    downtime_seconds=downtime_seconds,
                    description=f"Enable IPv6 BGP flapping: {uptime_seconds}s up, {downtime_seconds}s down",
                ),
                # Step 3: Let both IPv4 and IPv6 sessions flap for the duration
                create_longevity_step(
                    duration=test_duration_seconds,
                    description=f"Run IPv4 and IPv6 BGP oscillations for {test_duration_seconds} test_duration_seconds",
                ),
                # Step 4: Disable IPv4 session flapping
                create_configure_bgp_flap_step(
                    peer_regex=ipv4_peer_regex,
                    enable=False,
                    description="Disable IPv4 BGP flapping",
                ),
                # Step 5: Disable IPv6 session flapping
                create_configure_bgp_flap_step(
                    peer_regex=ipv6_peer_regex,
                    enable=False,
                    description="Disable IPv6 BGP flapping",
                ),
            ],
        )


# Helper functions for session disruption logic


def _calculate_session_indices(
    cycle: int,
    sessions_per_cycle: int,
    total_session_count: int,
) -> tuple[int, int]:
    """Calculate start and end indices for session disruption in a cycle.

    Note: IXIA BGP session indices are 1-based, not 0-based.
    """
    # Calculate 0-based indices first
    start_idx_0_based = (cycle * sessions_per_cycle) % total_session_count
    end_idx_0_based = start_idx_0_based + sessions_per_cycle - 1
    if end_idx_0_based >= total_session_count:
        end_idx_0_based = total_session_count - 1

    # Convert to 1-based indices for IXIA
    start_idx = start_idx_0_based + 1
    end_idx = end_idx_0_based + 1
    return start_idx, end_idx


def _create_session_disruption_cycle_steps(
    cycle_num: int,
    num_cycles: int,
    session_groups: list[dict[str, Any]],
    uptime_seconds: int,
    downtime_seconds: int,
    context_name: str = "",
) -> list[Step]:
    """
    Create the standard disruption cycle steps: stop sessions, wait, start sessions, wait.

    Args:
        cycle_num: Current cycle number (1-indexed)
        num_cycles: Total number of cycles
        session_groups: List of session group definitions, each containing:
            - 'peer_regex': Regex to match peers
            - 'start_idx': Start index for sessions
            - 'end_idx': End index for sessions
            - 'session_count': Number of sessions to disrupt
            - 'description': Description for the session type (e.g., "IPv4", "IPv6")
        uptime_seconds: Session up time
        downtime_seconds: Session down time
        context_name: Additional context for descriptions (e.g., plane name)

    Returns:
        List of steps for this disruption cycle
    """
    context_prefix = f"({context_name}) " if context_name else ""
    steps = []

    # Step 1 & 2: Disable all session groups
    for group in session_groups:
        steps.append(
            create_start_stop_bgp_peers_step(
                peer_regex=group["peer_regex"],
                start=False,
                start_idx=group["start_idx"],
                end_idx=group["end_idx"],
                description=f"Cycle {cycle_num}/{num_cycles} {context_prefix}: Stop {group['description']} sessions {group['start_idx']}-{group['end_idx']} ({group['session_count']} sessions)",
            )
        )

    # Step 3: Wait for downtime duration
    steps.append(
        create_longevity_step(
            duration=downtime_seconds,
            description=f"Cycle {cycle_num}/{num_cycles} {context_prefix}: Keep sessions DOWN for {downtime_seconds}s",
        )
    )

    # Step 4 & 5: Re-enable all session groups
    for group in session_groups:
        steps.append(
            create_start_stop_bgp_peers_step(
                peer_regex=group["peer_regex"],
                start=True,
                start_idx=group["start_idx"],
                end_idx=group["end_idx"],
                description=f"Cycle {cycle_num}/{num_cycles} {context_prefix}: Start {group['description']} sessions {group['start_idx']}-{group['end_idx']} ({group['session_count']} sessions)",
            )
        )

    # Step 6: Wait for uptime duration (skip for last cycle)
    steps.append(
        create_longevity_step(
            duration=uptime_seconds,
            description=f"Cycle {cycle_num}/{num_cycles} {context_prefix}: Keep sessions UP for {uptime_seconds}s",
        )
    )

    return steps


def create_cycle_based_session_disruption_stage(
    ipv4_peer_regex: str,
    ipv6_peer_regex: str,
    test_duration_seconds: int,
    uptime_seconds: int,
    downtime_seconds: int,
    sessions_per_cycle: int,
    ipv4_session_count: int,
    ipv6_session_count: int,
    convergence_wait_seconds: int = 120,
) -> Stage:
    """
    Create stage that cycles through different subsets of IPv4 and IPv6 BGP sessions for disruption.

    This approach disrupts both IPv4 and IPv6 sessions simultaneously using session start/end indices,
    splitting the sessions_per_cycle between the two address families.

    Args:
        ipv4_peer_regex: Regex to match IPv4 BGP peers
        ipv6_peer_regex: Regex to match IPv6 BGP peers
        test_duration_seconds: Total test duration
        uptime_seconds: Session up time per cycle
        downtime_seconds: Session down time per cycle
        sessions_per_cycle: Total number of sessions to disrupt per cycle (split between v4/v6)
        ipv4_session_count: Total IPv4 sessions available
        ipv6_session_count: Total IPv6 sessions available
        convergence_wait_seconds: Time to wait for sessions to re-establish after cycles (default: 120s)

    Returns:
        Stage with explicit cycle-based disruption steps for IPv4 and IPv6 sessions
    """
    cycle_duration = uptime_seconds + downtime_seconds
    num_cycles = test_duration_seconds // cycle_duration

    # Split sessions between IPv4 and IPv6 (roughly 50/50)
    ipv4_sessions_per_cycle = sessions_per_cycle // 2
    ipv6_sessions_per_cycle = sessions_per_cycle - ipv4_sessions_per_cycle

    steps = []

    for cycle in range(num_cycles):
        cycle_num = cycle + 1

        # Calculate session indices for both IPv4 and IPv6
        ipv4_start_idx, ipv4_end_idx = _calculate_session_indices(
            cycle, ipv4_sessions_per_cycle, ipv4_session_count
        )
        ipv6_start_idx, ipv6_end_idx = _calculate_session_indices(
            cycle, ipv6_sessions_per_cycle, ipv6_session_count
        )

        # Define session groups for this cycle
        session_groups = [
            {
                "peer_regex": ipv4_peer_regex,
                "start_idx": ipv4_start_idx,
                "end_idx": ipv4_end_idx,
                "session_count": ipv4_sessions_per_cycle,
                "description": "IPv4",
            },
            {
                "peer_regex": ipv6_peer_regex,
                "start_idx": ipv6_start_idx,
                "end_idx": ipv6_end_idx,
                "session_count": ipv6_sessions_per_cycle,
                "description": "IPv6",
            },
        ]

        # Create disruption steps for this cycle
        cycle_steps = _create_session_disruption_cycle_steps(
            cycle_num=cycle_num,
            num_cycles=num_cycles,
            session_groups=session_groups,
            uptime_seconds=uptime_seconds,
            downtime_seconds=downtime_seconds,
        )
        steps.extend(cycle_steps)

    # Re-enable ALL sessions to ensure clean state for postchecks
    steps.append(
        create_start_stop_bgp_peers_step(
            peer_regex=ipv4_peer_regex,
            start=True,
            start_idx=1,
            end_idx=ipv4_session_count,
            description=f"Re-enable ALL IPv4 sessions (1-{ipv4_session_count})",
        )
    )
    steps.append(
        create_start_stop_bgp_peers_step(
            peer_regex=ipv6_peer_regex,
            start=True,
            start_idx=1,
            end_idx=ipv6_session_count,
            description=f"Re-enable ALL IPv6 sessions (1-{ipv6_session_count})",
        )
    )
    # Wait for all sessions to re-establish
    steps.append(
        create_longevity_step(
            duration=convergence_wait_seconds,
            description=f"Wait for all BGP sessions to re-establish ({convergence_wait_seconds}s)",
        )
    )

    return Stage(steps=steps)


def create_validated_ebgp_session_oscillation_stage(
    device_name: str,
    ipv4_peer_regex: str,
    ipv6_peer_regex: str,
    ipv4_session_count: int,
    ipv6_session_count: int,
    expected_established_sessions: int,
    test_duration_seconds: int = 1800,
    uptime_seconds: int = 30,
    downtime_seconds: int = 30,
    sessions_per_cycle: int = 70,
    parent_prefixes_to_ignore: Sequence[str] = (),
) -> Stage:
    """Create dual-stack eBGP oscillations with exact per-cycle validation."""
    if sessions_per_cycle < 2:
        raise ValueError(
            "sessions_per_cycle must be at least 2 for dual-stack distribution"
        )
    ipv4_width = sessions_per_cycle // 2
    ipv6_width = sessions_per_cycle - ipv4_width
    groups = [
        {
            "name": "ebgp_ipv4",
            "peer_regex": ipv4_peer_regex,
            "session_count": ipv4_session_count,
            "sessions_per_cycle": ipv4_width,
        },
        {
            "name": "ebgp_ipv6",
            "peer_regex": ipv6_peer_regex,
            "session_count": ipv6_session_count,
            "sessions_per_cycle": ipv6_width,
        },
    ]
    return Stage(
        steps=[
            create_validated_bgp_session_oscillation_step(
                device_name=device_name,
                session_groups=groups,
                cycle_schedule=[["ebgp_ipv4", "ebgp_ipv6"]],
                expected_established_sessions=expected_established_sessions,
                test_duration_seconds=test_duration_seconds,
                uptime_seconds=uptime_seconds,
                downtime_seconds=downtime_seconds,
                parent_prefixes_to_ignore=parent_prefixes_to_ignore,
                description="Run validated dual-stack eBGP session oscillations",
                ixia_restore_timeout_floor_seconds=180,
            )
        ]
    )


def create_session_churn_stage(
    *,
    hostname: str,
    session_churn: SessionChurn,
    description: str = "Run validated BGP session oscillations",
) -> Stage:
    """Create one Stage from a reusable typed session-churn specification."""
    return Stage(
        steps=[
            create_session_churn_step(
                hostname=hostname,
                session_churn=session_churn,
                description=description,
            )
        ]
    )


def create_plane_based_session_disruption_stage(
    plane_definitions: list[dict[str, Any]],
    test_duration_seconds: int,
    uptime_seconds: int,
    downtime_seconds: int,
    sessions_per_plane: int = 16,  # Default sessions per plane to disrupt
    convergence_wait_seconds: int = 120,
) -> Stage:
    """
    Create stage that cycles through different planes for BGP session disruption.

    This approach is designed for iBGP scenarios where sessions are organized by planes.
    It cycles through planes (e.g., DC plane1, DC plane2, MP plane1, etc.) and within
    each plane disrupts a subset of both IPv4 and IPv6 sessions.

    Args:
        plane_definitions: List of plane definitions, each containing:
            - 'name': Human-readable plane name (e.g., "DC Plane 1")
            - 'ipv4_regex': Regex to match IPv4 sessions for this plane
            - 'ipv6_regex': Regex to match IPv6 sessions for this plane
            - 'ipv4_session_count': Total IPv4 sessions in this plane
            - 'ipv6_session_count': Total IPv6 sessions in this plane
        test_duration_seconds: Total test duration
        uptime_seconds: Session up time per cycle
        downtime_seconds: Session down time per cycle
        sessions_per_plane: Number of sessions to disrupt per plane (split between v4/v6)
        convergence_wait_seconds: Time to wait for sessions to re-establish after cycles (default: 120s)

    Returns:
        Stage with plane-based session disruption steps

    Example usage:
        plane_definitions = [
            {
                'name': 'DC Plane 1',
                'ipv4_regex': '.*IBGP.*DC.*PLANE1.*IPV4.*',
                'ipv6_regex': '.*IBGP.*DC.*PLANE1.*IPV6.*',
                'ipv4_session_count': 50,
                'ipv6_session_count': 50,
            },
            {
                'name': 'DC Plane 2',
                'ipv4_regex': '.*IBGP.*DC.*PLANE2.*IPV4.*',
                'ipv6_regex': '.*IBGP.*DC.*PLANE2.*IPV6.*',
                'ipv4_session_count': 50,
                'ipv6_session_count': 50,
            },
            # ... more planes
        ]
    """
    cycle_duration = uptime_seconds + downtime_seconds
    num_cycles = test_duration_seconds // cycle_duration
    num_planes = len(plane_definitions)

    if num_planes == 0:
        raise ValueError("At least one plane definition is required")

    # Split sessions per plane between IPv4 and IPv6
    ipv4_sessions_per_plane = sessions_per_plane // 2
    ipv6_sessions_per_plane = sessions_per_plane - ipv4_sessions_per_plane

    steps = []

    for cycle in range(num_cycles):
        cycle_num = cycle + 1

        # Select which plane to target this cycle (round-robin through planes)
        plane_idx = cycle % num_planes
        plane = plane_definitions[plane_idx]
        plane_name = plane["name"]

        # Calculate session indices for this plane and cycle
        plane_cycle = (
            cycle // num_planes
        )  # How many times we've cycled through all planes

        # Calculate IPv4 and IPv6 session indices using helper function
        ipv4_start_idx, ipv4_end_idx = _calculate_session_indices(
            plane_cycle, ipv4_sessions_per_plane, plane["ipv4_session_count"]
        )
        ipv6_start_idx, ipv6_end_idx = _calculate_session_indices(
            plane_cycle, ipv6_sessions_per_plane, plane["ipv6_session_count"]
        )

        # Step 1: Disable IPv4 sessions in the target plane
        steps.append(
            create_start_stop_bgp_peers_step(
                peer_regex=plane["ipv4_regex"],
                start=False,
                start_idx=ipv4_start_idx,
                end_idx=ipv4_end_idx,
                description=f"Cycle {cycle_num}/{num_cycles} ({plane_name}): Stop IPv4 sessions {ipv4_start_idx}-{ipv4_end_idx} ({ipv4_sessions_per_plane} sessions)",
            )
        )

        # Step 2: Disable IPv6 sessions in the target plane
        steps.append(
            create_start_stop_bgp_peers_step(
                peer_regex=plane["ipv6_regex"],
                start=False,
                start_idx=ipv6_start_idx,
                end_idx=ipv6_end_idx,
                description=f"Cycle {cycle_num}/{num_cycles} ({plane_name}): Stop IPv6 sessions {ipv6_start_idx}-{ipv6_end_idx} ({ipv6_sessions_per_plane} sessions)",
            )
        )

        # Step 3: Wait for downtime duration
        steps.append(
            create_longevity_step(
                duration=downtime_seconds,
                description=f"Cycle {cycle_num}/{num_cycles} ({plane_name}): Keep sessions DOWN for {downtime_seconds}s",
            )
        )

        # Step 4: Re-enable IPv4 sessions in the target plane
        steps.append(
            create_start_stop_bgp_peers_step(
                peer_regex=plane["ipv4_regex"],
                start=True,
                start_idx=ipv4_start_idx,
                end_idx=ipv4_end_idx,
                description=f"Cycle {cycle_num}/{num_cycles} ({plane_name}): Start IPv4 sessions {ipv4_start_idx}-{ipv4_end_idx} ({ipv4_sessions_per_plane} sessions)",
            )
        )

        # Step 5: Re-enable IPv6 sessions in the target plane
        steps.append(
            create_start_stop_bgp_peers_step(
                peer_regex=plane["ipv6_regex"],
                start=True,
                start_idx=ipv6_start_idx,
                end_idx=ipv6_end_idx,
                description=f"Cycle {cycle_num}/{num_cycles} ({plane_name}): Start IPv6 sessions {ipv6_start_idx}-{ipv6_end_idx} ({ipv6_sessions_per_plane} sessions)",
            )
        )

        # Step 6: Wait for uptime duration (skip for last cycle)
        steps.append(
            create_longevity_step(
                duration=uptime_seconds,
                description=f"Cycle {cycle_num}/{num_cycles} ({plane_name}): Keep sessions UP for {uptime_seconds}s",
            )
        )

    # Re-enable ALL sessions across all planes to ensure clean state for postchecks
    for plane in plane_definitions:
        steps.append(
            create_start_stop_bgp_peers_step(
                peer_regex=plane["ipv4_regex"],
                start=True,
                start_idx=1,
                end_idx=plane["ipv4_session_count"],
                description=f"Re-enable ALL IPv4 sessions for {plane['name']} (1-{plane['ipv4_session_count']})",
            )
        )
        steps.append(
            create_start_stop_bgp_peers_step(
                peer_regex=plane["ipv6_regex"],
                start=True,
                start_idx=1,
                end_idx=plane["ipv6_session_count"],
                description=f"Re-enable ALL IPv6 sessions for {plane['name']} (1-{plane['ipv6_session_count']})",
            )
        )
    # Wait for all sessions to re-establish
    steps.append(
        create_longevity_step(
            duration=convergence_wait_seconds,
            description=f"Wait for all BGP sessions to re-establish ({convergence_wait_seconds}s)",
        )
    )

    return Stage(steps=steps)


def generate_tornado_plane_definitions(
    ipv4_peer_regex: str,
    ipv6_peer_regex: str,
    tornado_planes: list[int],
    session_type: str,
    ipv4_sessions_per_plane: int = 50,
    ipv6_sessions_per_plane: int = 50,
) -> list[dict[str, Any]]:
    """
    Generate tornado plane definitions for BGP sessions.

    This helper function creates plane definitions for both EB and MP variants
    based on the requested session types and tornado planes.

    Args:
        ipv4_peer_regex: Simple IPv4 regex pattern (e.g., ".*IPV4_IBGP.*")
        ipv6_peer_regex: Simple IPv6 regex pattern (e.g., ".*IPV6_IBGP.*")
        tornado_planes: List of tornado plane numbers (e.g., [1, 2, 3, 4])
        session_type: Type of sessions to generate - "eb", "mp", or "both"
        ipv4_sessions_per_plane: Number of IPv4 sessions per plane (for cycle-based mode)
        ipv6_sessions_per_plane: Number of IPv6 sessions per plane (for cycle-based mode)

    Returns:
        List of plane definitions, each containing:
            - 'name': Human-readable plane name (e.g., "Tornado Plane 1 EB")
            - 'plane_num': Tornado plane number
            - 'role': Structured session role ("EB" or "MP")
            - 'ipv4_regex': Plane-specific IPv4 regex pattern
            - 'ipv6_regex': Plane-specific IPv6 regex pattern
            - 'ipv4_session_count': Number of IPv4 sessions (for cycle-based mode)
            - 'ipv6_session_count': Number of IPv6 sessions (for cycle-based mode)

    Example:
        generate_tornado_plane_definitions(
            ipv4_peer_regex=".*IPV4_IBGP.*",
            ipv6_peer_regex=".*IPV6_IBGP.*",
            tornado_planes=[1, 2],
            session_type="both",
        )
    """
    # Validate session_type parameter
    valid_session_types = {"eb", "mp", "both"}
    if session_type not in valid_session_types:
        raise ValueError(
            f"session_type must be one of {valid_session_types}, got: {session_type}"
        )

    plane_definitions = []

    # Generate tornado planes with requested session types
    for plane_num in tornado_planes:
        # Generate EB variant if requested
        if session_type in ("eb", "both"):
            ipv4_eb_regex = transform_to_plane_regex(
                ipv4_peer_regex, plane_num, "EB", "IPV4_IBGP"
            )
            ipv6_eb_regex = transform_to_plane_regex(
                ipv6_peer_regex, plane_num, "EB", "IPV6_IBGP"
            )

            plane_definitions.append(
                {
                    "name": f"Tornado Plane {plane_num} EB",
                    "plane_num": plane_num,
                    "role": "EB",
                    "ipv4_regex": ipv4_eb_regex,
                    "ipv6_regex": ipv6_eb_regex,
                    "ipv4_session_count": ipv4_sessions_per_plane,
                    "ipv6_session_count": ipv6_sessions_per_plane,
                }
            )

        # Generate MP variant if requested
        if session_type in ("mp", "both"):
            ipv4_mp_regex = transform_to_plane_regex(
                ipv4_peer_regex, plane_num, "MP", "IPV4_IBGP"
            )
            ipv6_mp_regex = transform_to_plane_regex(
                ipv6_peer_regex, plane_num, "MP", "IPV6_IBGP"
            )

            plane_definitions.append(
                {
                    "name": f"Tornado Plane {plane_num} MP",
                    "plane_num": plane_num,
                    "role": "MP",
                    "ipv4_regex": ipv4_mp_regex,
                    "ipv6_regex": ipv6_mp_regex,
                    "ipv4_session_count": ipv4_sessions_per_plane,
                    "ipv6_session_count": ipv6_sessions_per_plane,
                }
            )

    return plane_definitions


def transform_to_plane_regex(
    user_regex: str, plane_num: int, session_type: str, protocol: str
) -> str:
    """
    Transform a user-provided regex pattern into a plane-specific regex pattern.

    This function is more robust than simple string replacement and handles various
    user input patterns flexibly.

    Args:
        user_regex: User-provided regex pattern (e.g., ".*IPV4_IBGP.*", ".*IPV4_IBGP$")
        plane_num: Tornado plane number (e.g., 1, 2, 3, 4)
        session_type: Type of session ("EB" or "MP")
        protocol: Protocol identifier ("IPV4_IBGP" or "IPV6_IBGP")

    Returns:
        Plane-specific regex pattern (e.g., ".*IPV4_IBGP_PLANE_1_REMOTE_EB$")

    Examples:
        transform_to_plane_regex(".*IPV4_IBGP.*", 1, "EB", "IPV4_IBGP")
        -> ".*IPV4_IBGP_PLANE_1_REMOTE_EB$"

        transform_to_plane_regex(".*IPV4_IBGP$", 2, "MP", "IPV4_IBGP")
        -> ".*IPV4_IBGP_PLANE_2_REMOTE_MP$"

        transform_to_plane_regex("DEVICE_GROUP_IPV6_IBGP.*", 3, "EB", "IPV6_IBGP")
        -> "DEVICE_GROUP_IPV6_IBGP_PLANE_3_REMOTE_EB$"
    """

    # Create the target pattern we want to generate
    target_pattern = f".*{protocol}_PLANE_{plane_num}_REMOTE_{session_type}$"

    # Handle various user input patterns by finding the protocol and replacing appropriately
    if protocol in user_regex:
        # Find the protocol in the user regex and build the replacement
        # Handle patterns like: ".*IPV4_IBGP.*", ".*IPV4_IBGP$", "DEVICE_GROUP_IPV4_IBGP.*"

        # Find everything before the protocol
        match = re.search(f"(.*?){re.escape(protocol)}", user_regex)
        if match:
            prefix = match.group(1)
            # Build the new pattern with the same prefix
            return f"{prefix}{protocol}_PLANE_{plane_num}_REMOTE_{session_type}$"

    # Fallback: If we can't parse the pattern, return a sensible default
    # This shouldn't happen in normal usage but provides robustness
    return target_pattern


def create_plane_continuous_flapping_stage(
    plane_definitions: list[dict[str, Any]],
    test_duration_seconds: int,
    uptime_seconds: int,
    downtime_seconds: int,
) -> Stage:
    """
    Create a stage with continuous BGP flapping for all specified plane sessions.

    This helper function creates steps to enable flapping, run for duration, then disable flapping
    for all plane definitions provided.

    Args:
        plane_definitions: List of plane definitions, each containing:
            - 'name': Human-readable plane name (e.g., "Tornado Plane 1 EB")
            - 'ipv4_regex': Plane-specific IPv4 regex pattern
            - 'ipv6_regex': Plane-specific IPv6 regex pattern
        test_duration_seconds: Total test duration
        uptime_seconds: Session up time per flap cycle
        downtime_seconds: Session down time per flap cycle

    Returns:
        Stage with continuous flapping steps for all plane sessions

    Example:
        plane_definitions = [
            {
                "name": "Tornado Plane 1 EB",
                "ipv4_regex": ".*IPV4_IBGP_PLANE_1_REMOTE_EB$",
                "ipv6_regex": ".*IPV6_IBGP_PLANE_1_REMOTE_EB$",
            }
        ]
        stage = create_plane_continuous_flapping_stage(
            plane_definitions=plane_definitions,
            test_duration_seconds=3600,
            uptime_seconds=30,
            downtime_seconds=30,
        )
    """
    duration_minutes = test_duration_seconds // 60
    steps: list[Step] = []

    # Enable flapping for all plane regex patterns
    for plane_def in plane_definitions:
        steps.extend(
            [
                create_configure_bgp_flap_step(
                    peer_regex=plane_def["ipv4_regex"],
                    enable=True,
                    uptime_seconds=uptime_seconds,
                    downtime_seconds=downtime_seconds,
                    description=f"Enable {plane_def['name']} IPv4 BGP flapping: {uptime_seconds}s up, {downtime_seconds}s down",
                ),
                create_configure_bgp_flap_step(
                    peer_regex=plane_def["ipv6_regex"],
                    enable=True,
                    uptime_seconds=uptime_seconds,
                    downtime_seconds=downtime_seconds,
                    description=f"Enable {plane_def['name']} IPv6 BGP flapping: {uptime_seconds}s up, {downtime_seconds}s down",
                ),
            ]
        )

    # Let all plane sessions flap for the duration
    steps.append(
        create_longevity_step(
            duration=test_duration_seconds,
            description=f"Run plane-aware BGP continuous flapping for {duration_minutes} minutes",
        )
    )

    # Disable flapping for all plane regex patterns
    for plane_def in plane_definitions:
        steps.extend(
            [
                create_configure_bgp_flap_step(
                    peer_regex=plane_def["ipv4_regex"],
                    enable=False,
                    description=f"Disable {plane_def['name']} IPv4 BGP flapping",
                ),
                create_configure_bgp_flap_step(
                    peer_regex=plane_def["ipv6_regex"],
                    enable=False,
                    description=f"Disable {plane_def['name']} IPv6 BGP flapping",
                ),
            ]
        )

    return Stage(steps=steps)


def create_plane_aware_bgp_session_oscillation_stage(
    ipv4_peer_regex: str,
    ipv6_peer_regex: str,
    test_duration_seconds: int = 3600,
    uptime_seconds: int = 30,
    downtime_seconds: int = 30,
    sessions_per_plane: int | None = None,
    ipv4_sessions_per_plane: int = 50,
    ipv6_sessions_per_plane: int = 50,
    tornado_planes: list[int] | None = None,
    session_type: str = "both",
) -> Stage:
    """
    Create a plane-aware BGP session oscillation stage with two modes:

    Mode 1 - Continuous flapping: All plane sessions flap continuously
    Usage: create_plane_aware_bgp_session_oscillation_stage(
           ipv4_peer_regex=".*IPV4_IBGP.*",
           ipv6_peer_regex=".*IPV6_IBGP.*",
           session_type="eb"  # or "mp" or "both"
       )

    Mode 2 - Cycle-based disruption: Different planes disrupted each cycle
    Usage: create_plane_aware_bgp_session_oscillation_stage(
        sessions_per_plane=16,
        ipv4_peer_regex=".*IPV4_IBGP.*",
        ipv6_peer_regex=".*IPV6_IBGP.*",
        ipv4_sessions_per_plane=50,
        ipv6_sessions_per_plane=50,
        session_type="both"
    )

    Args:
        ipv4_peer_regex: Simple IPv4 regex pattern (e.g., ".*IPV4_IBGP.*")
        ipv6_peer_regex: Simple IPv6 regex pattern (e.g., ".*IPV6_IBGP.*")
        test_duration_seconds: Total test duration (default: 1 hour)
        uptime_seconds: Session up time per cycle (default: 30s)
        downtime_seconds: Session down time per cycle (default: 30s)
        sessions_per_plane: Number of sessions to disrupt per plane (cycle-based mode)
        ipv4_sessions_per_plane: Number of IPv4 sessions per plane
        ipv6_sessions_per_plane: Number of IPv6 sessions per plane
        tornado_planes: List of tornado plane numbers (default: [1, 2, 3, 4])
        session_type: Type of sessions to flap - "eb", "mp", or "both" (default: "both")

    Returns:
        Stage with plane-aware session disruption

    Example usage:
        # Continuous flapping mode - all EB sessions flap simultaneously
        create_plane_aware_bgp_session_oscillation_stage(
            ipv4_peer_regex=".*IPV4_IBGP.*",
            ipv6_peer_regex=".*IPV6_IBGP.*",
            session_type="eb",
        )

        # Cycle-based disruption mode - cycle through planes
        create_plane_aware_bgp_session_oscillation_stage(
            sessions_per_plane=16,
            ipv4_peer_regex=".*IPV4_IBGP.*",
            ipv6_peer_regex=".*IPV6_IBGP.*",
            ipv4_sessions_per_plane=50,
            ipv6_sessions_per_plane=50,
            session_type="both",
        )
    """
    if tornado_planes is None:
        tornado_planes = [1, 2, 3, 4]

    # Validate session_type parameter
    valid_session_types = {"eb", "mp", "both"}
    if session_type not in valid_session_types:
        raise ValueError(
            f"session_type must be one of {valid_session_types}, got: {session_type}"
        )

    # Use helper function to generate tornado plane definitions
    plane_definitions = generate_tornado_plane_definitions(
        ipv4_peer_regex=ipv4_peer_regex,
        ipv6_peer_regex=ipv6_peer_regex,
        tornado_planes=tornado_planes,
        session_type=session_type,
        ipv4_sessions_per_plane=ipv4_sessions_per_plane,
        ipv6_sessions_per_plane=ipv6_sessions_per_plane,
    )

    if sessions_per_plane is not None:
        # Cycle-based disruption mode - requires plane session counts
        return create_plane_based_session_disruption_stage(
            plane_definitions=plane_definitions,
            test_duration_seconds=test_duration_seconds,
            uptime_seconds=uptime_seconds,
            downtime_seconds=downtime_seconds,
            sessions_per_plane=sessions_per_plane,
        )
    else:
        # Continuous flapping mode - all plane sessions flap simultaneously
        return create_plane_continuous_flapping_stage(
            plane_definitions=plane_definitions,
            test_duration_seconds=test_duration_seconds,
            uptime_seconds=uptime_seconds,
            downtime_seconds=downtime_seconds,
        )


def create_validated_plane_bgp_session_oscillation_stage(
    device_name: str,
    ipv4_peer_regex: str,
    ipv6_peer_regex: str,
    ipv4_sessions_per_plane: int,
    ipv6_sessions_per_plane: int,
    expected_established_sessions: int,
    test_duration_seconds: int = 1800,
    uptime_seconds: int = 30,
    downtime_seconds: int = 30,
    sessions_per_cycle: int = 16,
    tornado_planes: list[int] | None = None,
    session_type: str = "both",
    parent_prefixes_to_ignore: Sequence[str] = (),
) -> Stage:
    """Create plane/role-aware iBGP oscillations with trigger validation.

    Args:
        device_name: DUT whose iBGP sessions are validated.
        ipv4_peer_regex: Base regex used to select IPv4 peers by plane and role.
        ipv6_peer_regex: Base regex used to select IPv6 peers by plane and role.
        ipv4_sessions_per_plane: Available IPv4 sessions for each plane and role.
        ipv6_sessions_per_plane: Available IPv6 sessions for each plane and role.
        expected_established_sessions: Required total established-session count.
        test_duration_seconds: Nominal duration for the oscillation schedule.
        uptime_seconds: Stable recovery interval required after each up transition.
        downtime_seconds: Stable interval required after each down transition.
        sessions_per_cycle: Total sessions targeted per scheduled dual-stack pair.
            Half are assigned to IPv4, with any remainder assigned to IPv6.
        tornado_planes: Plane numbers to schedule, or all four planes by default.
        session_type: Plane roles to include: eb, mp, or both.
        parent_prefixes_to_ignore: Peer addresses excluded from session snapshots.

    Returns:
        A stage containing one validated oscillation step with a round-robin
        schedule of IPv4/IPv6 groups for each selected plane and role.

    Raises:
        ValueError: If no groups can be generated or the cycle width is invalid.
    """
    planes = tornado_planes if tornado_planes is not None else [1, 2, 3, 4]
    definitions = generate_tornado_plane_definitions(
        ipv4_peer_regex=ipv4_peer_regex,
        ipv6_peer_regex=ipv6_peer_regex,
        tornado_planes=planes,
        session_type=session_type,
        ipv4_sessions_per_plane=ipv4_sessions_per_plane,
        ipv6_sessions_per_plane=ipv6_sessions_per_plane,
    )
    if not definitions:
        raise ValueError(
            "no plane definitions generated; verify tornado_planes and peer regexes"
        )
    if sessions_per_cycle < 2:
        raise ValueError("sessions_per_cycle must be at least 2")
    ipv4_width = sessions_per_cycle // 2
    ipv6_width = sessions_per_cycle - ipv4_width
    if ipv4_width > ipv4_sessions_per_plane or ipv6_width > ipv6_sessions_per_plane:
        raise ValueError(
            "sessions_per_cycle exceeds the available IPv4 or IPv6 sessions"
        )
    groups: list[dict[str, Any]] = []
    schedule: list[list[str]] = []
    for definition in definitions:
        plane_num = int(definition["plane_num"])
        role = str(definition["role"]).lower()
        if role not in {"eb", "mp"}:
            raise ValueError(f"unsupported plane definition role: {definition['role']}")
        group_prefix = f"plane_{plane_num}_{role}"
        v4_name, v6_name = f"{group_prefix}_ipv4", f"{group_prefix}_ipv6"
        groups.extend(
            [
                {
                    "name": v4_name,
                    "peer_regex": definition["ipv4_regex"],
                    "session_count": definition["ipv4_session_count"],
                    "sessions_per_cycle": ipv4_width,
                },
                {
                    "name": v6_name,
                    "peer_regex": definition["ipv6_regex"],
                    "session_count": definition["ipv6_session_count"],
                    "sessions_per_cycle": ipv6_width,
                },
            ]
        )
        schedule.append([v4_name, v6_name])
    return Stage(
        steps=[
            create_validated_bgp_session_oscillation_step(
                device_name=device_name,
                session_groups=groups,
                cycle_schedule=schedule,
                expected_established_sessions=expected_established_sessions,
                test_duration_seconds=test_duration_seconds,
                uptime_seconds=uptime_seconds,
                downtime_seconds=downtime_seconds,
                parent_prefixes_to_ignore=parent_prefixes_to_ignore,
                description="Run validated per-plane iBGP session oscillations",
                ixia_restore_timeout_floor_seconds=600,
            )
        ]
    )


def create_bgp_igp_instability_unresolvable_pnhs_stage(
    device_name: str,
    start_ipv4s: list[str],
    start_ipv6s: list[str],
    tcp_dump_capture_interface: str = "any",
    count: int = 63,
    step: int = 2,
    delete_count: int = 20,
    update_timeout_seconds: int = 60,
    stability_duration_seconds: int = 1800,
) -> Stage:
    """
    Create a test stage to verify BGP convergence behavior when IGP routes become unavailable.

    This stage tests BGP's handling of unresolvable Protocol Next-Hops (PNHs) by deleting
    Open/R routes that BGP uses to resolve next-hops. When these IGP routes are removed,
    BGP next-hops become unresolvable, simulating IGP instability. The test verifies that
    BGP converges properly and remains stable without continuous route updates.

    The test sequence:
    1. Verify the selected PNH routes exist in FibAgent Open/R and hardware FIB
    2. Snapshot BGP++'s cumulative sent-UPDATE and withdrawal counters
    3. Delete Open/R routes sequentially and verify the selected PNH routes disappear
    4. Require an UPDATE within the bounded convergence window; if this
       fails, observe through the stability budget to report any late UPDATE
    5. Soak for 30 minutes to ensure sustained convergence after an in-window UPDATE
    6. Verify that no further UPDATEs occurred during the soak and that no
       withdrawals occurred during the trigger or soak

    Args:
        device_name: Name of the device under test
        start_ipv4s: List of starting IPv4 addresses for Open/R route deletion
        start_ipv6s: List of starting IPv6 addresses for Open/R route deletion
        tcp_dump_capture_interface: Deprecated compatibility parameter; ignored
        count: Number of routes created from start ips
        step: Step size for routes
        delete_count: Number of routes to delete (default: 20)
        update_timeout_seconds: Maximum time to observe the first UPDATE
        stability_duration_seconds: Quiet period after convergence, or late-UPDATE
            observation period when convergence fails

    Returns:
        Stage object for BGP IGP instability test with unresolvable PNHs

    Example:
        stage = create_bgp_igp_instability_unresolvable_pnhs_stage(
            device_name="rsw1ag.p001.f01.atn1",
            start_ipv4s=["10.1.1.0"],
            start_ipv6s=["2001:db8::"],
        )
    """
    snapshot_key = "igp_unresolvable_pnhs"
    withdraw_snapshot_key = "igp_unresolvable_pnhs_withdrawals"
    steps = [
        create_verify_openr_pnh_route_state_step(
            hostname=device_name,
            start_ipv4s=start_ipv4s,
            start_ipv6s=start_ipv6s,
            count=delete_count,
            step=step,
            expected_present=True,
        ),
        create_snapshot_bgp_withdraw_sent_counter_step(
            hostname=device_name,
            snapshot_key=withdraw_snapshot_key,
        ),
        create_snapshot_bgp_update_sent_counter_step(
            hostname=device_name,
            snapshot_key=snapshot_key,
        ),
        create_mark_bgp_update_trigger_step(
            hostname=device_name,
            snapshot_key=snapshot_key,
        ),
    ]

    steps.append(
        create_openr_route_action_step(
            device_name=device_name,
            start_ipv4s=start_ipv4s,
            start_ipv6s=start_ipv6s,
            local_link=DEFAULT_LOCAL_LINK,
            other_link=DEFAULT_OTHER_LINK,
            action=OpenRRouteAction.DELETE.value,
            count=count,
            step=step,
            sequential=True,
            delete_count=delete_count,
            description="Perform Open/R Route deletion using default Open/R configuration",
        ),
    )
    steps.append(
        create_verify_openr_pnh_route_state_step(
            hostname=device_name,
            start_ipv4s=start_ipv4s,
            start_ipv6s=start_ipv6s,
            count=delete_count,
            step=step,
            expected_present=False,
        )
    )
    steps.append(
        create_wait_for_bgp_update_sent_step(
            hostname=device_name,
            snapshot_key=snapshot_key,
            timeout_seconds=update_timeout_seconds,
            late_observation_timeout_seconds=stability_duration_seconds,
        )
    )
    steps.append(
        create_longevity_step(duration=stability_duration_seconds),
    )
    steps.append(
        create_verify_bgp_update_send_quiet_step(
            hostname=device_name,
            snapshot_key=snapshot_key,
        ),
    )
    steps.append(
        create_verify_bgp_withdraw_send_quiet_step(
            hostname=device_name,
            snapshot_key=withdraw_snapshot_key,
        ),
    )
    return Stage(steps=steps)


def create_validated_bgp_igp_instability_unresolvable_pnhs_stage(
    device_name: str,
    start_ipv4s: list[str],
    start_ipv6s: list[str],
    restore_start_ipv4s: list[str],
    restore_start_ipv6s: list[str],
    local_link: dict[str, Any],
    other_link: dict[str, Any],
    expected_in_scope_sessions: int,
    count: int = 63,
    step: int = 2,
    delete_count: int = 20,
    update_timeout_seconds: int = 60,
    stability_duration_seconds: int = 1800,
    parent_prefixes_to_ignore: Sequence[str] = (),
    convergence_stability_polls: int = 3,
    convergence_stability_max_seconds: int = 300,
) -> Stage:
    """Create the failure-safe validated CICD-EBB-08 stage.

    The convergence window closes on quiescence rather than on
    ``update_timeout_seconds`` alone. On bag013 with update groups off, BGP++
    is still draining its per-peer UPDATE queue at T0+60s -- measured runs put
    the drain between 60s and 120s -- so a fixed 60s window records the
    baseline mid-flight and the soak then fails on ~30k UPDATEs that were
    ordinary convergence traffic. Waiting for the counter to stop moving fixes
    that without hard-coding a larger timeout that would break again at a
    different scale.
    """
    return Stage(
        steps=[
            create_igp_unresolvable_churn_step(
                IgpUnresolvableChurn.create(
                    hostname=device_name,
                    start_ipv4s=start_ipv4s,
                    start_ipv6s=start_ipv6s,
                    restore_start_ipv4s=restore_start_ipv4s,
                    restore_start_ipv6s=restore_start_ipv6s,
                    local_link=local_link,
                    other_link=other_link,
                    count=count,
                    step=step,
                    delete_count=delete_count,
                    update_timeout_seconds=update_timeout_seconds,
                    stability_duration_seconds=stability_duration_seconds,
                    expected_in_scope_sessions=expected_in_scope_sessions,
                    parent_prefixes_to_ignore=parent_prefixes_to_ignore,
                    convergence_stability_polls=convergence_stability_polls,
                    convergence_stability_max_seconds=(
                        convergence_stability_max_seconds
                    ),
                )
            )
        ]
    )


def _create_route_oscillation_cycle_steps(
    device_name: str,
    withdraw_time: int,
    readvertise_time: int,
    prefix_pool_regex: str,
    prefix_start_index: int,
    prefix_end_index: int | None = None,
) -> list[Step]:
    """
    Create steps for a single route oscillation cycle.

    This helper function creates a sequence of steps that withdraw prefixes,
    wait for specified duration, then readvertise those prefixes.

    Args:
        device_name: Name of the device
        withdraw_time: Duration to wait after withdrawing prefixes (seconds)
        readvertise_time: Duration to wait after readvertising prefixes (seconds)
        prefix_pool_regex: Regex pattern to match prefix pools
        prefix_start_index: Starting index of the prefix range
        prefix_end_index: Ending index of the prefix range (optional)

    Returns:
        List of steps for one complete route oscillation cycle
    """
    steps = []
    # Step 1: Withdraw prefixes
    steps.append(
        create_advertise_withdraw_prefixes_step(
            device_name, False, prefix_pool_regex, prefix_start_index, prefix_end_index
        )
    )

    # Step 2: Wait {withdraw_time} seconds
    steps.append(
        create_longevity_step(
            duration=withdraw_time,
            description=f"Sleep for withdraw. {withdraw_time} seconds",
        )
    )
    # Step 3: Readvertise prefixes
    steps.append(
        create_advertise_withdraw_prefixes_step(
            device_name, True, prefix_pool_regex, prefix_start_index, prefix_end_index
        )
    )

    # Step 4: Wait {readvertise_time} seconds
    steps.append(
        create_longevity_step(
            duration=readvertise_time,
            description=f"Sleep for readvertising. {readvertise_time} seconds",
        )
    )
    return steps


def _create_route_oscillation_cycle_steps_spread(
    device_name: str,
    withdraw_time: int,
    readvertise_time: int,
    prefix_start_index: int,
    prefix_end_index: int | None = None,
) -> list[Step]:
    """
    Create steps for a single route oscillation cycle.

    This helper function creates a sequence of steps that withdraw prefixes,
    wait for specified duration, then readvertise those prefixes.

    The difference from _create_route_oscillation_cycle_steps is that this function can control
    prefix pools for different peers. So we can have one set of prefixes advertise/withdraw routes without affecting
    other peers. This is specifically created for T249042290. General implementation can be created later.

    Args:
        device_name: Name of the device
        withdraw_time: Duration to wait after withdrawing prefixes (seconds)
        readvertise_time: Duration to wait after readvertising prefixes (seconds)
        prefix_start_index: Starting index of the prefix range
        prefix_end_index: Ending index of the prefix range (optional)

    Returns:
        List of steps for one complete route oscillation cycle
    """
    steps = []
    # Step 1: Withdraw prefixes
    steps.append(
        create_advertise_withdraw_prefixes_step(
            device_name, False, ".*EBGP_SET1.*", prefix_start_index, prefix_end_index
        )
    )

    steps.append(
        create_advertise_withdraw_prefixes_step(
            device_name, False, ".*EBGP_SET2.*", prefix_start_index, prefix_end_index
        )
    )

    steps.append(
        create_advertise_withdraw_prefixes_step(
            device_name, False, ".*EBGP_SET3.*", prefix_start_index, prefix_end_index
        )
    )

    # Step 2: Wait {withdraw_time} seconds
    steps.append(
        create_longevity_step(
            duration=withdraw_time,
            description=f"Sleep for withdraw. {withdraw_time} seconds",
        )
    )
    # Step 3: Readvertise prefixes
    steps.append(
        create_advertise_withdraw_prefixes_step(
            device_name, True, ".*EBGP_SET1.*", prefix_start_index, prefix_end_index
        )
    )

    steps.append(
        create_advertise_withdraw_prefixes_step(
            device_name, True, ".*EBGP_SET2.*", prefix_start_index, prefix_end_index
        )
    )

    steps.append(
        create_advertise_withdraw_prefixes_step(
            device_name, True, ".*EBGP_SET3.*", prefix_start_index, prefix_end_index
        )
    )

    # Step 4: Wait {readvertise_time} seconds
    steps.append(
        create_longevity_step(
            duration=readvertise_time,
            description=f"Sleep for readvertising. {readvertise_time} seconds",
        )
    )
    return steps


def create_bgp_nhg_random_storm_stage(
    *,
    hostname: str,
    ixia_items_by_afi: Mapping[str, Mapping[str, Any]],
    prefix_pool_scope_regex: str | None = None,
    seed: int = 160016,
    inactive_paths_per_afi: int | None = None,
    target_membership_width: int | None = None,
    minimum_distinct_memberships_per_afi: int = 750,
    minimum_observed_bgp_multiway_memberships: int = 1001,
    minimum_paused_fibagent_samples: int = 1,
    minimum_confirmed_pause_fap_samples: int = 3,
    fibagent_nhg_watermark_high: int = 1000,
    fibagent_nhg_watermark_low: int = 1000,
    enable_control_plane_validation: bool = True,
    control_plane_sample_interval_seconds: int = 5,
    control_plane_read_timeout_seconds: int = 60,
    minimum_changed_paths_per_epoch: int = 5_000,
    epoch_count: int = 48,
    epoch_interval_seconds: int = 25,
    restoration_stage_prefix_count: int | None = None,
    fibagent_restart_after_epoch: int | None = None,
    ixia_apply_timeout_seconds: int | None = None,
    ixia_operation_timeout_seconds: int | None = None,
    entry_stage_prefix_count: int | None = None,
) -> Stage:
    """Create C16 as one failure-safe, topology-bound random-storm step."""
    return Stage(
        steps=[
            create_bgp_nhg_random_storm_step(
                hostname=hostname,
                ixia_items_by_afi=ixia_items_by_afi,
                prefix_pool_scope_regex=prefix_pool_scope_regex,
                seed=seed,
                inactive_paths_per_afi=inactive_paths_per_afi,
                target_membership_width=target_membership_width,
                minimum_distinct_memberships_per_afi=(
                    minimum_distinct_memberships_per_afi
                ),
                minimum_observed_bgp_multiway_memberships=(
                    minimum_observed_bgp_multiway_memberships
                ),
                minimum_paused_fibagent_samples=minimum_paused_fibagent_samples,
                minimum_confirmed_pause_fap_samples=(
                    minimum_confirmed_pause_fap_samples
                ),
                fibagent_nhg_watermark_high=fibagent_nhg_watermark_high,
                fibagent_nhg_watermark_low=fibagent_nhg_watermark_low,
                enable_control_plane_validation=enable_control_plane_validation,
                control_plane_sample_interval_seconds=(
                    control_plane_sample_interval_seconds
                ),
                control_plane_read_timeout_seconds=(control_plane_read_timeout_seconds),
                minimum_changed_paths_per_epoch=minimum_changed_paths_per_epoch,
                epoch_count=epoch_count,
                epoch_interval_seconds=epoch_interval_seconds,
                restoration_stage_prefix_count=restoration_stage_prefix_count,
                fibagent_restart_after_epoch=fibagent_restart_after_epoch,
                ixia_apply_timeout_seconds=ixia_apply_timeout_seconds,
                ixia_operation_timeout_seconds=ixia_operation_timeout_seconds,
                entry_stage_prefix_count=entry_stage_prefix_count,
            )
        ]
    )


def create_route_oscillations_stage(
    device_name: str,
    prefix_pool_regex: str,
    prefix_start_index: int,
    prefix_end_index: int | None = None,
    withdraw_time: int = 60,
    readvertise_time: int = 60,
    test_duration_seconds: int = 3600,
    spread: bool = False,
) -> Stage:
    """
    Create a stage that repeatedly oscillates BGP routes through withdraw and readvertise cycles.

    This stage tests BGP behavior under continuous route churn by repeatedly withdrawing
    and readvertising prefixes. Each cycle consists of withdrawing prefixes, waiting,
    then readvertising them back.

    Args:
        device_name: Name of the device
        prefix_pool_regex: Regex pattern to match prefix pools
        prefix_start_index: Starting index of the prefix range
        prefix_end_index: Ending index of the prefix range (optional)
        withdraw_time: Duration to keep prefixes withdrawn in each cycle (seconds, default: 60)
        readvertise_time: Duration to keep prefixes advertised in each cycle (seconds, default: 60)
        test_duration_seconds: Total test duration (default: 3600 seconds / 1 hour)
        spread: Spread the route oscillations across multiple prefix pools (default: False) to control different peers

    Returns:
        Stage with route oscillation steps
    """
    steps = []

    iterations = test_duration_seconds // (withdraw_time + readvertise_time)
    if spread:
        for _ in range(iterations):
            steps.extend(
                _create_route_oscillation_cycle_steps_spread(
                    device_name,
                    withdraw_time,
                    readvertise_time,
                    prefix_start_index,
                    prefix_end_index,
                )
            )
        return Stage(steps=steps)

    for _ in range(iterations):
        steps.extend(
            _create_route_oscillation_cycle_steps(
                device_name,
                withdraw_time,
                readvertise_time,
                prefix_pool_regex,
                prefix_start_index,
                prefix_end_index,
            )
        )
    return Stage(steps=steps)


def create_validated_bgp_route_oscillations_stage(
    device_name: str,
    expected_established_sessions: int,
    prefix_pool_regex: str,
    expected_prefix_pool_names: Sequence[str],
    prefix_start_index: int = 0,
    prefix_end_index: int = 750,
    withdraw_time: int = 60,
    readvertise_time: int = 60,
    test_duration_seconds: int = 3600,
    parent_prefixes_to_ignore: Sequence[str] = (),
    transition_soft_threshold_seconds: Optional[float] = None,
    advertise_transition_soft_threshold_seconds: Optional[float] = None,
    fail_on_session_flap: Optional[bool] = None,
    description: str = "Run validated dual-stack BGP route oscillations",
) -> Stage:
    """Create BGP route oscillations with a verdict for every trigger.

    See ``create_validated_bgp_route_oscillation_step`` for the transition SLA
    contract. The shared threshold gates both directions unless the optional
    advertise threshold overrides only readvertisement; late convergence remains
    blocking in either direction.
    """
    return Stage(
        steps=[
            create_validated_bgp_route_oscillation_step(
                device_name=device_name,
                prefix_pool_regex=prefix_pool_regex,
                expected_prefix_pool_names=expected_prefix_pool_names,
                expected_established_sessions=expected_established_sessions,
                prefix_start_index=prefix_start_index,
                prefix_end_index=prefix_end_index,
                withdraw_time=withdraw_time,
                readvertise_time=readvertise_time,
                test_duration_seconds=test_duration_seconds,
                parent_prefixes_to_ignore=parent_prefixes_to_ignore,
                transition_soft_threshold_seconds=transition_soft_threshold_seconds,
                advertise_transition_soft_threshold_seconds=(
                    advertise_transition_soft_threshold_seconds
                ),
                fail_on_session_flap=fail_on_session_flap,
                description=description,
            )
        ]
    )


def create_route_churn_stage(
    *,
    hostname: str,
    route_churn: RouteChurn,
    description: str = "Run validated dual-stack BGP route oscillations",
) -> Stage:
    """Create one Stage from a reusable typed route-churn specification."""
    return Stage(
        steps=[
            create_route_churn_step(
                hostname=hostname,
                route_churn=route_churn,
                description=description,
            )
        ]
    )


def create_validated_ebgp_route_oscillations_stage(
    device_name: str,
    expected_established_sessions: int,
    prefix_pool_regex: str = r"^PREFIX_POOL_IPV[46]_EBGP$",
    expected_prefix_pool_names: Sequence[str] = (
        "PREFIX_POOL_IPV4_EBGP",
        "PREFIX_POOL_IPV6_EBGP",
    ),
    prefix_start_index: int = 0,
    prefix_end_index: int = 750,
    withdraw_time: int = 60,
    readvertise_time: int = 60,
    test_duration_seconds: int = 3600,
    parent_prefixes_to_ignore: Sequence[str] = (),
) -> Stage:
    """Create validated eBGP route oscillations with canonical defaults."""
    return create_validated_bgp_route_oscillations_stage(
        device_name=device_name,
        expected_established_sessions=expected_established_sessions,
        prefix_pool_regex=prefix_pool_regex,
        expected_prefix_pool_names=expected_prefix_pool_names,
        prefix_start_index=prefix_start_index,
        prefix_end_index=prefix_end_index,
        withdraw_time=withdraw_time,
        readvertise_time=readvertise_time,
        test_duration_seconds=test_duration_seconds,
        parent_prefixes_to_ignore=parent_prefixes_to_ignore,
        description="Run validated dual-stack eBGP route oscillations",
    )


def _create_local_pref_churn_cycle_steps(
    prefix_pool_regex: str,
    prefix_start_index: int,
    prefix_end_index: int | None = None,
    churn_time: int = 60,
    local_pref_iters: int = 5,
) -> list[Step]:
    """
    Create steps for BGP local preference attribute churn cycles.

    This helper function generates a sequence of steps that repeatedly randomize
    the local preference attribute on BGP prefixes, then revert to the default value.

    Args:
        prefix_pool_regex: Regex pattern to match prefix pools
        prefix_start_index: Starting index of the prefix range
        prefix_end_index: Ending index of the prefix range (optional)
        churn_time: Duration to wait between attribute changes (seconds, default: 60)
        local_pref_iters: Number of local preference churn iterations (default: 5)

    Returns:
        List of steps for local preference churn cycles
    """
    steps = []
    for _ in range(local_pref_iters):
        # Change local preference
        steps.append(
            create_randomize_prefix_local_preference_step(
                prefix_pool_regex, prefix_start_index, prefix_end_index
            )
        )
        # Wait {churn_time} seconds
        steps.append(
            create_longevity_step(
                duration=churn_time,
                description=f"Sleep for {churn_time} seconds",
            )
        )
    if local_pref_iters > 0:
        # Revert local pref (100)
        steps.append(
            create_randomize_prefix_local_preference_step(
                prefix_pool_regex, prefix_start_index, prefix_end_index, 100, 101
            )
        )

        # Wait {churn_time} seconds
        steps.append(
            create_longevity_step(
                duration=churn_time,
                description=f"Sleep for {churn_time} seconds",
            )
        )
    return steps


def _create_med_churn_cycle_steps(
    prefix_pool_regex: str,
    prefix_start_index: int,
    prefix_end_index: int | None = None,
    med_value: int = -1,
    churn_time: int = 60,
    med_iters: int = 5,
) -> list[Step]:
    """
    Create steps for BGP MED (Multi-Exit Discriminator) attribute churn cycles.

    This helper function generates a sequence of steps that repeatedly change
    the MED attribute on BGP prefixes, then revert to the default value.

    Args:
        prefix_pool_regex: Regex pattern to match prefix pools
        prefix_start_index: Starting index of the prefix range
        prefix_end_index: Ending index of the prefix range (optional)
        med_value: MED value to set during churn (-1 for random, default: -1)
        churn_time: Duration to wait between attribute changes (seconds, default: 60)
        med_iters: Number of MED churn iterations (default: 5)

    Returns:
        List of steps for MED churn cycles
    """
    steps = []
    for _ in range(med_iters):
        # Change MED
        steps.append(
            create_bgp_prefixes_med_value_step(
                prefix_pool_regex, prefix_start_index, prefix_end_index, med_value
            )
        )

        # Wait {churn_time} seconds
        steps.append(
            create_longevity_step(
                duration=churn_time,
                description=f"Sleep for {churn_time} seconds",
            )
        )
    if med_iters > 0:
        # Revert MED
        steps.append(
            create_bgp_prefixes_med_value_step(
                prefix_pool_regex, prefix_start_index, prefix_end_index, 0
            )
        )

        # Wait {churn_time} seconds
        steps.append(
            create_longevity_step(
                duration=churn_time,
                description=f"Sleep for {churn_time} seconds",
            )
        )
    return steps


def _create_origin_churn_cycle_steps(
    prefix_pool_regex: str,
    prefix_start_index: int,
    prefix_end_index: int | None = None,
    churn_time: int = 60,
    origin_iters: int = 5,
) -> list[Step]:
    """
    Create steps for BGP origin attribute churn cycles.

    This helper function generates a sequence of steps that repeatedly change
    the origin attribute on BGP prefixes between IGP, EGP, and Incomplete values,
    then revert to IGP.

    Args:
        prefix_pool_regex: Regex pattern to match prefix pools
        prefix_start_index: Starting index of the prefix range
        prefix_end_index: Ending index of the prefix range (optional)
        churn_time: Duration to wait between attribute changes (seconds, default: 60)
        origin_iters: Number of origin churn iterations (default: 5)

    Returns:
        List of steps for origin attribute churn cycles
    """
    steps = []
    for _ in range(origin_iters):
        # Change Origin between IGP and EGP and Incomplete
        origin_value = random.choice(["igp", "egp", "incomplete"])
        steps.append(
            create_modify_bgp_prefixes_origin_value_step(
                prefix_pool_regex, prefix_start_index, origin_value, prefix_end_index
            )
        )
        # Wait {churn_time} seconds
        steps.append(
            create_longevity_step(
                duration=churn_time,
                description=f"Sleep for {churn_time} seconds",
            )
        )
    if origin_iters > 0:
        # Change Origin back to igp
        steps.append(
            create_modify_bgp_prefixes_origin_value_step(
                prefix_pool_regex, prefix_start_index, "igp", prefix_end_index
            )
        )
        # Wait {churn_time} seconds
        steps.append(
            create_longevity_step(
                duration=churn_time,
                description=f"Sleep for {churn_time} seconds",
            )
        )
    return steps


def _create_change_as_path_length_step(
    prefix_pool_regex: str,
    as_path_length_max: int = 1,
    churn_time: int = 60,
    as_path_iters: int = 5,
) -> list[Step]:
    """
    This helper function generates steps to change the AS path length of BGP prefixes.
    """
    steps = []
    for _ in range(as_path_iters):
        as_path_length = 1
        if as_path_length_max > 1:
            as_path_length = random.randint(2, as_path_length_max + 1)

        # Change AS path
        steps.append(
            create_change_as_path_length_step(prefix_pool_regex, as_path_length)
        )
        # Wait {churn_time} seconds
        steps.append(
            create_longevity_step(
                duration=churn_time,
                description=f"Sleep for {churn_time} seconds",
            )
        )

    if as_path_iters > 0:
        # Revert AS path
        steps.append(create_change_as_path_length_step(prefix_pool_regex, 1))

        # Wait {churn_time} seconds
        steps.append(
            create_longevity_step(
                duration=churn_time,
                description=f"Sleep for {churn_time} seconds",
            )
        )

    return steps


def create_bgp_ebb_attribute_churn_stage(
    *,
    hostname: str,
    attribute_churn: AttributeChurn,
    poll_interval_seconds: int,
    transition_timeout_seconds: int,
    reference_setup_timeout_seconds: int,
    quiet_window_seconds: int,
    max_lookup_concurrency: int,
    openr_mode: str,
    ibgp_route_next_hop_starts: Mapping[str, Mapping[str, str]],
    convergence_hard_timeout_seconds: int = 300,
    transient_observation_logging: str = "off",
) -> Stage:
    """Create CICD-EBB-10 as one failure-safe, audited custom workflow."""
    return Stage(
        description="BGP attribute churn (CICD-EBB-10)",
        steps=[
            create_bgp_attribute_churn_step(
                hostname=hostname,
                attribute_churn=attribute_churn,
                poll_interval_seconds=poll_interval_seconds,
                transition_timeout_seconds=transition_timeout_seconds,
                convergence_hard_timeout_seconds=convergence_hard_timeout_seconds,
                reference_setup_timeout_seconds=reference_setup_timeout_seconds,
                quiet_window_seconds=quiet_window_seconds,
                max_lookup_concurrency=max_lookup_concurrency,
                openr_mode=openr_mode,
                ibgp_route_next_hop_starts=ibgp_route_next_hop_starts,
                transient_observation_logging=transient_observation_logging,
            )
        ],
    )


def create_bgp_ebb_route_storm_stage(
    *,
    hostname: str,
    route_storm: RouteStorm,
) -> Stage:
    """Create CICD-EBB-11 as one failure-safe, audited custom workflow."""
    return Stage(
        steps=[
            create_bgp_route_storm_step(
                hostname=hostname,
                route_storm=route_storm,
            )
        ]
    )


def create_attribute_churn_stage(
    prefix_pool_regex: str,
    prefix_pool_regex_as_path: str,
    prefix_start_index: int,
    prefix_end_index: int | None = None,
    med_value: int = -1,
    as_path_length_max: int = 10,
    churn_time: int = 60,
    local_pref_iters: int = 5,
    med_iters: int = 5,
    origin_iters: int = 5,
    as_path_iters: int = 5,
) -> Stage:
    """
    Create a stage that performs comprehensive BGP attribute churn testing.

    This stage tests BGP behavior under continuous BGP attribute changes by sequentially
    churning different BGP path attributes: local preference, MED (Multi-Exit Discriminator),
    and origin. Each attribute type is churned for specified number of iterations before
    moving to the next attribute type.

    Args:
        prefix_pool_regex: Regex pattern to match prefix pools
        prefix_pool_regex_as_path: Regex pattern to match prefix pools for AS path churn (a different one is used because we need to stop session to change as path)
        prefix_start_index: Starting index of the prefix range
        prefix_end_index: Ending index of the prefix range (optional)
        med_value: MED value to use during MED churn (-1 for random, default: -1)
        as_path_length_max: Max length of as path
        churn_time: Duration to wait between attribute changes (seconds, default: 60)
        local_pref_iters: Number of local preference churn iterations (default: 5)
        med_iters: Number of MED churn iterations (default: 5)
        origin_iters: Number of origin attribute churn iterations (default: 5)
        as_path_iters: Number of AS path churn iterations (default: 5, currently unused)

    Returns:
        Stage with comprehensive BGP attribute churn steps
    """
    steps = []
    steps.extend(
        _create_local_pref_churn_cycle_steps(
            prefix_pool_regex,
            prefix_start_index,
            prefix_end_index,
            churn_time,
            local_pref_iters,
        )
    )

    steps.extend(
        _create_med_churn_cycle_steps(
            prefix_pool_regex,
            prefix_start_index,
            prefix_end_index,
            med_value,
            churn_time,
            med_iters,
        )
    )

    steps.extend(
        _create_origin_churn_cycle_steps(
            prefix_pool_regex,
            prefix_start_index,
            prefix_end_index,
            churn_time,
            origin_iters,
        )
    )

    steps.extend(
        _create_change_as_path_length_step(
            prefix_pool_regex_as_path,
            as_path_length_max,
            churn_time,
            as_path_iters,
        )
    )

    return Stage(steps=steps)


def _ibgp_capture_interfaces(
    singular: str | None, plural: Sequence[str] | None
) -> tuple[str, ...]:
    """Resolve legacy or plural capture inputs without silently dropping a link."""
    if singular is not None and plural is not None:
        raise ValueError("provide singular or plural iBGP capture interfaces, not both")
    if plural is None:
        interfaces = () if singular is None else (singular,)
    else:
        if isinstance(plural, str) or not plural:
            raise ValueError(
                "plural iBGP capture interfaces must be a nonempty sequence"
            )
        interfaces = tuple(plural)
    if any(
        not isinstance(interface, str) or not interface.strip()
        for interface in interfaces
    ):
        raise ValueError("iBGP capture interfaces must be nonempty strings")
    if len({interface.strip() for interface in interfaces}) != len(interfaces):
        raise ValueError("duplicate iBGP capture interfaces")
    return interfaces


def create_fauu_drain_undrain_stage(  # noqa: C901
    device_name: str,
    prefix_pool_regex: str,
    prefix_start_index: int = 0,
    prefix_end_index: int | None = 96,
    tcp_dump_capture_interface_ebgp: str | None = None,
    tcp_dump_capture_interface_bgpmon: str | None = None,
    tcp_dump_capture_interface_ibgp: str | None = None,
    soak_time_seconds: int = 1800,
    convergence_mode: str = "hybrid",
    counter_convergence_soak_seconds: int = 30,
    convergence_signal: str = "per_peer_rib_version",
    peer_convergence_scope: dict | None = None,
    expected_min_peers: int | None = None,
    verify_restoration: bool = True,
    require_stable_restoration_baseline: bool = False,
    expected_established_sessions: int | None = None,
    expected_peer_addresses: Sequence[str] | None = None,
    restoration_settle_timeout_seconds: int = 300,
    drained_prefix_descriptors: Sequence[dict] | None = None,
    tcp_dump_capture_interfaces_ibgp: Sequence[str] | None = None,
) -> Stage:
    """
    Create a test stage to verify BGP FAUU drain/undrain behavior on specific peers.

    This stage tests BGP's handling of attribute changes at the peer level by:
    0. Snapshotting the pre-drain peer views, policy names and route count
    1. Starting IXIA packet capture for drain phase on all configured interfaces
    2. Draining: Set local preference to 120 for specified peers
    3. Draining: Set origin to incomplete for specified peers
    4. Soak for specified duration after drain
    5. Save IXIA packet capture for drain phase
    6. Verify drain convergence inline (max 5 minutes)
    7. Start IXIA packet capture for undrain phase on all configured interfaces
    8. Undrain: Revert local preference to 100 for specified peers
    9. Undrain: Revert origin to IGP for specified peers
    10. Soak for specified duration after undrain
    11. Save IXIA packet capture for undrain phase
    12. Verify undrain convergence inline (max 5 minutes)
    13. Generate consolidated convergence report from the core PCAP files
    14. Verify the final peer views, policy names and route count match the
        step-0 baseline exactly

    Captures on the eBGP source and every configured iBGP receiver. A single
    receiver retains bgp_fauu_*drain_ibgp.pcap; multiple receivers use ordered
    _1, _2, ... suffixes for capture identities, files, phases, and report keys.

    Args:
        device_name: Name of the device under test
        prefix_pool_regex: Regex pattern to match prefix pool names
        prefix_start_index: Starting index within the network group multiplier.
        prefix_end_index: Ending index within the network group multiplier. If None, use all.
        tcp_dump_capture_interface_ebgp: Optional interface for IXIA packet capture on eBGP (SOURCE) (default: None)
        tcp_dump_capture_interface_bgpmon: Legacy auxiliary interface input; accepted but intentionally excluded from the stage
        tcp_dump_capture_interface_ibgp: Legacy single iBGP receiver interface; None omits capture.
        tcp_dump_capture_interfaces_ibgp: Nonempty sequence of distinct iBGP receiver interfaces, mutually exclusive with the singular input.
        soak_time_seconds: Soak duration after drain and undrain (default: 1800 / 30 minutes)
        convergence_mode: "counter", "pcap", or "hybrid" (default); see below.
        counter_convergence_soak_seconds: Settle soak used in counter/hybrid mode
        convergence_signal: "per_peer_rib_version" (default) or "global_table_version"
        peer_convergence_scope: Peers the RIB-version poll watches; defaults to
            the eBGP remote AS this stage drains
        expected_min_peers: Anti-vacuousness floor for the convergence poll
        verify_restoration: Snapshot every peer view, both policy names and the
            RIB route count before the drain and require an exact match after
            the undrain (default: True). Closes the case where sessions are up
            and the RIB, FIB Agent and hardware FIB agree with each other while
            the restored view itself is wrong.
        require_stable_restoration_baseline: Require the full raw peer view to
            remain unchanged before recording the restoration baseline.
        expected_established_sessions: Exact peer count required by the stable
            baseline path.
        expected_peer_addresses: Exact topology-derived peer identities required
            by the stable baseline path.
        restoration_settle_timeout_seconds: How long the restoration check keeps
            re-reading before failing (default: 300)

    Returns:
        Stage object for BGP FAUU drain/undrain test

    Example:
        # Drain/undrain on 96 EBGP prefixes, capture on all three interfaces
        stage = create_fauu_drain_undrain_stage(
            device_name="rsw1ag.p001.f01.atn1",
            prefix_pool_regex=".*EBGP.*",
            prefix_start_index=0,
            prefix_end_index=96,
            tcp_dump_capture_interface_ebgp="Ethernet1",  # eBGP interface (SOURCE)
            tcp_dump_capture_interface_ibgp="Ethernet3",  # iBGP interface (RECEIVER)
        )
    """
    steps = []

    # convergence_mode selects how drain/undrain convergence is handled:
    #   "counter" - poll bgpcpp RIB version to quiescence; no capture/tshark.
    #   "pcap"    - legacy: fixed soak + IXIA capture + tshark verification.
    #   "hybrid"  - counter poll gates the wait (replaces the fixed soak) while
    #               the capture runs, then tshark verifies path attributes.
    # do_pcap drives capture + tshark verify + report (pcap and hybrid);
    # do_counter_poll drives the RIB-version poll (counter and hybrid).
    #
    # Division of labour: the counter poll owns convergence timing, the captures
    # own attribute correctness. A capture cannot time convergence at all, since
    # it sits on the wire and never observes RIB recomputation or FIB
    # programming. Here it is worse still: one capture spans both stimuli of a
    # phase (local-pref, then origin), so max(UPDATE ts) - min(UPDATE ts) also
    # covers the idle gap while IXNetwork stages the second attribute. Measured
    # on bag011, that span came out at the apply-to-apply gap plus ~4s of real
    # UPDATE flow (drain 175.1s gap / 179.5s span, undrain 364.3s gap / 368.5s
    # span) while the DUT itself quiesced in 46.2s and 41.1s. What the capture
    # can prove is that the attribute the stage set reached the peer, which is
    # what expected_origin / expected_local_pref check below.
    if convergence_mode not in ("counter", "pcap", "hybrid"):
        raise ValueError(f"invalid convergence_mode: {convergence_mode!r}")
    do_pcap = convergence_mode in ("pcap", "hybrid")
    do_counter_poll = convergence_mode in ("counter", "hybrid")
    ibgp_interfaces = _ibgp_capture_interfaces(
        tcp_dump_capture_interface_ibgp, tcp_dump_capture_interfaces_ibgp
    )
    ibgp_captures = (
        tuple(
            (interface, "" if len(ibgp_interfaces) == 1 else f"_{index}")
            for index, interface in enumerate(ibgp_interfaces, start=1)
        )
        if do_pcap
        else ()
    )
    # Every pcap step below sets an attribute expectation, and an expectation
    # without a prefix window is rejected at verification time as a
    # misconfiguration. Fail at construction instead: a caller that enables
    # captures without passing descriptors would otherwise only find out after
    # the whole drain has already run on hardware.
    if (
        do_pcap
        and (tcp_dump_capture_interface_ebgp or ibgp_interfaces)
        and not drained_prefix_descriptors
    ):
        raise ValueError(
            "fauu drain/undrain captures assert ORIGIN and LOCAL_PREF on the "
            "drained prefixes, so drained_prefix_descriptors is required when "
            f"convergence_mode={convergence_mode!r} enables a capture interface"
        )
    # Same value for both the drain and the undrain soak: a short settle in
    # counter/hybrid mode (the RIB-version poll gates the wait instead), the
    # full fixed soak otherwise.
    settle_soak_seconds = (
        counter_convergence_soak_seconds if do_counter_poll else soak_time_seconds
    )

    # Per-peer RIB-version convergence scope. fauu drains eBGP prefixes
    # (.*EBGP.*) IXIA-side, so the DUT peers that reconverge are its eBGP peers
    # (EB-FA, remote AS EBGP_REMOTE_AS); scope by that ASN. Local import keeps
    # the testconfigs constants dependency out of module import time.
    if peer_convergence_scope is None:
        from taac.testconfigs.routing.util.bgp_ebb_constants import (
            EBGP_REMOTE_AS,
        )

        peer_convergence_scope = {"remote_as": [EBGP_REMOTE_AS]}

    # Anti-vacuousness floor. The scope above matches every eBGP peer
    # (EBGP_PEER_COUNT_V4 + EBGP_PEER_COUNT_V6 ~= 280), so a floor of 1 would
    # let a mis-scoped filter that matches a single peer "converge" and PASS --
    # the silent-narrowing case the guard exists to catch. Use the v4 peer
    # count as a conservative floor (roughly half the expected set); callers
    # with a deliberately narrower scope should pass their own value.
    if expected_min_peers is None:
        from taac.testconfigs.routing.util.bgp_ebb_constants import (
            EBGP_PEER_COUNT_V4,
        )

        expected_min_peers = EBGP_PEER_COUNT_V4

    # Restoration baseline. Scoped to every peer, not just the drained eBGP set:
    # the requirement is that all observed peer views come back, and a FAUU
    # drain that leaks into the iBGP side is exactly what a scoped baseline
    # would miss. The convergence floor is a conservative reuse here (the full
    # peer set is far larger), so a baseline that small already means the read
    # was wrong.
    if verify_restoration:
        steps.append(
            create_bgp_restoration_baseline_step(
                snapshot_key="fauu_drain_undrain",
                expected_min_peers=expected_min_peers,
                require_stable_baseline=require_stable_restoration_baseline,
                expected_peer_count=(
                    expected_established_sessions
                    if require_stable_restoration_baseline
                    else None
                ),
                expected_peer_addresses=(
                    expected_peer_addresses
                    if require_stable_restoration_baseline
                    else None
                ),
            ),
        )

    # IXIA capture (bgp_fauu_*drain_*.pcap) feeds only this stage's tshark
    # verification, so it runs only when do_pcap is set.
    if do_pcap:
        # Step 1: Start IXIA packet capture on eBGP interface for drain (if provided)
        if tcp_dump_capture_interface_ebgp:
            steps.append(
                create_ixia_packet_capture_step(
                    device_name=device_name,
                    interface=tcp_dump_capture_interface_ebgp,
                    mode="start",
                    capture_id="fauu_drain_ebgp",
                    description="Start IXIA packet capture for drain phase (eBGP SOURCE)",
                ),
            )

    # Step 3: Start IXIA packet capture on iBGP interface for drain (if provided)
    for interface, suffix in ibgp_captures:
        steps.append(
            create_ixia_packet_capture_step(
                device_name=device_name,
                interface=interface,
                mode="start",
                capture_id=f"fauu_drain_ibgp{suffix}",
                description=f"Start IXIA packet capture for drain phase (iBGP RECEIVER{suffix})",
            ),
        )

    # Step 4: Brief pause to ensure capture is ready
    steps.append(
        create_longevity_step(
            duration=5,
            description="Brief pause to ensure IXIA capture is ready (5 seconds)",
        ),
    )

    # Step 5: Drain - Change local preference
    steps.append(
        create_set_bgp_prefixes_local_preference_step(
            prefix_pool_regex=prefix_pool_regex,
            local_pref_value=120,
            prefix_start_index=prefix_start_index,
            prefix_end_index=prefix_end_index,
        ),
    )

    # Step 3: Drain - Change origin to incomplete for specified peers
    steps.append(
        create_modify_bgp_prefixes_origin_value_step(
            prefix_pool_regex=prefix_pool_regex,
            origin_value="incomplete",
            prefix_start_index=prefix_start_index,
            prefix_end_index=prefix_end_index,
        ),
    )

    # Counter-based convergence: poll the RIB version to quiescence right after
    # the drain is applied, timing the actual reconvergence rather than a RIB
    # that already settled during the soak.
    if do_counter_poll:
        steps.append(
            create_drain_convergence_verification_step(
                pcap_filename=None,
                # Sized against measured behaviour, not a round number: bag011
                # at full scale reconverged in 15.4s (drain) and 10.3s
                # (undrain) of real work, plus the 30s quiescence window this
                # gate always pays. 200s leaves roughly 4x headroom over the
                # observed worst phase while still catching a real slowdown.
                max_convergence_time_seconds=200,
                phase="drain",
                convergence_signal=convergence_signal,
                peer_scope=peer_convergence_scope,
                expected_min_peers=expected_min_peers,
            ),
        )

    # Step 7: Soak after drain (short settle in counter mode, full in pcap mode)
    steps.append(
        create_longevity_step(
            duration=settle_soak_seconds,
            description=f"Soak after drain for {settle_soak_seconds} seconds "
            f"({'counter-mode short settle' if do_counter_poll else 'pcap-mode full soak'})",
        ),
    )

    # Step 8: Stop IXIA packet capture for drain phase (eBGP)
    if do_pcap and tcp_dump_capture_interface_ebgp:
        steps.append(
            create_ixia_packet_capture_step(
                device_name=device_name,
                interface=tcp_dump_capture_interface_ebgp,
                mode="stop",
                capture_id="fauu_drain_ebgp",
                description="Stop IXIA packet capture for drain phase (eBGP SOURCE)",
            ),
        )

    # Step 10: Stop IXIA packet capture for drain phase (iBGP)
    for interface, suffix in ibgp_captures:
        steps.append(
            create_ixia_packet_capture_step(
                device_name=device_name,
                interface=interface,
                mode="stop",
                capture_id=f"fauu_drain_ibgp{suffix}",
                description=f"Stop IXIA packet capture for drain phase (iBGP RECEIVER{suffix})",
            ),
        )

    # Step 11: Save IXIA packet capture for drain phase (eBGP)
    if do_pcap and tcp_dump_capture_interface_ebgp:
        steps.append(
            create_ixia_packet_capture_step(
                device_name=device_name,
                interface=tcp_dump_capture_interface_ebgp,
                mode="save",
                pcap_filename="bgp_fauu_drain_ebgp.pcap",
                capture_id="fauu_drain_ebgp",
                description="Save IXIA packet capture for drain phase (eBGP SOURCE)",
            ),
        )

    # Step 13: Save IXIA packet capture for drain phase (iBGP)
    for interface, suffix in ibgp_captures:
        steps.append(
            create_ixia_packet_capture_step(
                device_name=device_name,
                interface=interface,
                mode="save",
                pcap_filename=f"bgp_fauu_drain_ibgp{suffix}.pcap",
                capture_id=f"fauu_drain_ibgp{suffix}",
                description=f"Save IXIA packet capture for drain phase (iBGP RECEIVER{suffix})",
            ),
        )

    # Step 14: Verify drain convergence (eBGP)
    if do_pcap and tcp_dump_capture_interface_ebgp:
        steps.append(
            create_drain_convergence_verification_step(
                pcap_filename="bgp_fauu_drain_ebgp.pcap",
                max_convergence_time_seconds=300,  # 5 minutes for FAUU
                expected_as_path_asn=None,
                phase="drain (eBGP SOURCE)",
                use_pcap_analysis=True,
                expected_origin="incomplete",
                expected_local_pref=120,
                expected_attribute_prefixes=drained_prefix_descriptors,
            ),
        )

    # Step 16: Verify drain convergence (iBGP)
    #
    # The two legs expect different LOCAL_PREF values, and that asymmetry is the
    # protocol, not a discrepancy. ORIGIN is a transitive attribute, so the
    # value IXIA sets crosses the DUT unchanged and both legs expect it. LOCAL_PREF
    # does not cross: RFC 4271 5.1.5 says a speaker MUST ignore LOCAL_PREF received
    # from an external peer, and originates its own value toward internal peers.
    # So the eBGP leg expects the 120 that IXIA emitted (proof the stimulus was
    # applied) and the iBGP leg expects the DUT's own default 100 (proof the DUT
    # ignored the eBGP-supplied 120 rather than leaking it into the iBGP mesh).
    # Expecting 120 here failed a run against a correctly behaving DUT.
    for _, suffix in ibgp_captures:
        steps.append(
            create_drain_convergence_verification_step(
                pcap_filename=f"bgp_fauu_drain_ibgp{suffix}.pcap",
                max_convergence_time_seconds=300,  # 5 minutes for FAUU
                expected_as_path_asn=None,
                phase=f"drain (iBGP RECEIVER{suffix})",
                use_pcap_analysis=True,
                expected_origin="incomplete",
                expected_local_pref=100,
                expected_attribute_prefixes=drained_prefix_descriptors,
            ),
        )

    # Step 16A: Generate consolidated drain convergence report
    pcap_files_drain: dict[str, str] = {}
    if tcp_dump_capture_interface_ebgp:
        pcap_files_drain["ebgp_source"] = "bgp_fauu_drain_ebgp.pcap"
    for _, suffix in ibgp_captures:
        pcap_files_drain[f"ibgp_receiver{suffix}"] = f"bgp_fauu_drain_ibgp{suffix}.pcap"

    if do_pcap:
        steps.append(
            create_consolidated_convergence_report_step(
                phase="drain",
                pcap_files=pcap_files_drain,
                description="Generate consolidated drain convergence report",
            ),
        )

    # Step 16B: report-only sample of the same comparison the undrain gate makes.
    # Placed at the end of the drain phase, mirroring the gate's position at the
    # end of the undrain phase, so the two readings differ only in when they were
    # taken and a drifted final state can be attributed to one half of the stage.
    if verify_restoration:
        steps.append(
            create_bgp_restoration_probe_step(snapshot_key="fauu_drain_undrain"),
        )

    # Step 17: Start new IXIA packet capture for undrain phase (eBGP)
    if do_pcap and tcp_dump_capture_interface_ebgp:
        steps.append(
            create_ixia_packet_capture_step(
                device_name=device_name,
                interface=tcp_dump_capture_interface_ebgp,
                mode="start",
                capture_id="fauu_undrain_ebgp",
                description="Start IXIA packet capture for undrain phase (eBGP SOURCE)",
            ),
        )

    # Step 19: Start new IXIA packet capture for undrain phase (iBGP)
    for interface, suffix in ibgp_captures:
        steps.append(
            create_ixia_packet_capture_step(
                device_name=device_name,
                interface=interface,
                mode="start",
                capture_id=f"fauu_undrain_ibgp{suffix}",
                description=f"Start IXIA packet capture for undrain phase (iBGP RECEIVER{suffix})",
            ),
        )

    # Step 20: Brief pause to ensure capture is ready
    steps.append(
        create_longevity_step(
            duration=5,
            description="Brief pause to ensure IXIA capture is ready (5 seconds)",
        ),
    )

    # Step 21: Undrain

    # Step 21: Undrain - Revert local preference to 100 for specified peers
    steps.append(
        create_set_bgp_prefixes_local_preference_step(
            prefix_pool_regex=prefix_pool_regex,
            local_pref_value=100,
            prefix_start_index=prefix_start_index,
            prefix_end_index=prefix_end_index,
        ),
    )

    # Step 22: Undrain - Revert origin to IGP for specified peers
    steps.append(
        create_modify_bgp_prefixes_origin_value_step(
            prefix_pool_regex=prefix_pool_regex,
            origin_value="igp",
            prefix_start_index=prefix_start_index,
            prefix_end_index=prefix_end_index,
        ),
    )

    # Counter-based convergence: poll the RIB version to quiescence right after
    # the undrain is applied, timing the actual reconvergence rather than a RIB
    # that already settled during the soak.
    if do_counter_poll:
        steps.append(
            create_drain_convergence_verification_step(
                pcap_filename=None,
                # Same sizing as the drain gate above.
                max_convergence_time_seconds=200,
                phase="undrain",
                convergence_signal=convergence_signal,
                peer_scope=peer_convergence_scope,
                expected_min_peers=expected_min_peers,
            ),
        )

    # Step 23: Soak after undrain (short settle in counter mode, full in pcap mode)
    steps.append(
        create_longevity_step(
            duration=settle_soak_seconds,
            description=f"Soak after undrain for {settle_soak_seconds} seconds "
            f"({'counter-mode short settle' if do_counter_poll else 'pcap-mode full soak'})",
        ),
    )

    # Step 24: Stop IXIA packet capture for undrain phase (eBGP)
    if do_pcap and tcp_dump_capture_interface_ebgp:
        steps.append(
            create_ixia_packet_capture_step(
                device_name=device_name,
                interface=tcp_dump_capture_interface_ebgp,
                mode="stop",
                capture_id="fauu_undrain_ebgp",
                description="Stop IXIA packet capture for undrain phase (eBGP SOURCE)",
            ),
        )

    # Step 26: Stop IXIA packet capture for undrain phase (iBGP)
    for interface, suffix in ibgp_captures:
        steps.append(
            create_ixia_packet_capture_step(
                device_name=device_name,
                interface=interface,
                mode="stop",
                capture_id=f"fauu_undrain_ibgp{suffix}",
                description=f"Stop IXIA packet capture for undrain phase (iBGP RECEIVER{suffix})",
            ),
        )

    # Step 27: Save IXIA packet capture for undrain phase (eBGP)
    if do_pcap and tcp_dump_capture_interface_ebgp:
        steps.append(
            create_ixia_packet_capture_step(
                device_name=device_name,
                interface=tcp_dump_capture_interface_ebgp,
                mode="save",
                pcap_filename="bgp_fauu_undrain_ebgp.pcap",
                capture_id="fauu_undrain_ebgp",
                description="Save IXIA packet capture for undrain phase (eBGP SOURCE)",
            ),
        )

    # Step 29: Save IXIA packet capture for undrain phase (iBGP)
    for interface, suffix in ibgp_captures:
        steps.append(
            create_ixia_packet_capture_step(
                device_name=device_name,
                interface=interface,
                mode="save",
                pcap_filename=f"bgp_fauu_undrain_ibgp{suffix}.pcap",
                capture_id=f"fauu_undrain_ibgp{suffix}",
                description=f"Save IXIA packet capture for undrain phase (iBGP RECEIVER{suffix})",
            ),
        )

    # Step 30: Verify undrain convergence (eBGP)
    if do_pcap and tcp_dump_capture_interface_ebgp:
        steps.append(
            create_drain_convergence_verification_step(
                pcap_filename="bgp_fauu_undrain_ebgp.pcap",
                max_convergence_time_seconds=300,  # 5 minutes for FAUU
                expected_as_path_asn=None,
                phase="undrain (eBGP SOURCE)",
                use_pcap_analysis=True,
                expected_origin="igp",
                expected_local_pref=100,
                expected_attribute_prefixes=drained_prefix_descriptors,
            ),
        )

    # Step 32: Verify undrain convergence (iBGP)
    #
    # Both undrain legs expect 100, but for different reasons: the eBGP leg
    # because the stage restored the tester to 100, the iBGP leg because the DUT
    # always originates its own LOCAL_PREF (see the drain iBGP note above). The
    # iBGP LOCAL_PREF is therefore identical in both phases and only ORIGIN
    # discriminates drain from undrain on this leg.
    for _, suffix in ibgp_captures:
        steps.append(
            create_drain_convergence_verification_step(
                pcap_filename=f"bgp_fauu_undrain_ibgp{suffix}.pcap",
                max_convergence_time_seconds=300,  # 5 minutes for FAUU
                expected_as_path_asn=None,
                phase=f"undrain (iBGP RECEIVER{suffix})",
                use_pcap_analysis=True,
                expected_origin="igp",
                expected_local_pref=100,
                expected_attribute_prefixes=drained_prefix_descriptors,
            ),
        )

    # Step 32A: Generate consolidated undrain convergence report
    pcap_files_undrain: dict[str, str] = {}
    if tcp_dump_capture_interface_ebgp:
        pcap_files_undrain["ebgp_source"] = "bgp_fauu_undrain_ebgp.pcap"
    for _, suffix in ibgp_captures:
        pcap_files_undrain[f"ibgp_receiver{suffix}"] = (
            f"bgp_fauu_undrain_ibgp{suffix}.pcap"
        )

    if do_pcap:
        steps.append(
            create_consolidated_convergence_report_step(
                phase="undrain",
                pcap_files=pcap_files_undrain,
                description="Generate consolidated undrain convergence report",
            ),
        )

    # Step 33: the undrain must land back on the exact pre-drain state, not just
    # a self-consistent one. Runs last so convergence has already been asserted.
    if verify_restoration:
        steps.append(
            create_bgp_restoration_verification_step(
                snapshot_key="fauu_drain_undrain",
                settle_timeout_seconds=restoration_settle_timeout_seconds,
            ),
        )

    return Stage(steps=steps)


def create_ebb14_fy27_capture_steps(
    device_name: str,
    phase: str,
    interfaces: Sequence[str],
    *,
    timeout_seconds: float,
) -> tuple[list[Step], list[Step]]:
    """Build the capture-only brackets for one FY27 EBB-14 phase."""
    if phase not in {"drain", "undrain"}:
        raise ValueError("Expected the EBB-14 drain or undrain phase")
    if len(interfaces) != 3 or len(set(interfaces)) != 3 or not all(interfaces):
        raise ValueError("Expected one eBGP and two distinct iBGP interfaces")

    # One vport lookup and two selects per port: seven bounded 60s reads plus margin.
    verification_timeout_seconds = 480

    def task(action: str) -> Step:
        return create_run_task_step(
            task_name="ixia_packet_capture",
            params_dict={
                "hostname": device_name,
                "phase": phase,
                "mode": f"{action}_ebb14_phase",
                "interfaces": list(interfaces),
                "timeout_seconds": timeout_seconds,
                "verification_timeout_seconds": verification_timeout_seconds,
            },
            description=f"{action.capitalize()} IXIA captures for plane {phase}",
            ixia_needed=True,
            start_traffic=False,
        )

    pcaps = {
        role: f"bgp_plane_{phase}_{role}.pcap"
        for role in ("ebgp", "ibgp_source_1", "ibgp_source_2")
    }
    return (
        [
            task("start"),
            create_longevity_step(
                duration=5,
                description="Brief pause to ensure IXIA capture is ready (5 seconds)",
            ),
        ],
        [
            task("finish"),
            *(
                create_drain_convergence_verification_step(
                    pcap_filename=pcaps[role],
                    max_convergence_time_seconds=600,
                    expected_as_path_asn=None,
                    phase=f"{phase} ({role})",
                    use_pcap_analysis=True,
                )
                for role in ("ibgp_source_1", "ibgp_source_2", "ebgp")
            ),
            create_consolidated_convergence_report_step(phase=phase, pcap_files=pcaps),
        ],
    )


def create_ebb14_fy27_phase_step(
    device_name: str, phase: str, targets: Sequence[Mapping[str, Any]]
) -> Step:
    return Step(
        name=StepName.CUSTOM_STEP,
        description=f"FY27 EBB-14 coordinated plane {phase}",
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "ebb14_fy27_transition",
                    "hostname": device_name,
                    "phase": phase,
                    "targets": list(targets),
                    "skip_start_traffic": True,
                }
            )
        ),
    )


def create_plane_drain_undrain_stage(  # noqa: C901
    device_name: str,
    prefix_pool_regex: str = ".*IBGP.*PLANE_1.*",
    prefix_start_index: int = 0,
    prefix_end_index: int | None = None,
    tcp_dump_capture_interface_bgpmon: str | None = None,
    tcp_dump_capture_interface_ebgp: str | None = None,
    tcp_dump_capture_interface_ibgp: str | None = None,
    soak_time_seconds: int = 1800,
    convergence_mode: str = "hybrid",
    counter_convergence_soak_seconds: int = 30,
    convergence_signal: str = "per_peer_rib_version",
    quiescence_window_seconds: int = 30,
    peer_convergence_scope: dict | None = None,
    expected_min_peers: int | None = None,
    verify_restoration: bool = True,
    restoration_settle_timeout_seconds: int = 300,
    tcp_dump_capture_interfaces_ibgp: Sequence[str] | None = None,
    ebb14_origin_targets: Sequence[Mapping[str, Any]] = (),
) -> list[Stage]:
    """
    Create a test stage to verify BGP plane drain/undrain behavior.

    Legacy stages run separate concurrent IXIA and DUT operations. Nonempty
    ebb14_origin_targets select the FY27 eight-pool transaction: one coordinated
    ebb14_fy27_transition per phase, with start_ebb14_phase/finish_ebb14_phase
    capture brackets on the eBGP interface and both iBGP interfaces. FY27 phases
    always keep the full soak_time_seconds hold and exact restoration checks.

    Capture strategy for the two core interfaces:
    1. iBGP Plane interface (SOURCE): Captures drain updates being SENT with modified attributes
       - This is the reference point for when drain actually starts/completes
    2. eBGP interface (FA-UU): Captures when best-path changes are advertised externally
       - Measures end-to-end convergence including path selection

    The sequence captures the restoration baseline and drain bracket, runs the
    drain and its convergence/hold checks, captures the undrain bracket, then
    runs the undrain and verifies exact final policy, peer and route state.

    Args:
        device_name: Name of the device under test
        prefix_pool_regex: Regex pattern to match prefix pool names (default: ".*IBGP.*PLANE_1.*")
        prefix_start_index: Starting index within the network group multiplier (default: 0)
        prefix_end_index: Ending index within the network group multiplier. If None, use all (default: None)
        tcp_dump_capture_interface_bgpmon: Legacy auxiliary interface input; accepted but intentionally excluded from the stage
        tcp_dump_capture_interface_ebgp: Optional interface for IXIA packet capture on eBGP (FA-UU) to verify best-path changes (default: None)
        tcp_dump_capture_interface_ibgp: Optional interface for IXIA packet capture on iBGP Plane (SOURCE) to measure drain start/end reference point (default: None)
        soak_time_seconds: Soak duration after drain and undrain operations (default: 1800 / 30 minutes)
        convergence_mode: "counter", "pcap", or "hybrid" (default); see below.
        counter_convergence_soak_seconds: Settle soak used in counter/hybrid mode
        convergence_signal: "per_peer_rib_version" (default) or "global_table_version"
        quiescence_window_seconds: Stability floor the counter-mode
            convergence poll requires before declaring reconvergence
            (default: 30s). The pcap path does not time convergence and
            keeps its own verification.
        peer_convergence_scope: Peers the RIB-version poll watches; defaults to
            the EB-FA/EB-EB egress policies this stage swaps
        expected_min_peers: Anti-vacuousness floor for the convergence poll
        verify_restoration: Snapshot every peer view, both policy names and the
            RIB route count before the drain and require an exact match after
            the undrain (default: True). This is what proves the four peer
            groups came off their -DRAIN egress policies: a stage that leaves
            EB-FA-OUT-DRAIN applied keeps every session up and keeps the RIB,
            FIB Agent and hardware FIB mutually consistent.
        restoration_settle_timeout_seconds: How long the restoration check keeps
            re-reading before failing (default: 300)
        tcp_dump_capture_interfaces_ibgp: Nonempty sequence of distinct iBGP SOURCE interfaces, mutually exclusive with the singular input. One preserves legacy capture identities; multiple use ordered _1, _2, ... suffixes.
        ebb14_origin_targets: Compiled FY27 declarations for all eight 100x1000
            pools across four planes and both AFIs. Requires the canonical
            .*IBGP.*PLANE_.* selector, complete pool indices and three capture
            interfaces. Empty selects the legacy regex-driven path.

    Returns:
        Six stages: pre-drain setup, drain, post-drain verification,
        pre-undrain setup, undrain and post-undrain verification. Drain and
        undrain contain separate concurrent branches in legacy mode, or one
        coordinated FY27 transition when full targets are supplied.

    Example:
        # Drain/undrain on Plane 1 iBGP prefixes with three-interface capture
        stage = create_plane_drain_undrain_stage(
            device_name="rsw1ag.p001.f01.atn1",
            prefix_pool_regex=".*IBGP.*PLANE_1.*",
            tcp_dump_capture_interface_ebgp=ixia_interface_mimic_ebgp,        # eBGP to FA-UU
            tcp_dump_capture_interface_ibgp=ixia_interface_mimic_ibgp,        # iBGP Plane (source)
        )
    """
    # convergence_mode in THIS stage selects only the RIB-version poll and the
    # post-drain/undrain soak length, matching the fauu stage:
    #   "counter" - RIB-version quiescence poll only; short settle soak, and no
    #               capture or tshark at all.
    #   "pcap"    - no poll; legacy fixed soak, capture + tshark verification.
    #   "hybrid"  - poll gates the wait (replacing the fixed soak) while the
    #               capture runs, then tshark verifies path attributes.
    if convergence_mode not in ("counter", "pcap", "hybrid"):
        raise ValueError(f"invalid convergence_mode: {convergence_mode!r}")
    do_pcap = convergence_mode in ("pcap", "hybrid")
    do_counter_poll = convergence_mode in ("counter", "hybrid")
    ibgp_interfaces = _ibgp_capture_interfaces(
        tcp_dump_capture_interface_ibgp or None, tcp_dump_capture_interfaces_ibgp
    )
    ibgp_captures = (
        tuple(
            (interface, "" if len(ibgp_interfaces) == 1 else f"_{index}")
            for index, interface in enumerate(ibgp_interfaces, start=1)
        )
        if do_pcap
        else ()
    )
    capture_brackets = {}
    if ebb14_origin_targets:
        if prefix_pool_regex != ".*IBGP.*PLANE_.*":
            raise ValueError(
                "FY27 EBB-14 requires the canonical all-plane prefix pool selector"
            )
        if prefix_start_index != 0 or prefix_end_index is not None:
            raise ValueError("FY27 EBB-14 requires complete pools")
        if (
            not do_pcap
            or not tcp_dump_capture_interface_ebgp
            or len(ibgp_interfaces) != 2
        ):
            raise ValueError("FY27 EBB-14 needs all three capture interfaces")
        capture_brackets = {
            phase: create_ebb14_fy27_capture_steps(
                device_name,
                phase,
                (tcp_dump_capture_interface_ebgp, *ibgp_interfaces),
                timeout_seconds=90,
            )
            for phase in ("drain", "undrain")
        }
    settle_soak_seconds = (
        soak_time_seconds
        if ebb14_origin_targets or not do_counter_poll
        else counter_convergence_soak_seconds
    )
    soak_description = (
        "FY27 full qualification soak"
        if ebb14_origin_targets
        else "counter-mode short settle"
        if do_counter_poll
        else "pcap-mode full soak"
    )

    # Per-peer RIB-version convergence scope. The plane drain applies egress
    # policies to the EB-FA (eBGP) and EB-EB (iBGP) peer groups, so scope by
    # egress_policy_name. Includes both the normal and -DRAIN variants because
    # the same step runs in both phases (drain applies -DRAIN, undrain reverts).
    # These mirror drain_policies / undrain_policies below (single set kept here
    # so both the drain and undrain poll steps can reference it).
    if peer_convergence_scope is None:
        peer_convergence_scope = {
            "egress_policy_names": [
                "EB-FA-OUT",
                "EB-FA-OUT-DRAIN",
                "EB-EB-OUT",
                "EB-EB-OUT-DRAIN",
            ]
        }

    # Anti-vacuousness floor; see the fauu stage for the rationale. The plane
    # scope is a superset of the eBGP set (EB-FA-* covers the same eBGP peers,
    # EB-EB-* adds iBGP), so the v4 eBGP peer count is a conservative floor
    # here too.
    if expected_min_peers is None:
        from taac.testconfigs.routing.util.bgp_ebb_constants import (
            EBGP_PEER_COUNT_V4,
        )

        expected_min_peers = EBGP_PEER_COUNT_V4

    steps_pre_drain = []

    # Step 1: Restoration baseline, taken before any policy is swapped. Scoped
    # to every peer because the drain applies to four peer groups spanning both
    # the eBGP (EB-FA) and iBGP (EB-EB) sides, and the requirement covers all
    # observed views, not only the ones the poll watches.
    if verify_restoration:
        steps_pre_drain.append(
            create_bgp_restoration_baseline_step(
                snapshot_key="plane_drain_undrain",
                expected_min_peers=expected_min_peers,
            ),
        )

    if capture_brackets:
        steps_pre_drain.extend(capture_brackets["drain"][0])
    else:
        # Step 1B: Start IXIA packet capture on eBGP interface for drain (if provided)
        if do_pcap and tcp_dump_capture_interface_ebgp:
            steps_pre_drain.append(
                create_ixia_packet_capture_step(
                    device_name=device_name,
                    interface=tcp_dump_capture_interface_ebgp,
                    mode="start",
                    capture_id="plane_drain_ebgp",
                    description="Start IXIA packet capture for drain phase (eBGP to FA-UU)",
                ),
            )

        # Step 1C: Start IXIA packet capture on iBGP Plane interfaces for drain
        for interface, suffix in ibgp_captures:
            steps_pre_drain.append(
                create_ixia_packet_capture_step(
                    device_name=device_name,
                    interface=interface,
                    mode="start",
                    capture_id=f"plane_drain_ibgp_source{suffix}",
                    description=f"Start IXIA packet capture for drain phase (iBGP Plane - SOURCE{suffix})",
                ),
            )

        # Step 1A: Brief pause to ensure capture is ready
        steps_pre_drain.append(
            create_longevity_step(
                duration=5,
                description="Brief pause to ensure IXIA capture is ready (5 seconds)",
            ),
        )

    # Create Stage 1: All steps before drain
    stage_1_pre_drain = Stage(
        steps=steps_pre_drain, description="Plane Drain - Pre-drain setup"
    )

    # Step 2 & 2A: Drain - IXIA and DUT policy changes (run concurrently)
    # These will be in a separate concurrent stage
    drain_policies = {
        "EB-FA-V6": {"OUT": "EB-FA-OUT-DRAIN"},
        "EB-FA-V4": {"OUT": "EB-FA-OUT-DRAIN"},
        "EB-EB-V6": {"OUT": "EB-EB-OUT-DRAIN"},
        "EB-EB-V4": {"OUT": "EB-EB-OUT-DRAIN"},
    }

    # Create the two drain steps that will run concurrently
    ixia_drain_step = create_modify_bgp_prefixes_origin_value_step(
        prefix_pool_regex=prefix_pool_regex,
        origin_value="incomplete",
        prefix_start_index=prefix_start_index,
        prefix_end_index=prefix_end_index,
    )
    dut_drain_step = create_set_peer_groups_policy_step(
        device_name=device_name,
        peer_groups_policy=drain_policies,
        description="Apply drain policies to peer groups (EB-FA and EB-EB)",
    )

    # Create Stage 2: Drain operations (concurrent)
    stage_2_drain_concurrent = Stage(
        concurrent=True,
        concurrent_steps=(
            [
                ConcurrentStep(
                    steps=[
                        create_ebb14_fy27_phase_step(
                            device_name, "drain", ebb14_origin_targets
                        )
                    ]
                )
            ]
            if ebb14_origin_targets
            else [
                ConcurrentStep(steps=[ixia_drain_step]),
                ConcurrentStep(steps=[dut_drain_step]),
            ]
        ),
        description="Plane Drain - Execute IXIA and DUT drain in parallel",
    )

    # Stage 3 will contain all steps after drain (sequential)
    steps_after_drain = []

    # Counter-based convergence: poll bgpcpp RIB version to quiescence right
    # after the drain is applied, timing the actual reconvergence rather than a
    # RIB that already settled during a long post-soak.
    if do_counter_poll:
        steps_after_drain.append(
            create_drain_convergence_verification_step(
                pcap_filename=None,
                max_convergence_time_seconds=600,  # 10 minutes for Plane
                phase="drain",
                convergence_signal=convergence_signal,
                quiescence_window_seconds=quiescence_window_seconds,
                peer_scope=peer_convergence_scope,
                expected_min_peers=expected_min_peers,
            ),
        )

    # Step 3: Soak after drain (short settle in counter mode, full in pcap mode)
    steps_after_drain.append(
        create_longevity_step(
            duration=settle_soak_seconds,
            description=f"Soak after drain for {settle_soak_seconds} seconds "
            f"({soak_description})",
        ),
    )

    if capture_brackets:
        steps_after_drain.extend(capture_brackets["drain"][1])
    else:
        # Step 4B: Stop IXIA packet capture for drain phase (eBGP)
        if do_pcap and tcp_dump_capture_interface_ebgp:
            steps_after_drain.append(
                create_ixia_packet_capture_step(
                    device_name=device_name,
                    interface=tcp_dump_capture_interface_ebgp,
                    mode="stop",
                    capture_id="plane_drain_ebgp",
                    description="Stop IXIA packet capture for drain phase (eBGP)",
                ),
            )

        # Step 4C: Stop IXIA packet capture for drain phase (iBGP Plane)
        for interface, suffix in ibgp_captures:
            steps_after_drain.append(
                create_ixia_packet_capture_step(
                    device_name=device_name,
                    interface=interface,
                    mode="stop",
                    capture_id=f"plane_drain_ibgp_source{suffix}",
                    description=f"Stop IXIA packet capture for drain phase (iBGP Plane - SOURCE{suffix})",
                ),
            )

        # Step 5B: Save IXIA packet capture for drain phase (eBGP)
        if do_pcap and tcp_dump_capture_interface_ebgp:
            steps_after_drain.append(
                create_ixia_packet_capture_step(
                    device_name=device_name,
                    interface=tcp_dump_capture_interface_ebgp,
                    mode="save",
                    pcap_filename="bgp_plane_drain_ebgp.pcap",
                    capture_id="plane_drain_ebgp",
                    description="Save IXIA packet capture for drain phase (eBGP to FA-UU)",
                ),
            )

        # Step 5C: Save IXIA packet capture for drain phase (iBGP Plane - SOURCE)
        for interface, suffix in ibgp_captures:
            steps_after_drain.append(
                create_ixia_packet_capture_step(
                    device_name=device_name,
                    interface=interface,
                    mode="save",
                    pcap_filename=f"bgp_plane_drain_ibgp_source{suffix}.pcap",
                    capture_id=f"plane_drain_ibgp_source{suffix}",
                    description=f"Save IXIA packet capture for drain phase (iBGP Plane - SOURCE{suffix})",
                ),
            )

        # Step 5A: Verify drain convergence (iBGP Plane SOURCE - FIRST as reference point)
        for _, suffix in ibgp_captures:
            steps_after_drain.append(
                create_drain_convergence_verification_step(
                    pcap_filename=f"bgp_plane_drain_ibgp_source{suffix}.pcap",
                    max_convergence_time_seconds=600,  # 10 minutes for Plane
                    expected_as_path_asn=None,
                    phase=f"drain (iBGP Plane SOURCE{suffix})",
                    use_pcap_analysis=True,
                ),
            )

        # Step 5C: Verify drain convergence (eBGP to FA-UU)
        if do_pcap and tcp_dump_capture_interface_ebgp:
            steps_after_drain.append(
                create_drain_convergence_verification_step(
                    pcap_filename="bgp_plane_drain_ebgp.pcap",
                    max_convergence_time_seconds=600,  # 10 minutes for Plane
                    expected_as_path_asn=None,
                    phase="drain (eBGP to FA-UU)",
                    use_pcap_analysis=True,
                ),
            )

        # Step 5D: Generate consolidated drain convergence report
        pcap_files_drain: dict[str, str] = {}
        for _, suffix in ibgp_captures:
            pcap_files_drain[f"ibgp_source{suffix}"] = (
                f"bgp_plane_drain_ibgp_source{suffix}.pcap"
            )
        if tcp_dump_capture_interface_ebgp:
            pcap_files_drain["ebgp"] = "bgp_plane_drain_ebgp.pcap"

        if do_pcap:
            steps_after_drain.append(
                create_consolidated_convergence_report_step(
                    phase="drain",
                    pcap_files=pcap_files_drain,
                    description="Generate consolidated drain convergence report with latency analysis",
                ),
            )

    # Step 5E: report-only sample of the same comparison the undrain gate makes.
    # Placed at the end of the drain phase, mirroring the gate's position at the
    # end of the undrain phase, so the two readings differ only in when they were
    # taken. Both the -DRAIN policy apply and its revert otherwise sit inside the
    # baseline-to-gate window, which leaves a drifted final state unattributable.
    if verify_restoration:
        steps_after_drain.append(
            create_bgp_restoration_probe_step(snapshot_key="plane_drain_undrain"),
        )

    # Create Stage 3: Post-drain verification (sequential)
    stage_3_post_drain = Stage(
        steps=steps_after_drain,
        description="Plane Drain - Post-drain verification",
    )

    # ===== UNDRAIN SECTION =====
    # Stage 4: Pre-undrain setup (packet captures)
    steps_pre_undrain = []

    if capture_brackets:
        steps_pre_undrain.extend(capture_brackets["undrain"][0])
    else:
        # Step 6B: Start new IXIA packet capture for undrain phase (eBGP)
        if do_pcap and tcp_dump_capture_interface_ebgp:
            steps_pre_undrain.append(
                create_ixia_packet_capture_step(
                    device_name=device_name,
                    interface=tcp_dump_capture_interface_ebgp,
                    mode="start",
                    capture_id="plane_undrain_ebgp",
                    description="Start IXIA packet capture for undrain phase (eBGP to FA-UU)",
                ),
            )

        # Step 6C: Start new IXIA packet capture for undrain phase (iBGP Plane - SOURCE)
        for interface, suffix in ibgp_captures:
            steps_pre_undrain.append(
                create_ixia_packet_capture_step(
                    device_name=device_name,
                    interface=interface,
                    mode="start",
                    capture_id=f"plane_undrain_ibgp_source{suffix}",
                    description=f"Start IXIA packet capture for undrain phase (iBGP Plane - SOURCE{suffix})",
                ),
            )

        # Step 6A: Brief pause to ensure capture is ready
        steps_pre_undrain.append(
            create_longevity_step(
                duration=5,
                description="Brief pause to ensure IXIA capture is ready (5 seconds)",
            ),
        )

    # Create Stage 4: Pre-undrain setup
    stage_4_pre_undrain = Stage(
        steps=steps_pre_undrain,
        description="Plane Undrain - Pre-undrain setup",
    )

    # Stage 5: Undrain operations (concurrent)
    # Create the two undrain steps that will run concurrently

    # Step 7: Undrain - Revert ORIGIN to IGP on IXIA
    ixia_undrain_step = create_modify_bgp_prefixes_origin_value_step(
        prefix_pool_regex=prefix_pool_regex,
        origin_value="igp",
        prefix_start_index=prefix_start_index,
        prefix_end_index=prefix_end_index,
    )

    # Step 7A: Undrain - Revert to original policies on DUT peer groups
    # Revert ORIGIN and AS_PATH back to normal by applying original OUT policies
    undrain_policies = {
        "EB-FA-V6": {"OUT": "EB-FA-OUT"},
        "EB-FA-V4": {"OUT": "EB-FA-OUT"},
        "EB-EB-V6": {"OUT": "EB-EB-OUT"},
        "EB-EB-V4": {"OUT": "EB-EB-OUT"},
    }
    dut_undrain_step = create_set_peer_groups_policy_step(
        device_name=device_name,
        peer_groups_policy=undrain_policies,
        description="Revert to original OUT policies for peer groups (EB-FA and EB-EB)",
    )

    # Create Stage 5: Undrain operations (concurrent)
    stage_5_undrain_concurrent = Stage(
        concurrent=True,
        concurrent_steps=(
            [
                ConcurrentStep(
                    steps=[
                        create_ebb14_fy27_phase_step(
                            device_name, "undrain", ebb14_origin_targets
                        )
                    ]
                )
            ]
            if ebb14_origin_targets
            else [
                ConcurrentStep(steps=[ixia_undrain_step]),
                ConcurrentStep(steps=[dut_undrain_step]),
            ]
        ),
        description="Plane Undrain - Execute IXIA and DUT undrain in parallel",
    )

    # Stage 6: Post-undrain verification
    steps_post_undrain = []

    # Counter-based convergence: poll to quiescence right after undrain apply.
    if do_counter_poll:
        steps_post_undrain.append(
            create_drain_convergence_verification_step(
                pcap_filename=None,
                max_convergence_time_seconds=600,  # 10 minutes for Plane
                phase="undrain",
                convergence_signal=convergence_signal,
                quiescence_window_seconds=quiescence_window_seconds,
                peer_scope=peer_convergence_scope,
                expected_min_peers=expected_min_peers,
            ),
        )

    # Step 8: Soak after undrain (short settle in counter mode, full in pcap mode)
    steps_post_undrain.append(
        create_longevity_step(
            duration=settle_soak_seconds,
            description=f"Soak after undrain for {settle_soak_seconds} seconds "
            f"({soak_description})",
        ),
    )

    if capture_brackets:
        steps_post_undrain.extend(capture_brackets["undrain"][1])
    else:
        # Step 9B: Stop IXIA packet capture for undrain phase (eBGP)
        if do_pcap and tcp_dump_capture_interface_ebgp:
            steps_post_undrain.append(
                create_ixia_packet_capture_step(
                    device_name=device_name,
                    interface=tcp_dump_capture_interface_ebgp,
                    mode="stop",
                    capture_id="plane_undrain_ebgp",
                    description="Stop IXIA packet capture for undrain phase (eBGP)",
                ),
            )

        # Step 9C: Stop IXIA packet capture for undrain phase (iBGP Plane - SOURCE)
        for interface, suffix in ibgp_captures:
            steps_post_undrain.append(
                create_ixia_packet_capture_step(
                    device_name=device_name,
                    interface=interface,
                    mode="stop",
                    capture_id=f"plane_undrain_ibgp_source{suffix}",
                    description=f"Stop IXIA packet capture for undrain phase (iBGP Plane - SOURCE{suffix})",
                ),
            )

        # Step 10B: Save IXIA packet capture for undrain phase (eBGP)
        if do_pcap and tcp_dump_capture_interface_ebgp:
            steps_post_undrain.append(
                create_ixia_packet_capture_step(
                    device_name=device_name,
                    interface=tcp_dump_capture_interface_ebgp,
                    mode="save",
                    pcap_filename="bgp_plane_undrain_ebgp.pcap",
                    capture_id="plane_undrain_ebgp",
                    description="Save IXIA packet capture for undrain phase (eBGP to FA-UU)",
                ),
            )

        # Step 10C: Save IXIA packet capture for undrain phase (iBGP Plane - SOURCE)
        for interface, suffix in ibgp_captures:
            steps_post_undrain.append(
                create_ixia_packet_capture_step(
                    device_name=device_name,
                    interface=interface,
                    mode="save",
                    pcap_filename=f"bgp_plane_undrain_ibgp_source{suffix}.pcap",
                    capture_id=f"plane_undrain_ibgp_source{suffix}",
                    description=f"Save IXIA packet capture for undrain phase (iBGP Plane - SOURCE{suffix})",
                ),
            )

        # Step 10A: Verify undrain convergence (iBGP Plane SOURCE - FIRST as reference point)
        for _, suffix in ibgp_captures:
            steps_post_undrain.append(
                create_drain_convergence_verification_step(
                    pcap_filename=f"bgp_plane_undrain_ibgp_source{suffix}.pcap",
                    max_convergence_time_seconds=600,  # 10 minutes for Plane
                    expected_as_path_asn=None,
                    phase=f"undrain (iBGP Plane SOURCE{suffix})",
                    use_pcap_analysis=True,
                ),
            )

        # Step 10C: Verify undrain convergence (eBGP to FA-UU)
        if do_pcap and tcp_dump_capture_interface_ebgp:
            steps_post_undrain.append(
                create_drain_convergence_verification_step(
                    pcap_filename="bgp_plane_undrain_ebgp.pcap",
                    max_convergence_time_seconds=600,  # 10 minutes for Plane
                    expected_as_path_asn=None,
                    phase="undrain (eBGP to FA-UU)",
                    use_pcap_analysis=True,
                ),
            )

        # Step 10D: Generate consolidated undrain convergence report
        pcap_files_undrain: dict[str, str] = {}
        for _, suffix in ibgp_captures:
            pcap_files_undrain[f"ibgp_source{suffix}"] = (
                f"bgp_plane_undrain_ibgp_source{suffix}.pcap"
            )
        if tcp_dump_capture_interface_ebgp:
            pcap_files_undrain["ebgp"] = "bgp_plane_undrain_ebgp.pcap"

        if do_pcap:
            steps_post_undrain.append(
                create_consolidated_convergence_report_step(
                    phase="undrain",
                    pcap_files=pcap_files_undrain,
                    description="Generate consolidated undrain convergence report with latency analysis",
                ),
            )

    # Step 11: the undrain must land back on the exact pre-drain policy and peer
    # views, not just a self-consistent state. Runs last so convergence has
    # already been asserted.
    if verify_restoration:
        steps_post_undrain.append(
            create_bgp_restoration_verification_step(
                snapshot_key="plane_drain_undrain",
                settle_timeout_seconds=restoration_settle_timeout_seconds,
            ),
        )

    # Create Stage 6: Post-undrain verification (sequential)
    stage_6_post_undrain = Stage(
        steps=steps_post_undrain,
        description="Plane Undrain - Post-undrain verification",
    )

    # Return all six stages
    return [
        stage_1_pre_drain,
        stage_2_drain_concurrent,
        stage_3_post_drain,
        stage_4_pre_undrain,
        stage_5_undrain_concurrent,
        stage_6_post_undrain,
    ]


def create_multipath_group_oscillation_stage(
    hostname: str,
    ipv4_peer_regex: str = ".*IPV4_EBGP$",
    ipv6_peer_regex: str = ".*IPV6_EBGP$",
    ipv4_session_count: int = 100,
    ipv6_session_count: int = 100,
    test_duration_seconds: int = 1800,
    oscillation_interval_seconds: int = 280,
    min_peers_to_stop: int = 1,
    max_peers_to_stop: int = 11,
    cycle_count: int | None = None,
    prefix_subnets: list[str] | None = None,
    expected_min_baseline_width: int | None = None,
    expected_max_baseline_width: int | None = None,
    min_multipath_width: int | None = None,
) -> Stage:
    """
    Create a test stage to verify BGP stability during multipath group oscillations.

    Test Case: 5.2.4 BGP Instability: Multipath group oscillations

    Purpose:
        Verify the stability of a BGP++ powered EB device in case of anycast route
        multipath oscillations. This test fluctuates BGP multipath groups for eBGP
        routes by stopping and starting BGP sessions from varying numbers of
        emulated FA-UU peers.

    Pre-Conditions (verified by playbook prechecks):
        - All BGP sessions between DUT and traffic generators are Established and not flapping
        - CPU and memory utilization are stable and within baseline levels
        - CPU load-average is stable and within baseline levels
        - IAR is enabled

    Test Steps:
        1. Discover the complete dual-stack multipath baseline for cleanup.
        2. Map installed BGP++ next hops to exact IXIA session indices.
        3. Select two prefixes per address family from the largest path cohort.
        4. Stop 1, 3, 5, 7, 9, and 11 mapped sessions.
        5. Verify exact next-hop reduction with bounded sequential route probes.
        6. Start the mapped sessions and verify exact next-hop restoration.
        7. Keep each configured half-cycle dwell after early convergence.

    Args:
        hostname: Device hostname used for BGP++ Thrift route probes.
        ipv4_peer_regex: Regex pattern to match IPv4 eBGP peers (default: ".*IPV4_EBGP$")
        ipv6_peer_regex: Regex pattern to match IPv6 eBGP peers (default: ".*IPV6_EBGP$")
        ipv4_session_count: Total number of IPv4 eBGP sessions on the IXIA side.
            Runtime discovery maps installed DUT paths to these sessions.
        ipv6_session_count: Total number of IPv6 eBGP sessions on the IXIA side.
        test_duration_seconds: Configured convergence-dwell budget in seconds
            (default: 1800 / 30 minutes). Trigger and validation execution time
            is additional. Any budget remaining after complete oscillation
            intervals becomes a terminal soak after the final restoration check.
        oscillation_interval_seconds: Interval between oscillations (default: 280 seconds)
        min_peers_to_stop: Minimum number of peers to stop per cycle (default: 1)
        max_peers_to_stop: Maximum number of peers to stop per cycle (default: 11)
        cycle_count: Optional cycle count for a bounded validation run. The
            cataloged playbook uses six cycles when this value is not set.
        prefix_subnets: Optional list of prefix subnets to check for multipath groups.
                        If None, baseline discovery will find prefixes automatically.
                        Example: ["10.200.0.0/16", "2001:db8:200::/48"]
        expected_min_baseline_width: Optional lower sanity bound on the measured
            DUT-side multipath width. Discovery fails if the measurement is below.
        expected_max_baseline_width: Optional upper sanity bound. Discovery fails
            if the measurement is above.
        min_multipath_width: Floor for the distribution scan (single-NH prefixes
            below this are excluded; default 2).

    Returns:
        Stage object for BGP multipath group oscillation test
    """
    if min_peers_to_stop < 1 or max_peers_to_stop < min_peers_to_stop:
        raise ValueError("peer-stop range must satisfy 1 <= min <= max")
    if max_peers_to_stop > min(ipv4_session_count, ipv6_session_count):
        raise ValueError("peer-stop range exceeds the configured session count")
    if oscillation_interval_seconds <= 0:
        raise ValueError("oscillation_interval_seconds must be positive")
    configured_cycles = cycle_count if cycle_count is not None else 6
    if configured_cycles <= 0:
        raise ValueError("cycle_count must be positive")
    num_cycles = test_duration_seconds // oscillation_interval_seconds
    if num_cycles != configured_cycles:
        raise ValueError(
            "multipath oscillation duration must contain the configured cycles"
        )
    required_baseline_width = max_peers_to_stop + 1
    if expected_min_baseline_width is not None:
        required_baseline_width = max(
            required_baseline_width, expected_min_baseline_width
        )

    return Stage(
        steps=[
            create_multipath_nexthop_count_health_check_step(
                prefix_subnets=prefix_subnets,
                discover_baseline=True,
                expected_min_baseline_width=required_baseline_width,
                expected_max_baseline_width=expected_max_baseline_width,
                min_multipath_width=min_multipath_width,
                required_address_families=["ipv4", "ipv6"],
                description=(
                    "Baseline: Discover live multipath group width from eBGP RIB"
                ),
            ),
            create_multipath_churn_step(
                MultipathChurn.create(
                    hostname=hostname,
                    ipv4_peer_regex=ipv4_peer_regex,
                    ipv6_peer_regex=ipv6_peer_regex,
                    ipv4_session_count=ipv4_session_count,
                    ipv6_session_count=ipv6_session_count,
                    test_duration_seconds=test_duration_seconds,
                    oscillation_interval_seconds=oscillation_interval_seconds,
                    min_peers_to_stop=min_peers_to_stop,
                    max_peers_to_stop=max_peers_to_stop,
                    cycle_count=cycle_count,
                    expected_min_baseline_width=expected_min_baseline_width,
                    expected_max_baseline_width=expected_max_baseline_width,
                    min_multipath_width=min_multipath_width,
                    prefix_subnets=prefix_subnets or (),
                )
            ),
        ]
    )


def create_multipath_group_oscillation_cleanup_steps(
    ipv4_peer_regex: str,
    ipv6_peer_regex: str,
    ipv4_session_count_to_restore: int,
    ipv6_session_count_to_restore: int,
    expected_established_sessions: int,
    convergence_wait_seconds: int,
    parent_prefixes_to_ignore: list[str] | None = None,
) -> list[Step]:
    checks = []
    if expected_established_sessions > 0:
        checks.append(
            create_bgp_session_establish_check(
                parent_prefixes_to_ignore=parent_prefixes_to_ignore,
                expected_established_sessions=expected_established_sessions,
                retry_count=6,
                retry_delay_seconds=5,
                retry_delay_multiplier=1.5,
            )
        )
    checks.append(
        create_next_hop_count_check(
            use_discovered_prefixes=True,
            use_discovered_width=True,
            peers_stopped_delta=0,
        )
    )
    return [
        create_restore_bgp_peer_ranges_step(
            peer_ranges=(
                {
                    "label": "IPv4",
                    "regex": ipv4_peer_regex,
                    "session_start_idx": 1,
                    "session_end_idx": ipv4_session_count_to_restore,
                    "expected_peer_count": 1,
                },
                {
                    "label": "IPv6",
                    "regex": ipv6_peer_regex,
                    "session_start_idx": 1,
                    "session_end_idx": ipv6_session_count_to_restore,
                    "expected_peer_count": 1,
                },
            ),
            description="Cleanup: Restore complete dual-stack oscillation peer ranges",
        ),
        create_longevity_step(
            duration=convergence_wait_seconds,
            description=(
                "Cleanup: Wait for dual-stack multipath baseline reconvergence"
            ),
        ),
        create_validation_step(
            point_in_time_checks=checks,
            stage=taac_types.ValidationStage.POST_TEST,
            description=(
                "Cleanup: Verify exact session inventory and dual-stack "
                "multipath baseline"
            ),
        ),
    ]


def _validate_route_registry_runtime_update_inputs(
    *,
    convergence_params: tuple[float | None, float | None, float | None],
    baseline_route_count_histogram_by_afi: Mapping[str, Mapping[int, int]] | None,
    expanded_route_count_histogram_by_afi: Mapping[str, Mapping[int, int]] | None,
    peer_prefix_exclusion_blocks_by_pool: Mapping[str, Sequence[Mapping[str, object]]]
    | None,
    expected_prefix_pool_names: Optional[Sequence[str]],
) -> bool:
    if any(value is not None for value in convergence_params) and not all(
        value is not None for value in convergence_params
    ):
        raise ValueError(
            "convergence_soft_threshold_seconds, "
            "convergence_hard_timeout_seconds, and "
            "convergence_poll_interval_seconds must be provided together"
        )
    if (baseline_route_count_histogram_by_afi is None) != (
        expanded_route_count_histogram_by_afi is None
    ):
        raise ValueError(
            "baseline and expanded route-count histograms must be provided together"
        )
    if baseline_route_count_histogram_by_afi is not None:
        expected_afis = {"ipv4", "ipv6"}
        for name, histogram in (
            ("baseline", baseline_route_count_histogram_by_afi),
            ("expanded", expanded_route_count_histogram_by_afi),
        ):
            if histogram is None or set(histogram) != expected_afis:
                raise ValueError(
                    f"{name} route-count histogram keys must be exactly "
                    "'ipv4' and 'ipv6'"
                )
    if peer_prefix_exclusion_blocks_by_pool is not None:
        expected_names = set(expected_prefix_pool_names or ())
        if not expected_names or set(peer_prefix_exclusion_blocks_by_pool) != (
            expected_names
        ):
            raise ValueError(
                "peer-prefix exclusion blocks must exactly match the expected "
                "prefix-pool names"
            )
    return all(value is not None for value in convergence_params)


def create_route_registry_runtime_update_stage(
    device_name: str,
    ebgp_peer_description: str = "EBGP",
    prefix_pool_regex: str = ".*EBGP.*",
    prefix_start_index: int = 0,
    prefix_end_index: int = 100,
    expected_prefix_pool_names: Optional[Sequence[str]] = None,
    soak_time_seconds: int = 600,
    baseline_route_count: int = 650,
    baseline_route_count_histogram_by_afi: Mapping[str, Mapping[int, int]]
    | None = None,
    expanded_route_count_histogram_by_afi: Mapping[str, Mapping[int, int]]
    | None = None,
    peer_prefix_exclusion_blocks_by_pool: Mapping[str, Sequence[Mapping[str, object]]]
    | None = None,
    convergence_soft_threshold_seconds: float | None = None,
    convergence_hard_timeout_seconds: float | None = None,
    convergence_poll_interval_seconds: float | None = None,
    expanded_policy_path: str = "taac/test_bgp_policies/ebb_route_registry_prefix_list_750.json",
    baseline_policy_path: str = "taac/test_bgp_policies/ebb_route_registry_prefix_list_650.json",
    expanded_policy_prefix_sources: Mapping[str, Mapping[str, object]] | None = None,
    baseline_policy_prefix_sources: Mapping[str, Mapping[str, object]] | None = None,
    exact_peer_group_names: list[str] | None = None,
    verify_trigger_readback: bool = False,
    verify_policy_readback: bool = False,
    expected_established_sessions: int | None = None,
    parent_prefixes_to_ignore: Sequence[str] | None = None,
) -> Stage:
    """
    Create a test stage to verify route registry runtime update behavior for prefix-lists.

    This stage tests BGP's handling of prefix-list runtime updates without restarting BGP++ by:
    1. Starting to advertise 100 additional prefixes (per-AFI) from FAUU to DUT
    2. Verifying these prefixes are denied by prefix-list on EB-FA peer-groups
    3. Add these 100 prefixes to prefix-list using setRouteFilterPolicy
    4. Optionally observe exact-count convergence after the policy transition
    5. Soak for stability verification
    6. Remove the 100 prefixes from prefix-list using setRouteFilterPolicy
    7. Soak for stability verification
    8. Verify route count returned to baseline (e.g., 650)

    Args:
        device_name: Name of the device under test
        ebgp_peer_description: Legacy description substring used only when
            exact_peer_group_names is not provided
        exact_peer_group_names: Exact BGP peer-group names that replace the
            description selector when provided
        prefix_pool_regex: Regex pattern to match prefix pool names (default: ".*EBGP.*")
        prefix_start_index: Starting index for the additional prefixes (default: 0)
        prefix_end_index: Ending index for the additional prefixes (default: 100)
        soak_time_seconds: Soak duration for BGP stability verification (default: 600 / 10 minutes)
        baseline_route_count: Expected baseline route count (default: 650)
        baseline_route_count_histogram_by_afi: Optional exact contracted
            distribution for each address family
        expanded_route_count_histogram_by_afi: Optional exact expanded and
            restored distribution for each address family
        peer_prefix_exclusion_blocks_by_pool: Optional topology-authored sparse
            activation blocks keyed by IXIA prefix-pool name
        convergence_soft_threshold_seconds: Optional exact-count SLA
        convergence_hard_timeout_seconds: Optional observation timeout
        convergence_poll_interval_seconds: Optional polling interval
        expanded_policy_path: Route-filter policy that includes the test slice
        baseline_policy_path: Route-filter policy that excludes the test slice
        expected_established_sessions: Exact non-monitor session total for the
            final restored-state check
        parent_prefixes_to_ignore: Parent networks excluded from that session
            check, including the bound BGP-MON network

    Returns:
        Stage object for route registry runtime update test
    """
    convergence_params = (
        convergence_soft_threshold_seconds,
        convergence_hard_timeout_seconds,
        convergence_poll_interval_seconds,
    )
    convergence_enabled = _validate_route_registry_runtime_update_inputs(
        convergence_params=convergence_params,
        baseline_route_count_histogram_by_afi=baseline_route_count_histogram_by_afi,
        expanded_route_count_histogram_by_afi=expanded_route_count_histogram_by_afi,
        peer_prefix_exclusion_blocks_by_pool=peer_prefix_exclusion_blocks_by_pool,
        expected_prefix_pool_names=expected_prefix_pool_names,
    )
    added_route_count = baseline_route_count + (prefix_end_index - prefix_start_index)
    descriptions_to_check = None if exact_peer_group_names else [ebgp_peer_description]
    peer_scope = (
        ", ".join(exact_peer_group_names)
        if exact_peer_group_names
        else ebgp_peer_description
    )
    steps = []

    def create_prefix_slice_steps(
        advertise: bool, description: str, evidence_phase: str
    ) -> list[Step]:
        if expected_prefix_pool_names is None:
            return [
                create_advertise_withdraw_prefixes_step(
                    device_name=device_name,
                    advertise=advertise,
                    prefix_pool_regex=prefix_pool_regex,
                    prefix_start_index=prefix_start_index,
                    prefix_end_index=prefix_end_index,
                    runtime_route_operation=True,
                    strict_range=verify_trigger_readback,
                    verify_readback=verify_trigger_readback,
                    evidence_label=evidence_phase,
                    description=description,
                )
            ]
        return [
            create_advertise_withdraw_prefixes_step(
                device_name=device_name,
                advertise=advertise,
                prefix_pool_regex=rf"^{re.escape(pool_name)}$",
                prefix_start_index=prefix_start_index,
                prefix_end_index=prefix_end_index,
                runtime_route_operation=True,
                expected_prefix_pool_names=(pool_name,),
                strict_range=verify_trigger_readback,
                verify_readback=verify_trigger_readback,
                evidence_label=f"{evidence_phase}:{pool_name}",
                peer_prefix_exclusion_blocks=(
                    peer_prefix_exclusion_blocks_by_pool.get(pool_name)
                    if peer_prefix_exclusion_blocks_by_pool
                    else None
                ),
                description=f"{description} ({pool_name})",
            )
            for pool_name in expected_prefix_pool_names
        ]

    # Step 1: Start advertising additional prefixes (per-AFI) from FAUU to DUT
    # These prefixes should be denied by prefix-list configured on EB-FA peer-groups
    steps.extend(
        create_prefix_slice_steps(
            True,
            f"Start advertising {prefix_end_index - prefix_start_index} "
            "prefixes (per-AFI) from FAUU to DUT",
            "stage_advertise",
        )
    )

    # Step 2: Verify these prefixes are denied by prefix-list on EB-FA peer-groups
    # Check that the route count hasn't increased (should still be at baseline)
    steps.append(
        create_verify_received_routes_step(
            device_name=device_name,
            descriptions_to_check=descriptions_to_check,
            exact_peer_group_names=exact_peer_group_names,
            expected_count=(
                baseline_route_count
                if convergence_enabled and baseline_route_count_histogram_by_afi is None
                else None
            ),
            expected_count_histogram_by_afi=(baseline_route_count_histogram_by_afi),
            max_count=(
                baseline_route_count
                if not convergence_enabled
                and baseline_route_count_histogram_by_afi is None
                else None
            ),
            description=f"Verify {prefix_end_index - prefix_start_index} additional prefixes are denied by prefix-list on {peer_scope} peers",
        ),
    )

    # Step 3: Add these prefixes to prefix-list using setRouteFilterPolicy
    steps.append(
        create_set_route_filter_step(
            device_name=device_name,
            config_path=expanded_policy_path,
            formulaic_prefix_sources=expanded_policy_prefix_sources,
            verify_readback=verify_policy_readback,
            description=f"Add {prefix_end_index - prefix_start_index} prefixes to prefix-list using setRouteFilterPolicy ({added_route_count} config)",
        ),
    )

    if convergence_enabled:
        steps.append(
            create_verify_received_routes_step(
                device_name=device_name,
                descriptions_to_check=descriptions_to_check,
                exact_peer_group_names=exact_peer_group_names,
                expected_count=(
                    added_route_count
                    if expanded_route_count_histogram_by_afi is None
                    else None
                ),
                expected_count_histogram_by_afi=(expanded_route_count_histogram_by_afi),
                convergence_soft_threshold_seconds=(convergence_soft_threshold_seconds),
                convergence_hard_timeout_seconds=(convergence_hard_timeout_seconds),
                convergence_poll_interval_seconds=(convergence_poll_interval_seconds),
                description=f"Observe exact route-count convergence to {added_route_count} after adding prefixes to the prefix-list",
            ),
        )

    # Continuously verify exact route and session stability after convergence.
    steps.append(
        create_verify_received_routes_step(
            device_name=device_name,
            descriptions_to_check=descriptions_to_check,
            exact_peer_group_names=exact_peer_group_names,
            expected_count=(
                added_route_count
                if expanded_route_count_histogram_by_afi is None
                else None
            ),
            expected_count_histogram_by_afi=(expanded_route_count_histogram_by_afi),
            stability_duration_seconds=soak_time_seconds,
            stability_hard_timeout_seconds=soak_time_seconds * 2 + 60,
            stability_poll_interval_seconds=5,
            description=(
                f"Continuously verify {added_route_count} routes and stable BGP "
                f"sessions for {soak_time_seconds} seconds after policy expansion"
            ),
        ),
    )

    if not convergence_enabled:
        steps.append(
            create_verify_received_routes_step(
                device_name=device_name,
                descriptions_to_check=descriptions_to_check,
                exact_peer_group_names=exact_peer_group_names,
                expected_count=(
                    added_route_count
                    if expanded_route_count_histogram_by_afi is None
                    else None
                ),
                expected_count_histogram_by_afi=(expanded_route_count_histogram_by_afi),
                description=f"Verify {prefix_end_index - prefix_start_index} prefixes were accepted after adding to prefix-list on {peer_scope} peers",
            ),
        )

    # Step 6: Remove the prefixes from prefix-list using setRouteFilterPolicy
    steps.append(
        create_set_route_filter_step(
            device_name=device_name,
            config_path=baseline_policy_path,
            formulaic_prefix_sources=baseline_policy_prefix_sources,
            verify_readback=verify_policy_readback,
            description=f"Remove {prefix_end_index - prefix_start_index} prefixes from prefix-list using setRouteFilterPolicy ({baseline_route_count} config)",
        ),
    )

    if convergence_enabled:
        steps.append(
            create_verify_received_routes_step(
                device_name=device_name,
                descriptions_to_check=descriptions_to_check,
                exact_peer_group_names=exact_peer_group_names,
                expected_count=(
                    baseline_route_count
                    if baseline_route_count_histogram_by_afi is None
                    else None
                ),
                expected_count_histogram_by_afi=(baseline_route_count_histogram_by_afi),
                convergence_soft_threshold_seconds=(convergence_soft_threshold_seconds),
                convergence_hard_timeout_seconds=(convergence_hard_timeout_seconds),
                convergence_poll_interval_seconds=(convergence_poll_interval_seconds),
                description=f"Observe exact route-count convergence to {baseline_route_count} after removing prefixes from the prefix-list",
            ),
        )

    # Continuously verify exact route and session stability after convergence.
    steps.append(
        create_verify_received_routes_step(
            device_name=device_name,
            descriptions_to_check=descriptions_to_check,
            exact_peer_group_names=exact_peer_group_names,
            expected_count=(
                baseline_route_count
                if baseline_route_count_histogram_by_afi is None
                else None
            ),
            expected_count_histogram_by_afi=(baseline_route_count_histogram_by_afi),
            stability_duration_seconds=soak_time_seconds,
            stability_hard_timeout_seconds=soak_time_seconds * 2 + 60,
            stability_poll_interval_seconds=5,
            description=(
                f"Continuously verify {baseline_route_count} routes and stable BGP "
                f"sessions for {soak_time_seconds} seconds after policy contraction"
            ),
        ),
    )

    if not convergence_enabled:
        steps.append(
            create_verify_received_routes_step(
                device_name=device_name,
                descriptions_to_check=descriptions_to_check,
                exact_peer_group_names=exact_peer_group_names,
                expected_count=(
                    baseline_route_count
                    if baseline_route_count_histogram_by_afi is None
                    else None
                ),
                expected_count_histogram_by_afi=(baseline_route_count_histogram_by_afi),
                description=f"Verify {prefix_end_index - prefix_start_index} prefixes were denied after removing from prefix-list on {peer_scope} peers",
            ),
        )

    # Restore the permissive full-route state before shared postchecks and the
    # next playbook. Cleanup repeats this chain as an idempotent fallback.
    steps.extend(
        create_prefix_slice_steps(
            True,
            "Restore and verify the runtime-update IXIA prefix slice",
            "stage_restore",
        )
    )
    steps.append(
        create_set_route_filter_step(
            device_name=device_name,
            config_path=expanded_policy_path,
            formulaic_prefix_sources=expanded_policy_prefix_sources,
            verify_readback=verify_policy_readback,
            description="Restore and verify the permissive route filter policy",
        )
    )
    if convergence_enabled:
        steps.append(
            create_verify_received_routes_step(
                device_name=device_name,
                descriptions_to_check=descriptions_to_check,
                exact_peer_group_names=exact_peer_group_names,
                expected_count=(
                    added_route_count
                    if expanded_route_count_histogram_by_afi is None
                    else None
                ),
                expected_count_histogram_by_afi=(expanded_route_count_histogram_by_afi),
                convergence_soft_threshold_seconds=(convergence_soft_threshold_seconds),
                convergence_hard_timeout_seconds=(convergence_hard_timeout_seconds),
                convergence_poll_interval_seconds=(convergence_poll_interval_seconds),
                description=(
                    f"Verify post-workload restoration to {added_route_count} routes"
                ),
            )
        )

    # Verify all BGP sessions are still established in the restored state.
    # This catches any actual session flaps that occurred during the test,
    # independent of the snapshot uptime check (which is skipped due to
    # BGP daemon restart during setup resetting all session uptimes).
    steps.append(
        create_validation_step(
            point_in_time_checks=[
                create_bgp_session_establish_check(
                    expected_established_sessions_static=(
                        expected_established_sessions
                    ),
                    parent_prefixes_to_ignore=(
                        list(parent_prefixes_to_ignore)
                        if parent_prefixes_to_ignore is not None
                        else None
                    ),
                )
            ],
            stage=taac_types.ValidationStage.POST_TEST,
            description="Post-stage: Verify all BGP sessions are still Established (catch actual flaps)",
        ),
    )

    return Stage(steps=steps)


def create_service_restart_trigger_stage(
    service: taac_types.Service,
    trigger: taac_types.ServiceInterruptionTrigger = taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
    convergence_services: list[taac_types.Service] | None = None,
    timeout: int = 600,
    longevity_duration: int | None = None,
    iteration: int = 1,
    create_cold_boot_file: bool = False,
    stage_id: str | None = None,
) -> Stage:
    """
    Create a unified service restart stage: interrupt + convergence + optional longevity.

    Covers warmboot, coldboot, BGP restart, service crash, and any other
    service restart pattern by parameterizing the service, trigger, and
    convergence services.

    Args:
        service: Service to restart (e.g., Service.AGENT, Service.BGP)
        trigger: How to interrupt the service (SYSTEMCTL_RESTART, CRASH, etc.)
        convergence_services: Services to wait for convergence (default: [AGENT])
        timeout: Convergence timeout in seconds
        longevity_duration: If set, append a longevity step with this duration
        iteration: Number of times to repeat the stage
        create_cold_boot_file: If True, create cold boot file (for agent coldboot)
        stage_id: Optional stage identifier

    Returns:
        Stage with service restart steps
    """
    if convergence_services is None:
        convergence_services = [taac_types.Service.AGENT]
    steps = [
        create_service_interruption_step(
            service=service,
            trigger=trigger,
            create_cold_boot_file=create_cold_boot_file,
        ),
        create_service_convergence_step(services=convergence_services, timeout=timeout),
    ]
    if longevity_duration is not None:
        steps.append(create_longevity_step(duration=longevity_duration))
    return Stage(id=stage_id, steps=steps, iteration=iteration)


def create_warmboot_trigger_stage(
    services: list[taac_types.Service] | None = None,
    timeout: int = 600,
    longevity_duration: int | None = None,
    iteration: int = 1,
    stage_id: str | None = None,
) -> Stage:
    """Convenience wrapper for agent warmboot. See create_service_restart_trigger_stage."""
    return create_service_restart_trigger_stage(
        service=taac_types.Service.AGENT,
        convergence_services=services,
        timeout=timeout,
        longevity_duration=longevity_duration,
        iteration=iteration,
        stage_id=stage_id,
    )


def create_coldboot_trigger_stage(
    services: list[taac_types.Service] | None = None,
    timeout: int = 900,
    longevity_duration: int | None = None,
    iteration: int = 1,
    stage_id: str | None = None,
) -> Stage:
    """Convenience wrapper for agent coldboot. See create_service_restart_trigger_stage."""
    return create_service_restart_trigger_stage(
        service=taac_types.Service.AGENT,
        convergence_services=services,
        timeout=timeout,
        longevity_duration=longevity_duration,
        iteration=iteration,
        create_cold_boot_file=True,
        stage_id=stage_id,
    )


def create_bgp_restart_trigger_stage(
    services: list[taac_types.Service] | None = None,
    timeout: int = 600,
    longevity_duration: int | None = None,
    iteration: int = 1,
    stage_id: str | None = None,
) -> Stage:
    """Convenience wrapper for BGP restart. See create_service_restart_trigger_stage."""
    if services is None:
        services = [taac_types.Service.AGENT, taac_types.Service.BGP]
    return create_service_restart_trigger_stage(
        service=taac_types.Service.BGP,
        convergence_services=services,
        timeout=timeout,
        longevity_duration=longevity_duration,
        iteration=iteration,
        stage_id=stage_id,
    )


def create_service_crash_stage(
    service: taac_types.Service,
    convergence_services: list[taac_types.Service] | None = None,
    longevity_duration: int = 180,
    stage_id: str | None = None,
) -> Stage:
    """Convenience wrapper for service crash. See create_service_restart_trigger_stage."""
    return create_service_restart_trigger_stage(
        service=service,
        trigger=taac_types.ServiceInterruptionTrigger.CRASH,
        convergence_services=convergence_services,
        longevity_duration=longevity_duration,
        stage_id=stage_id,
    )


def create_device_reboot_stage(
    trigger: taac_types.SystemRebootTrigger = taac_types.SystemRebootTrigger.FULL_SYSTEM_REBOOT,
    convergence_services: list[taac_types.Service] | None = None,
    timeout: int = 600,
    longevity_duration: int = 300,
    stage_id: str | None = None,
) -> Stage:
    """
    Create a device reboot stage: system reboot + convergence + longevity.

    Args:
        trigger: Reboot trigger type
        convergence_services: Services to wait for convergence (default: [AGENT])
        timeout: Convergence timeout in seconds
        longevity_duration: Duration in seconds for post-reboot longevity soak
        stage_id: Optional stage identifier

    Returns:
        Stage with device reboot steps
    """
    if convergence_services is None:
        convergence_services = [taac_types.Service.AGENT]
    return Stage(
        id=stage_id,
        steps=[
            create_system_reboot_step(trigger=trigger),
            create_service_convergence_step(
                services=convergence_services,
                timeout=timeout,
            ),
            create_longevity_step(duration=longevity_duration),
        ],
    )


def create_speed_flip_stage(
    speed_flip_ports: list[str],
    original_speed: int,
    new_speed: int,
    apply_patcher_method: Any,
) -> Stage:
    """
    Create a stage for speed flip testing.

    This stage verifies original speed, flips to new speed, verifies,
    then flips back to original speed.

    Args:
        speed_flip_ports: List of ports to test
        original_speed: Original speed in Gbps
        new_speed: New speed to flip to in Gbps
        apply_patcher_method: Patcher method to use

    Returns:
        Stage object for speed flip testing
    """
    return Stage(
        steps=[
            create_verify_port_operational_state_step(
                interfaces=speed_flip_ports, operational_state=True
            ),
            create_verify_port_speed_step_v2(
                ports=speed_flip_ports,
                speed_to_verify=original_speed,
            ),
            create_register_speed_flip_patcher_step_v2(
                ports=speed_flip_ports,
                apply_patcher_method=apply_patcher_method,
                register_patcher=True,
                speed_in_gbps=new_speed,
            ),
            create_verify_port_operational_state_step(
                interfaces=speed_flip_ports, operational_state=True
            ),
            create_verify_port_speed_step_v2(
                ports=speed_flip_ports,
                speed_to_verify=new_speed,
            ),
            create_register_speed_flip_patcher_step_v2(
                ports=speed_flip_ports,
                apply_patcher_method=apply_patcher_method,
                register_patcher=False,
            ),
            create_verify_port_operational_state_step(
                interfaces=speed_flip_ports, operational_state=True
            ),
            create_verify_port_speed_step_v2(
                ports=speed_flip_ports,
                speed_to_verify=original_speed,
            ),
        ]
    )


# Long flap/longevity stages can hold dozens of steps; joining every name
# yields ids in the hundreds of characters that then show up verbatim in log
# lines, summary headers, and snapshot checkpoint keys.
_MAX_DERIVED_STAGE_ID_STEPS = 4

# jq variable holding the moment the permanent-disable patcher's agent restart
# finished converging. SERVICE_RESTART_CHECK measures uptime against this so the
# patcher's own restart is expected while a later crash still fails the check.
PATCHER_RESTART_TIME_VAR = "lag_patcher_restart_time"


def _derive_stage_id(steps: list[Step]) -> str:
    """Derive a stage ID by concatenating step names (without ``_STEP`` suffix)."""
    parts = []
    for step in steps:
        name = step.name.name if hasattr(step.name, "name") else str(step.name)
        name = name.removesuffix("_STEP").lower()
        parts.append(name)
    if len(parts) > _MAX_DERIVED_STAGE_ID_STEPS:
        remaining = len(parts) - _MAX_DERIVED_STAGE_ID_STEPS
        parts = parts[:_MAX_DERIVED_STAGE_ID_STEPS] + [f"and_{remaining}_more"]
    return "__".join(parts)


def create_characterization_bracket_stages(
    *,
    playbook_name: str,
    phase: str,
    device_name: str,
    config: CharacterizationConfig,
    span_label: str | None = None,
) -> tuple[list[Stage], list[Stage]]:
    """Build the START and STOP stages for a bgpcpp CPU/RSS characterization span.

    Returns two lists to place around the stages being measured, so the span is
    declared at the playbook level and is visible in one place:

        start_stages, stop_stages = create_characterization_bracket_stages(
            playbook_name="bgp_ebb_attribute_churn_playbook",
            phase=PHASE_WORKLOAD,
            device_name=device_name,
            config=OBSERVE_ONLY,
        )
        stages = [*start_stages, create_attribute_churn_stage(...), *stop_stages]

    Separate stages, rather than steps spliced into the measured stage, for three
    reasons. A measured stage with ``iteration > 1`` would otherwise re-run START
    each pass and collide with its own live session. A ``concurrent`` stage keeps
    its work in ``concurrent_steps``, so prepending to ``steps`` would silently
    measure nothing. And a span often needs to cover several stages, which
    splicing cannot express.

    Both measurements are collected only if enabled in ``config``; disabling both
    returns two empty lists, so a caller can wire the bracket unconditionally and
    let configuration decide.

    Placement determines what the numbers mean, so choose ``phase`` to match:
    PHASE_CONVERGENCE baselines pre-toggle and measures the cost of reaching the
    converged state; PHASE_WORKLOAD and PHASE_SOAK baseline the already-settled
    footprint and measure what the workload adds on top.

    The span, ``span_label`` or ``phase``, scopes both the jq variables the STOP
    steps write and the stage ids, so a playbook can carry more than one bracket.
    Two brackets sharing a span in one playbook is a collision: the second
    overwrites the first's summary and the stage ids clash. Give the second one a
    distinct ``span_label`` and read it back with the matching
    ``characterization_summary_jq_var(kind, span_label)``.

    Args:
        playbook_name: Playbook name, recorded in the session key and log line.
        phase: One of PHASE_CONVERGENCE, PHASE_WORKLOAD, PHASE_SOAK.
        device_name: DUT hostname.
        config: Which brackets to place and how densely to sample.
        span_label: Overrides ``phase`` as the span identity in jq variables and
            stage ids. Only needed when one playbook brackets the same phase more
            than once. Must be jq-safe: letters, digits, and underscores.

    Returns:
        (start_stages, stop_stages), each empty or holding one Stage.
    """
    span = span_label or phase
    start_steps: list[Step] = []
    stop_steps: list[Step] = []

    if config.enable_rss:
        rss_key = characterization_session_key(
            KIND_RSS_DELTA, playbook_name, phase, device_name
        )
        start_steps.append(
            create_rss_start_step(
                device_name=device_name,
                session_key=rss_key,
                interval_seconds=config.rss_interval_seconds,
                baseline_settle_max_seconds=config.rss_baseline_settle_max_seconds,
                on_device=config.rss_on_device,
                keep_ondevice_log=config.keep_ondevice_log,
            )
        )
        stop_steps.append(
            create_rss_stop_step(
                session_key=rss_key,
                summary_jq_var=characterization_summary_jq_var(KIND_RSS_DELTA, span),
            )
        )

    if config.enable_cpu:
        cpu_key = characterization_session_key(
            KIND_CPU_PERCENTILE, playbook_name, phase, device_name
        )
        # CPU START goes after RSS START: the RSS baseline settle poll can hold
        # for up to rss_baseline_settle_max_seconds, and that idle wait must not
        # be inside the CPU sampling window or it drags the percentiles down.
        start_steps.append(
            create_cpu_percentile_start_step(
                device_name=device_name,
                session_key=cpu_key,
                interval_seconds=config.cpu_interval_seconds,
                on_device=config.cpu_on_device,
                compare_with_legacy=config.cpu_on_device_compare,
                keep_ondevice_log=config.keep_ondevice_log,
            )
        )
        # CPU STOP goes before RSS STOP for the mirror-image reason: the RSS stop
        # samples a settled current footprint, and that settle wait belongs
        # outside the CPU window.
        stop_steps.insert(
            0,
            create_cpu_percentile_stop_step(
                session_key=cpu_key,
                summary_jq_var=characterization_summary_jq_var(
                    KIND_CPU_PERCENTILE, span
                ),
            ),
        )

    if not start_steps:
        return ([], [])

    label = f"{span}_characterization"
    return (
        [
            create_steps_stage(
                steps=start_steps,
                stage_id=f"{label}_start",
                description=f"Start bgpcpp CPU/RSS characterization ({span})",
            )
        ],
        [
            create_steps_stage(
                steps=stop_steps,
                stage_id=f"{label}_stop",
                description=f"Stop bgpcpp CPU/RSS characterization ({span})",
            )
        ],
    )


def create_steps_stage(
    steps: list[Step] | None = None,
    iteration: int = 1,
    concurrent: bool | None = None,
    concurrent_steps: list[ConcurrentStep] | None = None,
    description: str | None = None,
    stage_id: str | None = None,
    *,
    terminate_on_step_failure: bool = False,
) -> Stage:
    """
    Generic Stage factory wrapping a caller-supplied list of pre-built Steps.

    Used when steps are produced externally (constants, registry-derived,
    runtime-built). Provides a single canonical construction site that
    satisfies the no-inline-Stage-construction gate.

    Either `steps` (sequential) or `concurrent_steps` (a list of
    ConcurrentStep objects) must be provided, but not both.

    Set ``terminate_on_step_failure`` to stop the stage on a failed step.
    When ``stage_id`` is omitted a human-readable ID is derived
    automatically from the step names (e.g.
    ``"service_interruption__service_convergence"``).
    """
    if steps is None and concurrent_steps is None:
        raise ValueError(
            "create_steps_stage requires either `steps` or `concurrent_steps` to be provided"
        )
    if steps is not None and concurrent_steps is not None:
        raise ValueError(
            "create_steps_stage requires exactly one of `steps` or `concurrent_steps`, not both"
        )
    if stage_id is None and steps:
        stage_id = _derive_stage_id(steps)
    kwargs: dict[str, Any] = {
        "id": stage_id,
        "iteration": iteration,
    }
    if steps is not None:
        kwargs["steps"] = steps
    if concurrent_steps is not None:
        kwargs["concurrent_steps"] = concurrent_steps
    if concurrent is not None:
        kwargs["concurrent"] = concurrent
    if description is not None:
        kwargs["description"] = description
    if terminate_on_step_failure:
        kwargs["terminate_on_step_failure"] = True
    return Stage(**kwargs)


def create_concurrent_steps_stage(
    step_tracks: list[list[Step]],
    *,
    description: str | None = None,
    stage_id: str | None = None,
) -> Stage:
    """Create a concurrent stage from non-empty sequential step tracks."""
    if len(step_tracks) < 2 or any(not track for track in step_tracks):
        raise ValueError(
            "create_concurrent_steps_stage requires at least two non-empty tracks"
        )
    return create_steps_stage(
        concurrent=True,
        concurrent_steps=[ConcurrentStep(steps=track) for track in step_tracks],
        description=description,
        stage_id=stage_id,
    )


def create_longevity_stage(
    duration: int = 60,
    stage_id: str | None = None,
) -> Stage:
    """
    Create a stage with a single longevity step.

    Args:
        duration: Duration in seconds to wait
        stage_id: Optional stage identifier

    Returns:
        Stage with a longevity step
    """
    return Stage(
        id=stage_id,
        steps=[create_longevity_step(duration=duration)],
    )


def create_periodic_service_restart_stage(
    service: Service,
    service_label: str,
    period_s: int = 300,
    iteration_index: int = 0,
    total_iterations: int = 1,
    trigger: ServiceInterruptionTrigger = ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
) -> Stage:
    """Single iteration of a periodic service-restart cycle.

    Each call produces ONE Stage = [service-interruption step, longevity
    step]. The longevity step sleeps `period_s` AFTER the restart so the
    next iteration fires `period_s` later. Use by repeating across N
    iterations to build a periodic restart pattern (e.g. THFT_002..005:
    48 iterations × 300s = 4hr of one restart every 5 min).

    Args:
        service: `taac_types.Service` enum value (e.g. `Service.AGENT`,
            `Service.BGP`, `Service.QSFP_SERVICE`, `Service.FSDB`).
        service_label: Human-readable name used in the stage id + step
            description (e.g. "wedge_agent"). Must be unique per service.
        period_s: Seconds to sleep after the restart before this stage
            ends. Default 300 (5 min). The next restart fires when the
            next stage starts.
        iteration_index: 0-based index of this iteration. Used to make
            stage id unique across a multi-iteration sequence.
        total_iterations: Total iterations in the parent sequence. Used
            in the stage id for human-readable progress.
        trigger: How to interrupt the service. Default
            `SYSTEMCTL_RESTART` (graceful systemctl restart).
    """
    return Stage(
        id=(
            f"restart_{service_label}_iter_{iteration_index + 1}_of_{total_iterations}"
        ),
        steps=[
            create_service_interruption_step(
                service=service,
                trigger=trigger,
                description=(
                    f"systemctl restart {service_label} "
                    f"(iter {iteration_index + 1}/{total_iterations})"
                ),
            ),
            create_longevity_step(duration=period_s),
        ],
    )


def create_port_channel_concurrent_flap_stage(
    interfaces_to_flap: list[str],
    iteration: int = 5,
    cold_boot: bool = False,
    interface_flap_method: taac_types.InterfaceFlapMethod = taac_types.InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
    link_up_wait_s: int = DEFAULT_LINK_UP_WAIT_S,
) -> Stage:
    """
    Create a concurrent stage for port channel link flapping with agent restart.

    This stage runs interface flapping and agent restart concurrently.

    Args:
        interfaces_to_flap: List of interfaces to flap
        iteration: Number of iterations to run
        cold_boot: If True, perform cold boot instead of warm boot

    Returns:
        Stage object for concurrent port channel flapping
    """
    flap_hold_duration = 50 if cold_boot else 15
    return Stage(
        iteration=iteration,
        concurrent=True,
        concurrent_steps=[
            ConcurrentStep(
                steps=[
                    # The restart in the sibling branch takes thrift and SSH away
                    # for part of the window, so some flaps cannot be delivered.
                    # That is the condition under test, not a test failure — the
                    # port-channel state is asserted by the stage that follows.
                    create_interface_flap_step(
                        enable=False,
                        interfaces=interfaces_to_flap,
                        interface_flap_method=interface_flap_method,
                        tolerate_failures=True,
                    ),
                    create_longevity_step(duration=flap_hold_duration),
                    create_interface_flap_step(
                        enable=True,
                        interfaces=interfaces_to_flap,
                        interface_flap_method=interface_flap_method,
                        tolerate_failures=True,
                    ),
                    create_longevity_step(duration=link_up_wait_s),
                ]
            ),
            ConcurrentStep(
                steps=[
                    create_service_interruption_step(
                        service=taac_types.Service.AGENT,
                        trigger=taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
                        create_cold_boot_file=cold_boot,
                    ),
                    create_service_convergence_step(),
                ],
            ),
        ],
    )


def create_port_channel_flap_only_stage(
    interfaces_to_flap: list[str],
    iteration: int = 1,
    interface_flap_method: taac_types.InterfaceFlapMethod = taac_types.InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
    link_up_wait_s: int = DEFAULT_LINK_UP_WAIT_S,
) -> Stage:
    """
    Create a stage for port channel link flapping without agent restart.

    Args:
        interfaces_to_flap: List of interfaces to flap
        iteration: Number of iterations to run

    Returns:
        Stage object for port channel flapping only
    """
    return Stage(
        iteration=iteration,
        steps=[
            create_interface_flap_step(
                enable=False,
                interfaces=interfaces_to_flap,
                interface_flap_method=interface_flap_method,
            ),
            create_longevity_step(duration=15),
            create_interface_flap_step(
                enable=True,
                interfaces=interfaces_to_flap,
                interface_flap_method=interface_flap_method,
            ),
            create_longevity_step(duration=link_up_wait_s),
        ],
    )


def create_port_channel_cross_flap_stage(
    dut_flap_interfaces: list[str],
    remote_flap_interfaces: list[str],
    dut_name: str,
    remote_name: str,
    iterations: int = 1,
    interface_flap_method: taac_types.InterfaceFlapMethod = taac_types.InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
    link_up_wait_s: int = DEFAULT_LINK_UP_WAIT_S,
) -> Stage:
    """
    Create a stage for port channel cross link flapping on both sides.

    Args:
        dut_flap_interfaces: List of interfaces to flap on DUT
        remote_flap_interfaces: List of interfaces to flap on remote device
        dut_name: Name of the DUT device
        remote_name: Name of the remote device
    """
    return Stage(
        iteration=iterations,
        steps=[
            create_interface_flap_step(
                enable=False,
                interfaces=dut_flap_interfaces,
                device_name=dut_name,
                interface_flap_method=interface_flap_method,
            ),
            create_interface_flap_step(
                enable=False,
                interfaces=remote_flap_interfaces,
                device_name=remote_name,
                interface_flap_method=interface_flap_method,
            ),
            create_longevity_step(duration=20),
            create_interface_flap_step(
                enable=True,
                interfaces=dut_flap_interfaces,
                device_name=dut_name,
                interface_flap_method=interface_flap_method,
            ),
            create_longevity_step(duration=link_up_wait_s),
            create_interface_flap_step(
                enable=True,
                interfaces=remote_flap_interfaces,
                device_name=remote_name,
                interface_flap_method=interface_flap_method,
            ),
            create_longevity_step(duration=link_up_wait_s),
        ],
    )


def create_port_channel_concurrent_cross_flap_stage(
    dut_flap_interfaces: list[str],
    remote_flap_interfaces: list[str],
    dut_name: str,
    remote_name: str,
    iterations: int = 1,
    cold_boot: bool = False,
    interface_flap_method: taac_types.InterfaceFlapMethod = taac_types.InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
    link_up_wait_s: int = DEFAULT_LINK_UP_WAIT_S,
) -> Stage:
    """
    Create a stage for port channel concurrent cross link flapping on both sides with agent restart/agent coldboot.

    Args:
        dut_flap_interfaces: List of interfaces to flap on DUT
        remote_flap_interfaces: List of interfaces to flap on remote device
        dut_name: Name of the DUT device
        remote_name: Name of the remote device
        iterations: Number of iterations to run
        cold_boot: If True, perform cold boot instead of warm boot
    """
    return Stage(
        iteration=iterations,
        concurrent=True,
        concurrent_steps=[
            ConcurrentStep(
                steps=[
                    # See create_port_channel_concurrent_flap_stage: the restart
                    # in the sibling branch makes some of these undeliverable.
                    create_interface_flap_step(
                        enable=False,
                        interfaces=dut_flap_interfaces,
                        device_name=dut_name,
                        interface_flap_method=interface_flap_method,
                        tolerate_failures=True,
                    ),
                    create_interface_flap_step(
                        enable=False,
                        interfaces=remote_flap_interfaces,
                        device_name=remote_name,
                        interface_flap_method=interface_flap_method,
                        tolerate_failures=True,
                    ),
                    create_longevity_step(duration=20),
                    create_interface_flap_step(
                        enable=True,
                        interfaces=dut_flap_interfaces,
                        device_name=dut_name,
                        interface_flap_method=interface_flap_method,
                        tolerate_failures=True,
                    ),
                    create_longevity_step(duration=link_up_wait_s),
                    create_interface_flap_step(
                        enable=True,
                        interfaces=remote_flap_interfaces,
                        device_name=remote_name,
                        interface_flap_method=interface_flap_method,
                        tolerate_failures=True,
                    ),
                    create_longevity_step(duration=link_up_wait_s),
                ]
            ),
            ConcurrentStep(
                steps=[
                    create_service_interruption_step(
                        service=taac_types.Service.AGENT,
                        trigger=taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
                        create_cold_boot_file=cold_boot,
                    ),
                    create_service_convergence_step(),
                ],
            ),
        ],
    )


def create_port_channel_permanent_teardown_stage(
    portchannel_health_check: PointInTimeHealthCheck,
    interfaces_to_enable: list[str],
    link_up_wait_s: int = DEFAULT_LINK_UP_WAIT_S,
) -> Stage:
    """
    Create the teardown stage for port channel testing.

    This stage verifies the expected port operational state, enables all interfaces,
    then verifies the port channel is up.

    Args:
        port_channel_name: Name of the port channel to verify
        interfaces_to_enable: List of interfaces to enable

    Returns:
        Stage object for port channel teardown
    """
    return Stage(
        steps=[
            create_verify_port_operational_state_step(
                interfaces=interfaces_to_enable,
                operational_state=False,
            ),
            create_interface_permanent_flap_step(
                register_patcher=False, enable=True, interfaces=interfaces_to_enable
            ),
            create_service_interruption_step(
                service=taac_types.Service.AGENT,
                trigger=taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
            ),
            create_service_convergence_step(),
            # Overwrites the setup-stage timestamp, so the postcheck compares
            # against the most recent intentional restart.
            create_record_jq_timestamp_step(
                PATCHER_RESTART_TIME_VAR,
                description="Record completion of the permanent-teardown patcher restart",
            ),
            create_longevity_step(duration=30),
            create_verify_port_operational_state_step(
                interfaces=interfaces_to_enable,
                operational_state=True,
            ),
            create_validation_step(
                point_in_time_checks=[portchannel_health_check],
                description="Validate port channel health",
            ),
        ]
    )


def create_port_channel_teardown_stage(
    portchannel_health_check: PointInTimeHealthCheck,
    interfaces_to_enable: list[str],
    interface_flap_method: taac_types.InterfaceFlapMethod = taac_types.InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
    link_up_wait_s: int = DEFAULT_LINK_UP_WAIT_S,
) -> Stage:
    """
    Create the teardown stage for port channel testing.

    This stage verifies the expected port operational state, enables all interfaces,
    then verifies the port channel is up.

    Args:
        port_channel_name: Name of the port channel to verify
        interfaces_to_enable: List of interfaces to enable
        expected_port_operational_state: Expected operational state before enabling interfaces

    Returns:
        Stage object for port channel teardown
    """
    return Stage(
        steps=[
            create_verify_port_operational_state_step(
                interfaces=interfaces_to_enable,
                operational_state=False,
            ),
            create_interface_flap_step(
                enable=True,
                interfaces=interfaces_to_enable,
                interface_flap_method=interface_flap_method,
            ),
            create_longevity_step(duration=link_up_wait_s),
            create_verify_port_operational_state_step(
                interfaces=interfaces_to_enable,
                operational_state=True,
            ),
            create_validation_step(
                point_in_time_checks=[portchannel_health_check],
                description="Validate port channel health",
            ),
        ]
    )


def create_port_channel_all_link_flaps_stage(
    port_channel_name: str,
    port_channel_member_ports: list[str],
    interface_flap_method: taac_types.InterfaceFlapMethod = taac_types.InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
    link_up_wait_s: int = DEFAULT_LINK_UP_WAIT_S,
) -> Stage:
    """
    Create a concurrent stage for flapping all port channel links with agent restart.

    Args:
        port_channel_name: Name of the port channel
        port_channel_member_ports: List of all member ports

    Returns:
        Stage object for all link flaps
    """
    return Stage(
        iteration=1,
        concurrent=True,
        concurrent_steps=[
            ConcurrentStep(
                steps=[
                    create_interface_flap_step(
                        enable=False,
                        interfaces=port_channel_member_ports,
                        interface_flap_method=interface_flap_method,
                    ),
                    create_verify_port_operational_state_step(
                        interfaces=[port_channel_name],
                        operational_state=False,
                    ),
                    create_interface_flap_step(
                        enable=True,
                        interfaces=port_channel_member_ports,
                        interface_flap_method=interface_flap_method,
                    ),
                    create_longevity_step(duration=link_up_wait_s),
                    create_verify_port_operational_state_step(
                        interfaces=[port_channel_name],
                        operational_state=True,
                    ),
                ]
            ),
            ConcurrentStep(
                steps=[
                    create_service_interruption_step(
                        service=taac_types.Service.AGENT,
                        trigger=taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
                    ),
                    create_service_convergence_step(),
                ],
            ),
        ],
    )


def create_register_port_channel_patcher_stage(
    port_channel_name: str,
    min_link_percentage: float | None = None,
    register_patchers: bool = True,
) -> Stage:
    """
    Create a stage to register or unregister port channel min link percentage patcher.

    Args:
        port_channel_name: Name of the port channel
        min_link_percentage: Min link percentage (required when registering)
        register_patchers: True to register, False to unregister

    Returns:
        Stage object for patcher registration/unregistration
    """
    return Stage(
        steps=[
            create_register_port_channel_min_link_percentage_patcher_step(
                port_channel_name=port_channel_name,
                min_link_percentage=min_link_percentage,
                register_patchers=register_patchers,
            ),
            create_verify_port_operational_state_step(
                interfaces=[port_channel_name], operational_state=True
            ),
        ]
    )


def create_port_channel_initial_setup_stage_with_permanent_disable(
    portchannel_health_check: PointInTimeHealthCheck,
    interfaces_to_disable: list[str],
    interface_flap_method: taac_types.InterfaceFlapMethod = taac_types.InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
) -> Stage:
    """
    Create the initial setup stage for port channel testing.

    This stage verifies the port channel is up, disables specified interfaces,
    then verifies the expected port operational state.

    Args:
        port_channel_name: Name of the port channel to verify
        interfaces_to_disable: List of interfaces to disable
        expected_port_operational_state: Expected operational state after disabling interfaces

    Returns:
        Stage object for port channel initial setup
    """
    return Stage(
        steps=[
            create_verify_port_operational_state_step(
                interfaces=interfaces_to_disable, operational_state=True
            ),
            create_interface_permanent_flap_step(
                enable=False, interfaces=interfaces_to_disable
            ),
            create_service_interruption_step(
                service=taac_types.Service.AGENT,
                trigger=taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
            ),
            create_service_convergence_step(),
            # Recorded after convergence so the timestamp marks when the agent
            # was back, not when the restart was issued. SERVICE_RESTART_CHECK
            # measures uptime against this to tell the patcher's restart apart
            # from a later crash.
            create_record_jq_timestamp_step(
                PATCHER_RESTART_TIME_VAR,
                description="Record completion of the permanent-disable patcher restart",
            ),
            create_longevity_step(duration=30),
            create_verify_port_operational_state_step(
                interfaces=interfaces_to_disable,
                operational_state=False,
            ),
            create_validation_step(
                point_in_time_checks=[portchannel_health_check],
                description="Validate port channel health",
            ),
        ]
    )


def create_port_channel_initial_setup_stage(
    portchannel_health_check: PointInTimeHealthCheck,
    interfaces_to_disable: list[str],
    interface_flap_method: taac_types.InterfaceFlapMethod = taac_types.InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
) -> Stage:
    """
    Create the initial setup stage for port channel testing.

    This stage verifies the port channel is up, disables specified interfaces,
    then verifies the expected port operational state.

    Args:
        port_channel_name: Name of the port channel to verify
        interfaces_to_disable: List of interfaces to disable
        expected_port_operational_state: Expected operational state after disabling interfaces

    Returns:
        Stage object for port channel initial setup
    """
    return Stage(
        steps=[
            create_verify_port_operational_state_step(
                interfaces=interfaces_to_disable, operational_state=True
            ),
            create_interface_flap_step(
                enable=False,
                interfaces=interfaces_to_disable,
                interface_flap_method=interface_flap_method,
            ),
            create_verify_port_operational_state_step(
                interfaces=interfaces_to_disable,
                operational_state=False,
            ),
            create_validation_step(
                point_in_time_checks=[portchannel_health_check],
                description="Validate port channel health",
            ),
        ]
    )


def create_revert_route_storm_stage(
    device_name: str,
    interface: str,
    device_group_regex: str = ".*",
) -> Stage:
    """
    Create a stage that reverts route storm attributes to defaults.

    Wraps create_revert_route_storm_attributes_step in a Stage for convenience.

    Args:
        device_name: Name of the device
        interface: IXIA interface to revert attributes on
        device_group_regex: Regex to filter IXIA device groups by name (default: ".*")

    Returns:
        Stage with revert route storm attributes step
    """
    return Stage(
        steps=[
            create_revert_route_storm_attributes_step(
                device_name=device_name,
                interface=interface,
                device_group_regex=device_group_regex,
            )
        ],
        description="Revert route storm attributes to defaults",
    )


def create_route_storm_stage(
    device_name: str,
    interface: str,
    prefix_pool_regex: str,
    prefix_start_index: int,
    prefix_end_index: int | None = None,
    as_path_pool: list[str] | None = None,
    community_combinations: list[list[str]] | None = None,
    extended_community_combinations: list[list[str]] | None = None,
    as_path_length: int = 255,
    num_communities: int = 32,
    num_extended_communities: int = 16,
    device_group_regex: str = ".*",
    advertise_time: int = 60,
    withdraw_time: int = 60,
    test_duration_seconds: int = 3600,
) -> Stage:
    """
    Create a stage that stress-tests BGP with route storms using real attribute values.

    Configures BGP attributes (AS path pool, community pool, extended community pool)
    on IXIA using the ValueList pool APIs, then runs advertise->wait->withdraw->wait
    cycles for the specified duration.

    Supports two modes:
    - Explicit: pass as_path_pool, community_combinations, extended_community_combinations
      directly for full control over the attribute values.
    - Auto-generate: omit the explicit lists and pass as_path_length, num_communities,
      num_extended_communities to auto-generate sensible values using the attribute
      pool generator helpers.
    """
    from taac.routing.ebb.arista_bgp_plus_plus_performance_scaling_tests.attribute_pool_generator import (
        generate_as_path_pool,
        generate_community_combinations_for_prefixes,
        generate_community_pool,
        generate_extended_community_combinations_for_prefixes,
        generate_extended_community_pool,
    )

    prefix_count = (prefix_end_index or 1000) - prefix_start_index
    resolved_as_path_pool = as_path_pool or generate_as_path_pool(
        count=10, as_path_length=as_path_length
    )
    resolved_community_combinations = community_combinations
    if resolved_community_combinations is None:
        pool = generate_community_pool(count=num_communities)
        resolved_community_combinations = generate_community_combinations_for_prefixes(
            community_pool=pool,
            prefix_count=prefix_count,
            communities_per_prefix=num_communities,
        )
    resolved_ext_community_combinations = extended_community_combinations
    if resolved_ext_community_combinations is None:
        ext_pool = generate_extended_community_pool(count=num_extended_communities)
        resolved_ext_community_combinations = (
            generate_extended_community_combinations_for_prefixes(
                extended_community_pool=ext_pool,
                prefix_count=prefix_count,
                extended_communities_per_prefix=num_extended_communities,
            )
        )

    steps: list[Step] = []
    steps.append(
        create_configure_as_path_pool_step(
            device_name=device_name,
            interface=interface,
            as_path_pool=resolved_as_path_pool,
            device_group_regex=device_group_regex,
        )
    )
    steps.append(
        create_configure_community_pool_step(
            device_name=device_name,
            interface=interface,
            community_combinations=resolved_community_combinations,
            device_group_regex=device_group_regex,
        )
    )
    steps.append(
        create_configure_extended_community_pool_step(
            device_name=device_name,
            interface=interface,
            extended_community_combinations=resolved_ext_community_combinations,
            device_group_regex=device_group_regex,
        )
    )
    iterations = test_duration_seconds // (advertise_time + withdraw_time)
    for _ in range(iterations):
        steps.append(
            create_advertise_withdraw_prefixes_step(
                device_name,
                True,
                prefix_pool_regex,
                prefix_start_index,
                prefix_end_index,
            )
        )
        steps.append(
            create_longevity_step(
                duration=advertise_time,
                description=f"Sleep for advertise phase. {advertise_time} seconds",
            )
        )
        steps.append(
            create_advertise_withdraw_prefixes_step(
                device_name,
                False,
                prefix_pool_regex,
                prefix_start_index,
                prefix_end_index,
            )
        )
        steps.append(
            create_longevity_step(
                duration=withdraw_time,
                description=f"Sleep for withdraw phase. {withdraw_time} seconds",
            )
        )

    return Stage(steps=steps)


# =============================================================================
# LONGEVITY CHURN STAGE
# =============================================================================
# In-stage churn for the BGP longevity soak. Replaces the old playbook-level
# `periodic_tasks` churn model so churn ends WITH the stage (before post-checks)
# instead of running until teardown and racing the post-soak consistency checks.
_LONGEVITY_CHURN_INTERVAL_SECONDS = 60
_LONGEVITY_QUIESCE_SECONDS = 300
_LONGEVITY_CHURN_PREFIX_REGEX = ".*IBGP.*PLANE_4.*"
_LONGEVITY_CHURN_COMMUNITY_COUNT = 5


def create_longevity_churn_stage(
    test_duration_seconds: int,
    *,
    churn_interval_seconds: int = _LONGEVITY_CHURN_INTERVAL_SECONDS,
    quiesce_seconds: int = _LONGEVITY_QUIESCE_SECONDS,
    community_prefix_regex: str = _LONGEVITY_CHURN_PREFIX_REGEX,
    community_count: int = _LONGEVITY_CHURN_COMMUNITY_COUNT,
) -> Stage:
    """Create wall-clock churn followed by quiescence and postchecks."""
    return create_steps_stage(
        steps=[
            create_longevity_community_churn_step(
                LongevityCommunityChurn.create(
                    duration_seconds=test_duration_seconds,
                    cadence_seconds=churn_interval_seconds,
                    prefix_pool_regex=community_prefix_regex,
                    community_count=community_count,
                )
            ),
            create_longevity_step(
                duration=quiesce_seconds,
                description=(
                    f"Quiesce {quiesce_seconds}s after churn before postchecks"
                ),
            ),
        ]
    )


# =============================================================================
# MP3N PREFIX PROFILING STAGES (migrated from ai_bb/dsf/mp3n_playbook_stages.py)
# =============================================================================
@dataclass
class StageConfig:
    """Configuration for stage creation."""

    distribution_type: str
    prefix_length: int
    device_name: str
    uplink_interface: str


def create_enable_and_configure_stage(
    stage_id_prefix: str,
    distribution_type: str,
    prefix_length: int,
    device_name: str,
    uplink_interface: str,
    prefix_count: int,
    network_group_regex: str,
    fixed_prefix: str | None = None,
    random_mask: str | None = None,
    seed: int | None = None,
    random_mask_count: int | None = None,
    network_group_multiplier: int | None = None,
    starting_prefix: str | None = None,
    prefix_step: str | None = None,
) -> Stage:
    """Stage 1: Disable the other device groups, enable the target, then
    reconfigure its advertised prefixes (count + multiplier + prefix length /
    random mask).

    NetworkGroup.Multiplier cannot be changed while the network group is
    started, so update_prefix_counts_by_port stops the target device group,
    applies the new multiplier, and restarts it internally (only when the
    multiplier actually changes). Prefix count, prefix length and random mask
    are applied on the fly.

    Traffic is regenerated against the new routes separately by
    create_regenerate_traffic_stage, run after route install.
    """
    steps: list[taac_types.Step] = []

    for other_type in ["contiguous", "hybrid", "non_contiguous"]:
        if other_type != distribution_type:
            steps.append(create_toggle_device_group_step(other_type, enable=False))

    steps.append(
        create_toggle_device_group_step(
            distribution_type,
            enable=True,
            require_match=True,
            expected_match_count=1,
        )
    )

    steps.append(
        create_update_prefix_count_step(
            device_name=device_name,
            interface=uplink_interface,
            prefix_count=prefix_count,
            distribution_type=distribution_type,
            network_group_multiplier=network_group_multiplier,
        )
    )

    if (
        fixed_prefix
        and random_mask
        and seed is not None
        and random_mask_count is not None
    ):
        steps.append(
            create_configure_random_mask_step(
                network_group_regex=network_group_regex,
                fixed_prefix=fixed_prefix,
                random_mask=random_mask,
                seed=seed,
                count=random_mask_count,
                distribution_type=distribution_type,
                prefix_length=prefix_length,
            )
        )
    else:
        steps.append(
            create_configure_prefix_length_step(
                network_group_regex=network_group_regex,
                prefix_length=prefix_length,
                distribution_type=distribution_type,
                starting_ip=starting_prefix,
                increment_ip=prefix_step,
            )
        )

    return create_steps_stage(
        stage_id=f"{stage_id_prefix}_{distribution_type}_{prefix_length}",
        steps=steps,
    )


def create_start_traffic_stage(
    stage_id_prefix: str,
    distribution_type: str,
    prefix_length: int,
) -> Stage:
    """Stage 2: Start traffic."""
    return create_steps_stage(
        stage_id=f"{stage_id_prefix}_{distribution_type}_{prefix_length}",
        steps=[create_start_traffic_step()],
    )


def create_regenerate_traffic_stage(
    stage_id_prefix: str,
    distribution_type: str,
    prefix_length: int,
) -> Stage:
    """Stage 2: Regenerate traffic items so destinations re-resolve to the
    current routes.

    Runs after the routes/prefixes have been reconfigured and installed, so
    the traffic item is rebuilt against the new destinations before the
    measurement window. Uses a dedicated regenerate step rather than
    start_traffic(regenerate_traffic_items=True) because the per-step pre-hook
    starts traffic before every step body, which makes start_traffic
    early-return and skip its regenerate flag.
    """
    return create_steps_stage(
        stage_id=f"{stage_id_prefix}_{distribution_type}_{prefix_length}",
        steps=[create_regenerate_traffic_step()],
    )


def create_mp3n_warmboot_trigger_stage(
    distribution_type: str,
    prefix_length: int,
    timeout: int = 600,
) -> Stage:
    """Stage 4: Warmboot trigger (agent restart). MP3N variant."""
    return create_steps_stage(
        stage_id=f"warmboot_{distribution_type}_{prefix_length}",
        steps=[
            create_service_interruption_step(
                service=Service.AGENT,
                trigger=ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
            ),
            create_service_convergence_step(
                services=[Service.AGENT, Service.BGP],
                timeout=timeout,
            ),
        ],
    )


def create_mp3n_bgp_restart_trigger_stage(
    distribution_type: str,
    prefix_length: int,
    timeout: int = 600,
) -> Stage:
    """Stage 4: BGP restart trigger (bgpd restart). MP3N variant."""
    return create_steps_stage(
        stage_id=f"bgp_restart_{distribution_type}_{prefix_length}",
        steps=[
            create_service_interruption_step(
                service=Service.BGP,
                trigger=ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
            ),
            create_service_convergence_step(
                services=[Service.BGP],
                timeout=timeout,
            ),
        ],
    )


def create_mp3n_coldboot_trigger_stage(
    distribution_type: str,
    prefix_length: int,
    timeout: int = 900,
) -> Stage:
    """Stage 4: Coldboot trigger (full device reboot). MP3N variant."""
    return create_steps_stage(
        stage_id=f"coldboot_{distribution_type}_{prefix_length}",
        steps=[
            create_service_interruption_step(
                service=Service.AGENT,
                trigger=ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
                create_cold_boot_file=True,
            ),
            create_service_convergence_step(
                services=[Service.AGENT, Service.BGP],
                timeout=timeout,
            ),
        ],
    )


def create_wait_convergence_stage(
    stage_id_prefix: str,
    distribution_type: str,
    prefix_length: int,
    duration: int = 120,
) -> Stage:
    """Stage 5: Wait for convergence (routes to re-establish)."""
    return create_steps_stage(
        stage_id=f"{stage_id_prefix}_{distribution_type}_{prefix_length}",
        steps=[create_longevity_step(duration)],
    )


def create_toggle_and_analyze_stage(
    network_group_regex: str,
    iterations: int = 5,
    time_threshold: int = 35,
    wait_time_seconds: int = 60,
    expected_route_count: int | None = None,
    observation_timeout_seconds: int = 15,
    observation_poll_interval_seconds: float = 1,
    stage_id: str | None = None,
) -> Stage:
    """Toggle BGP prefixes and analyze route convergence timing."""
    return create_steps_stage(
        stage_id=stage_id or "toggle_and_analyze",
        steps=[
            create_route_convergence_health_check_step(
                network_group_regex=network_group_regex,
                iterations=iterations,
                time_threshold=time_threshold,
                wait_time_seconds=wait_time_seconds,
                expected_route_count=expected_route_count,
                observation_timeout_seconds=observation_timeout_seconds,
                observation_poll_interval_seconds=observation_poll_interval_seconds,
            ),
        ],
    )


def create_stop_traffic_stage(
    stage_id_prefix: str,
    distribution_type: str,
    prefix_length: int,
) -> Stage:
    """Final stage: Stop traffic."""
    return create_steps_stage(
        stage_id=f"{stage_id_prefix}_{distribution_type}_{prefix_length}",
        steps=[create_stop_traffic_step()],
    )


def create_clear_stats_stage(
    stage_id_prefix: str,
    distribution_type: str,
    prefix_length: int,
) -> Stage:
    """Stage to clear traffic stats."""
    return create_steps_stage(
        stage_id=f"{stage_id_prefix}_{distribution_type}_{prefix_length}",
        steps=[create_clear_traffic_stats_step()],
    )


def create_packet_loss_validation_stage(
    stage_id_prefix: str,
    distribution_type: str,
    prefix_length: int,
    traffic_item_names: list[str],
    description: str = "Validate zero packet loss",
) -> Stage:
    """Validate zero packet loss for specified traffic items."""
    return create_steps_stage(
        stage_id=f"{stage_id_prefix}_{distribution_type}_{prefix_length}",
        steps=[
            create_validation_step(
                point_in_time_checks=[
                    create_ixia_packet_loss_check(
                        thresholds=[
                            hc_types.PacketLossThreshold(
                                names=traffic_item_names,
                                str_value="0.3",
                                expect_packet_loss=False,
                                metric=hc_types.PacketLossMetric.DURATION,
                            ),
                        ],
                    ),
                ],
                description=description,
            ),
        ],
    )


def create_fpf_stress_concurrent_stage(
    gtsws: list[str],
    hosts: list[str],
    trigger_stsws: list[str],
    baseline_delay_sec: int = 120,
    collection_duration_sec: int = 720,
    poll_interval_sec: int = 5,
    subnet_prefix: str = "5000:dd::/32",
    prefix_count: int = 20000,
    community_list: str = "stsw",
    lanes: list[int] | None = None,
) -> Stage:
    """FPF stress stage: concurrent collector + (baseline delay → injection) tracks.

    Track 1 polls FSDB ribMap / HRT bulk / BGP RIB for `collection_duration_sec`.
    Track 2 sleeps `baseline_delay_sec` then injects `prefix_count` prefixes on
    `trigger_stsws`. Stage completes when the slowest track (collector) finishes.
    """
    from taac.steps.step_definitions import (
        create_fpf_bgp_prefix_injection_step,
        create_fpf_continuous_collector_step,
        create_longevity_step,
    )

    resolved_lanes = lanes if lanes is not None else [0, 1]
    return Stage(
        concurrent=True,
        concurrent_steps=[
            ConcurrentStep(
                steps=[
                    create_fpf_continuous_collector_step(
                        gtsws=gtsws,
                        hosts=hosts,
                        subnet_prefix=subnet_prefix,
                        poll_interval_sec=poll_interval_sec,
                        collection_duration_sec=collection_duration_sec,
                        lanes=resolved_lanes,
                        fsdb_expected=prefix_count,
                        bgp_expected=prefix_count,
                        trigger_delay_sec=baseline_delay_sec,
                    ),
                ],
            ),
            ConcurrentStep(
                steps=[
                    create_longevity_step(
                        duration=baseline_delay_sec,
                        description="Baseline collection delay before prefix injection",
                    ),
                    create_fpf_bgp_prefix_injection_step(
                        devices=trigger_stsws,
                        count=prefix_count,
                        community_list=community_list,
                        description=f"Inject {prefix_count} BGP prefixes on {', '.join(trigger_stsws)}",
                    ),
                ],
            ),
        ],
    )


def create_fpf_hardening_concurrent_stage(
    gtsws: list[str],
    hosts: list[str],
    trigger_stsws: list[str],
    disruption_steps: list[Step],
    pre_disruption_delay_sec: int,
    disruption_duration_sec: int,
    recovery_wait_sec: int = 300,
    baseline_delay_sec: int = 120,
    poll_interval_sec: int = 5,
    subnet_prefix: str = "5000:dd::/32",
    prefix_count: int = 70000,
    community_list: str = "stsw",
    lanes: list[int] | None = None,
    concurrent_disruption_steps: list[Step] | None = None,
) -> Stage:
    """FPF hardening stage: 3-track (or 4-track) concurrent execution.

    Track 1 (collector): Polls FSDB ribMap / HRT bulk / BGP RIB for the full
        duration covering injection, stabilization, disruption, and recovery.
    Track 2 (injection): Baseline delay then prefix injection.
    Track 3 (disruption): Waits for injection + stabilization, then runs
        the test-case-specific disruption steps.
    Track 4 (optional): If `concurrent_disruption_steps` is provided, runs
        a second set of disruption steps in parallel with Track 3 (used for
        combined stress + trigger tests like TC33).

    The collector duration auto-sizes to cover the full lifecycle:
        collection_duration = pre_disruption_delay + disruption_duration + recovery_wait
    """
    from taac.steps.step_definitions import (
        create_fpf_bgp_prefix_injection_step,
        create_fpf_continuous_collector_step,
        create_longevity_step,
    )

    resolved_lanes = lanes if lanes is not None else [0, 1]

    collection_duration_sec = (
        pre_disruption_delay_sec + disruption_duration_sec + recovery_wait_sec
    )
    if collection_duration_sec < pre_disruption_delay_sec:
        raise ValueError(
            f"collection_duration_sec ({collection_duration_sec}) must be >= "
            f"pre_disruption_delay_sec ({pre_disruption_delay_sec})"
        )

    concurrent_steps = [
        # Track 1: continuous collector
        ConcurrentStep(
            steps=[
                create_fpf_continuous_collector_step(
                    gtsws=gtsws,
                    hosts=hosts,
                    subnet_prefix=subnet_prefix,
                    poll_interval_sec=poll_interval_sec,
                    collection_duration_sec=collection_duration_sec,
                    lanes=resolved_lanes,
                    fsdb_expected=prefix_count,
                    bgp_expected=prefix_count,
                    trigger_delay_sec=baseline_delay_sec,
                ),
            ],
        ),
        # Track 2: baseline delay then prefix injection
        ConcurrentStep(
            steps=[
                create_longevity_step(
                    duration=baseline_delay_sec,
                    description="Baseline collection delay before prefix injection",
                ),
                create_fpf_bgp_prefix_injection_step(
                    devices=trigger_stsws,
                    count=prefix_count,
                    community_list=community_list,
                    description=(
                        f"Inject {prefix_count} BGP prefixes on "
                        f"{', '.join(trigger_stsws)}"
                    ),
                ),
            ],
        ),
        # Track 3: wait for stable state, then execute disruption
        ConcurrentStep(
            steps=[
                create_longevity_step(
                    duration=pre_disruption_delay_sec,
                    description=(
                        "Wait for prefix injection + stabilization before "
                        "disruptive event"
                    ),
                ),
                *disruption_steps,
            ],
        ),
    ]

    if concurrent_disruption_steps:
        concurrent_steps.append(
            ConcurrentStep(
                steps=[
                    create_longevity_step(
                        duration=pre_disruption_delay_sec,
                        description=(
                            "Wait for stable state before concurrent disruption track"
                        ),
                    ),
                    *concurrent_disruption_steps,
                ],
            ),
        )

    return Stage(concurrent=True, concurrent_steps=concurrent_steps)


def create_be_qos_stage(stage_id: str, steps: list[Step]) -> Stage:
    """Build a stage for the backend (DSF/RTSW) QoS scheduling suite.

    The BE QoS playbooks are step-sequence driven: each stage is just an
    ordered list of IXIA/longevity steps under a stable `stage_id`, which the
    suite's snapshot checks reference as
    `stage.<stage_id>.step.<step_id>.start/.end`. Construction lives here so
    `internal/test_configs/be_qos_scheduling_test_config.py` stays free of
    inline `Stage()` calls.

    Args:
        stage_id: Stable stage id used to build checkpoint references.
        steps: Ordered steps to run in this stage.
    """
    return Stage(id=stage_id, steps=steps)
