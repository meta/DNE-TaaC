# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.
# pyre-unsafe
"""BGP++-on-EBB playbook factories (one factory = one test case).

New factories use ``Playbook.name = bgp_ebb_<case>_playbook`` and
``get_{playbook_name}``. Catalog-facing wrappers for established
scale-characteristic Playbook names preserve their runtime identities.

The ordered ``__all__`` keeps the original CI/CD exports stable and appends
durable characteristic factories.
"""

import dataclasses
import typing as t

from taac.abstractions.churn.attribute import (
    AttributeChurn,
    AttributePoolIdentity,
    AttributeTargetSelector,
    BaselineExpectation,
    BlockGeometryExpectation,
    DEFAULT_ATTRIBUTE_CHURN_CANCELLATION_GRACE_SECONDS,
    DEFAULT_ATTRIBUTE_CHURN_CLEANUP_TIMEOUT_SECONDS,
    DEFAULT_ATTRIBUTE_CHURN_DURATION_SECONDS,
    DEFAULT_ATTRIBUTE_CHURN_GEOMETRY_TIMEOUT_SECONDS,
    DEFAULT_ATTRIBUTE_CHURN_IXIA_RESTORE_TIMEOUT_SECONDS,
    DEFAULT_ATTRIBUTE_CHURN_RESTORE_TIMEOUT_SECONDS,
    DEFAULT_ATTRIBUTE_CHURN_SNAPSHOT_TIMEOUT_SECONDS,
    DEFAULT_ATTRIBUTE_CHURN_WORK_RESERVE_SECONDS,
)
from taac.abstractions.churn.playbook import (
    attribute_churn_spec,
    igp_churn_spec,
    longevity_churn_spec,
    multipath_churn_spec,
    route_churn_spec,
    session_churn_spec,
)
from taac.abstractions.churn.policies import (
    ExecutionPolicy,
    PreparationPolicy,
    RecoveryPolicy,
)
from taac.abstractions.churn.route import (
    DEFAULT_ROUTE_STORM_MAX_ROUTE_ROWS,
    EBB_IBGP_ROUTE_OSCILLATION_SCENARIO_ID,
    route_storm_selected_peer_rows,
    route_storm_shard_peer_counts,
    RouteChurn,
    RouteStorm,
    RouteStormAttributeShape,
    RouteStormCyclePolicy,
    RouteStormGeometry,
    RouteStormHeavySetup,
    RouteStormObservationPolicy,
    RouteStormTargetSelector,
)
from taac.abstractions.churn.selectors import UniformRowSelection
from taac.abstractions.churn.session import SessionChurn
from taac.abstractions.churn.specs import (
    AttributeFamily,
    AttributePhase,
    ChurnScenario,
    ChurnWorkload,
)
from taac.abstractions.churn.workloads import IgpMetricChurn
from taac.constants import (
    BgpPlusPlusProfile,
    DEFAULT_OPENR_START_IPV4S,
    DEFAULT_OPENR_START_IPV6S,
    Gigabyte,
    OpenRRouteAction,
)
from taac.health_checks.healthcheck_definitions import (
    create_bgp_session_snapshot_check,
    create_rss_delta_observe_check,
)
from taac.playbooks.playbook_definitions import (
    build_case2_playbook,
    build_case6_playbook,
    create_performance_scaling_egress_peer_sweep_playbook,
    create_transient_memory_ingress_peer_scale_playbook,
    get_bgp_ebb_bounded_ecmp_sc9_playbook,
    PerIterationSetupStepsFactory,
)
from taac.playbooks.routing.dice_churn import (
    create_dice_unified_churn_playbook,
)
from taac.stages.stage_definitions import (
    create_bgp_ebb_attribute_churn_stage,
    create_bgp_ebb_route_storm_stage,
    create_bgp_nhg_random_storm_stage,
    create_bgp_restart_test_stage,
    create_characterization_bracket_stages,
    create_cold_start_test_stage,
    create_ebb14_fy27_phase_step,
    create_fauu_drain_undrain_stage,
    create_longevity_churn_stage,
    create_multipath_group_oscillation_cleanup_steps,
    create_multipath_group_oscillation_stage,
    create_plane_drain_undrain_stage,
    create_route_churn_stage,
    create_route_oscillations_stage,
    create_route_registry_runtime_update_stage,
    create_session_churn_stage,
    create_steps_stage,
    create_validated_bgp_igp_instability_unresolvable_pnhs_stage,
    generate_tornado_plane_definitions,
)
from taac.steps.step_definitions import (
    create_bgp_instability_setup_steps,
    create_bgp_restart_setup_steps,
    create_custom_step,
    create_daemon_identity_step,
    create_fibagent_bgp_ready_step,
    create_igp_metric_churn_step,
    create_longevity_step,
    create_openr_route_action_step,
    create_policy_evaluation_point_steps,
    create_policy_evaluation_sweep_control_step,
    create_record_jq_timestamp_step,
    create_route_registry_cleanup_step,
    create_route_registry_prefix_list_setup_steps,
    create_validation_step,
)
from taac.task_definitions import (
    create_nexthop_group_poll_periodic_task,
)
from taac.testconfigs.routing.util.bgp_ebb_check_profiles import (
    CharacterizationGates,
    CheckProfile,
    CpuCharacterizationConfig,
    get_profile_checks,
    NO_CHARACTERIZATION_GATES,
    ProfileContext,
    RssDeltaConfig,
    RUNTIME_UPDATE_EXACT_PEER_GROUP_NAMES,
)
from taac.testconfigs.routing.util.bgp_ebb_health_checks import (
    allow_expected_recovered_resource_logs,
    BgpMonScope,
    DEFAULT_PRECHECK_CONVERGENCE_BUDGET,
    PrecheckConvergenceBudget,
)
from taac.testconfigs.routing.util.bgp_ebb_periodic_tasks import (
    create_standard_periodic_tasks,
)
from taac.utils.characterization import (
    characterization_summary_jq_var,
    CharacterizationConfig,
    DISABLED,
    KIND_CPU_PERCENTILE,
    KIND_RSS_DELTA,
    PHASE_CONVERGENCE,
    PHASE_SOAK,
    PHASE_WORKLOAD,
)
from taac.utils.gate_catalog import (
    SC4_MAX_PEAK_MEMORY_MB,
    SC4_TRANSIENT_MEMORY_CEILING_MB,
)
from taac.utils.hardware_capacity_utils import (
    get_postcheck_thresholds,
    get_precheck_thresholds,
    HardwareCapacityThresholds,
)
from taac.test_as_a_config.types import (
    PeriodicTask,
    Playbook,
    PointInTimeHealthCheck,
    SnapshotHealthCheck,
    Stage,
    Step,
    ValidationStage,
)


if t.TYPE_CHECKING:
    from taac.abstractions.topologies.ebb_full_scale import (
        EbbScaleProfile,
    )

__all__ = [
    "get_bgp_ebb_daemon_restart_playbook",
    "get_bgp_ebb_cold_start_playbook",
    "get_bgp_ebb_ebgp_session_oscillation_playbook",
    "get_bgp_ebb_ibgp_plane_session_oscillation_playbook",
    "get_bgp_ebb_ebgp_route_oscillation_playbook",
    "get_bgp_ebb_ibgp_route_oscillation_playbook",
    "get_bgp_ebb_igp_pnh_metric_oscillation_playbook",
    "get_bgp_ebb_igp_unresolvable_pnh_playbook",
    "get_bgp_ebb_multipath_group_oscillation_playbook",
    "get_bgp_ebb_attribute_churn_playbook",
    "get_bgp_ebb_route_storm_playbook",
    "get_bgp_ebb_route_registry_runtime_update_playbook",
    "get_bgp_ebb_fauu_drain_undrain_playbook",
    "get_bgp_ebb_plane_drain_undrain_playbook",
    "get_bgp_ebb_longevity_playbook",
    "get_bgp_ebb_queue_memory_monitoring_playbook",
    "get_bgp_ebb_nexthop_group_count_threshold_playbook",
    "get_bgp_ebb_update_packing_playbook",
    "get_bgp_ebb_constant_attribute_storage_playbook",
    "get_bgp_ebb_bounded_ecmp_sets_playbook",
    "get_bgp_ebb_related_peer_compute_playbook",
    "get_bgp_ebb_transient_memory_route_scale_playbook",
    "get_bgp_ebb_transient_memory_peer_scale_playbook",
    "get_bgp_ebb_churn_processing_playbook",
    "get_bgp_ebb_bounded_ecmp_sc9_playbook",
    "get_bgp_ebb_separable_policy_evaluation_playbook",
]


def _characterized(
    stages: t.List[Stage],
    *,
    playbook_name: str,
    phase: str,
    device_name: str,
    config: CharacterizationConfig,
) -> t.List[Stage]:
    """Wrap the measured stages in a bgpcpp CPU/RSS characterization bracket.

    Thin adapter over create_characterization_bracket_stages so each playbook
    spends one call, not a start/stop dance. Returns ``stages`` unchanged when
    the config disables both measurements.

    The bracket encloses ALL the stages passed in, so the caller decides the
    span by choosing what to hand over: pass only the workload stage to exclude
    setup and teardown from the measurement.

    Pair every call with _characterization_profile_configs() on the SAME phase:
    this places the producer, that builds the matching consumer.
    """
    start_stages, stop_stages = create_characterization_bracket_stages(
        playbook_name=playbook_name,
        phase=phase,
        device_name=device_name,
        config=config,
    )
    return [*start_stages, *stages, *stop_stages]


def _characterization_profile_configs(
    phase: str,
    config: CharacterizationConfig,
    gates: CharacterizationGates = NO_CHARACTERIZATION_GATES,
) -> tuple[t.Optional[CpuCharacterizationConfig], t.Optional[RssDeltaConfig]]:
    """Build the postcheck configs that read what a bracket on ``phase`` wrote.

    The bracket's STOP steps stash their summaries into jq variables named from
    (kind, span); these postcheck configs must name the same variables or the
    checks read nothing and report an empty measurement. Both sides derive the
    names from characterization_summary_jq_var() rather than repeating a literal,
    so the only way to desync them is to pass a different ``phase`` here than to
    _characterized() on the same playbook.

    Args:
        phase: The phase passed to _characterized() for this playbook.
        config: The same CharacterizationConfig passed to _characterized(); a
            disabled measurement yields None so no postcheck is added for it.
        gates: Optional blocking criteria for the collected summary. Empty
            criteria preserve observe-only reporting.

    Returns:
        (cpu_characterization, rss_delta), each None when that measurement is
        disabled. Feed straight into the matching ProfileContext fields.
    """
    if gates.cpu_thresholds_pct and not config.enable_cpu:
        raise ValueError("CPU characterization gates require CPU collection")
    if gates.rss_max_growth_pct is not None and not config.enable_rss:
        raise ValueError("RSS characterization gate requires RSS collection")

    cpu = (
        CpuCharacterizationConfig(
            summary_jq_var=characterization_summary_jq_var(KIND_CPU_PERCENTILE, phase),
            gate_thresholds_pct=gates.cpu_thresholds_pct,
        )
        if config.enable_cpu
        else None
    )
    rss = (
        RssDeltaConfig(
            summary_jq_var=characterization_summary_jq_var(KIND_RSS_DELTA, phase),
            max_growth_pct=gates.rss_max_growth_pct,
        )
        if config.enable_rss
        else None
    )
    return (cpu, rss)


def _all_parent_prefixes_to_ignore(
    parent_prefixes_to_ignore: t.Iterable[str] | None,
    bgp_mon: BgpMonScope,
) -> list[str]:
    """Combine explicit exclusions with the bound BGP-MON prefix once."""
    return list(
        dict.fromkeys(
            [
                *(parent_prefixes_to_ignore or ()),
                *(bgp_mon.ignore_prefixes() or ()),
            ]
        )
    )


def _optional_pnh_route_starts(
    starts: t.Optional[t.Sequence[str]],
) -> t.Optional[tuple[str, ...]]:
    return tuple(starts) if starts is not None else None


# The playbook setup restarts BGP++ after test_case_start_time, so every check
# in the matrix must accept both daemons, not only those restarted so far.
_RESTART_MATRIX_EXPECTED_RESTARTS: tuple[str, ...] = ("Bgpcpp", "FibAgentBgp")
_RESTART_MATRIX_MAX_RSS_GROWTH_PCT = 10.0
# NHG and hardware-table counters are observed around every restart but not
# gated yet: lab runs first show whether they return within this delta and
# how long that takes.
_RESTART_MATRIX_MAX_RESOURCE_DELTA = 2
_RESTART_MATRIX_RESOURCE_OBSERVE_SECONDS = 180.0
# A FibAgentBgp alive through a BGP++ reconvergence is read only once the
# counters are back: 5-10 minutes after the restart at FY27 scale.
_RESTART_MATRIX_RSS_AFTER_RESOURCE_RECOVERY: tuple[str, ...] = ("FibAgentBgp",)
_RESTART_MATRIX_RESOURCE_RECOVERY_SECONDS = 900.0


@dataclasses.dataclass(frozen=True)
class _RestartScenario:
    """One CICD-EBB-01 restart-matrix stage.

    ``stage_id`` is fixed because the stage's snapshot checks close at
    ``stage.<id>.end``. Each daemon in ``daemons`` is restarted in order. With
    ``recover_between`` the next restart starts only after the previous daemon
    has recovered; without it the next restart follows the previous enable
    with no gap, and every restarted daemon is waited for at the end.
    """

    stage_id: str
    description: str
    daemons: tuple[str, ...]
    recover_between: bool = True


def _restart_matrix_scenarios(repeat_count: int) -> tuple[_RestartScenario, ...]:
    if repeat_count < 1:
        raise ValueError(
            f"restart_matrix_repeat_count must be positive, got {repeat_count}"
        )
    return (
        _RestartScenario(
            stage_id="s1_fibagent_bgp_restart",
            description="S1: restart FibAgentBgp once and verify recovery",
            daemons=("FibAgentBgp",),
        ),
        _RestartScenario(
            stage_id="s2_fibagent_bgp_repeated_restart",
            description=(
                f"S2: restart FibAgentBgp {repeat_count} times, each after the "
                "previous recovery, and verify recovery"
            ),
            daemons=("FibAgentBgp",) * repeat_count,
        ),
        _RestartScenario(
            stage_id="s3_bgpcpp_restart",
            description="S3: restart BGP++ once and verify recovery",
            daemons=("Bgpcpp",),
        ),
        _RestartScenario(
            stage_id="s4_bgpcpp_repeated_restart",
            description=(
                f"S4: restart BGP++ {repeat_count} times, each after the previous "
                "recovery, and verify recovery"
            ),
            daemons=("Bgpcpp",) * repeat_count,
        ),
        _RestartScenario(
            stage_id="s5_fibagent_bgp_then_bgpcpp_restart",
            description=(
                "S5: restart FibAgentBgp, then BGP++ with no gap, and verify recovery"
            ),
            daemons=("FibAgentBgp", "Bgpcpp"),
            recover_between=False,
        ),
        _RestartScenario(
            stage_id="s6_bgpcpp_then_fibagent_bgp_restart",
            description=(
                "S6: restart BGP++, then FibAgentBgp with no gap, and verify recovery"
            ),
            daemons=("Bgpcpp", "FibAgentBgp"),
            recover_between=False,
        ),
    )


def _verified_restart_block(
    *,
    device_name: str,
    stage_id: str,
    block: int,
    restarted: t.Sequence[str],
    restart_steps: t.List[Step],
) -> t.Tuple[t.List[Step], t.List[PointInTimeHealthCheck]]:
    """Wrap restart steps with daemon PID/memory record and verify steps.

    Returns the steps and one RSS_DELTA_CHECK per restarted daemon for the
    stage-end validation, comparing its memory after recovery with before.
    Check ids get the stage prefix when the stage-end validation is built.
    """
    unchanged = [d for d in _RESTART_MATRIX_EXPECTED_RESTARTS if d not in restarted]
    block_id = f"{stage_id}_restart{block}"
    record_jq_var = f"{block_id}_daemon_identity"
    summary_jq_vars = {d: f"{block_id}_{d.lower()}_rss_summary" for d in restarted}
    steps = [
        create_daemon_identity_step(
            device_name,
            "record",
            record_jq_var,
            restarted,
            unchanged,
            observe_resources=True,
            rss_after_resource_recovery=_RESTART_MATRIX_RSS_AFTER_RESOURCE_RECOVERY,
            resource_recovery_seconds=_RESTART_MATRIX_RESOURCE_RECOVERY_SECONDS,
        ),
        *restart_steps,
        create_daemon_identity_step(
            device_name,
            "verify",
            record_jq_var,
            restarted,
            unchanged,
            rss_summary_jq_vars=summary_jq_vars,
            observe_resources=True,
            resource_max_delta=_RESTART_MATRIX_MAX_RESOURCE_DELTA,
            resource_observe_seconds=_RESTART_MATRIX_RESOURCE_OBSERVE_SECONDS,
            rss_after_resource_recovery=_RESTART_MATRIX_RSS_AFTER_RESOURCE_RECOVERY,
            resource_recovery_seconds=_RESTART_MATRIX_RESOURCE_RECOVERY_SECONDS,
        ),
    ]
    memory_checks = [
        create_rss_delta_observe_check(
            summary_jq_var=summary_jq_var,
            max_growth_pct=_RESTART_MATRIX_MAX_RSS_GROWTH_PCT,
            daemon_name=daemon,
            restart_expected=True,
        )(check_id=f"restart{block}_{daemon.lower()}_rss_delta_check")
        for daemon, summary_jq_var in summary_jq_vars.items()
    ]
    return steps, memory_checks


def _scenario_restart_steps(
    scenario: _RestartScenario,
    *,
    device_name: str,
    expected_established_sessions: int,
    parent_prefixes_to_ignore: t.List[str],
) -> t.Tuple[t.List[Step], t.List[PointInTimeHealthCheck]]:
    """Restart steps of one scenario and their stage-end memory checks.

    With ``recover_between`` every restart is its own record/restart/verify
    block. Without it the back-to-back restarts share one block, so nothing is
    added between them.
    """

    def restart(daemon_name: str, wait_for_recovery: bool) -> t.List[Step]:
        return list(
            create_bgp_restart_test_stage(
                device_name=device_name,
                daemon_name=daemon_name,
                reactivate_device_groups=False,
                adaptive_convergence=wait_for_recovery,
                convergence_wait_seconds=0,
                expected_established_sessions=expected_established_sessions,
                parent_prefixes_to_ignore=parent_prefixes_to_ignore,
            ).steps
        )

    if scenario.recover_between:
        steps: t.List[Step] = []
        memory_checks: t.List[PointInTimeHealthCheck] = []
        for index, daemon_name in enumerate(scenario.daemons, start=1):
            block_steps, block_checks = _verified_restart_block(
                device_name=device_name,
                stage_id=scenario.stage_id,
                block=index,
                restarted=[daemon_name],
                restart_steps=restart(daemon_name, wait_for_recovery=True),
            )
            steps.extend(block_steps)
            memory_checks.extend(block_checks)
        return steps, memory_checks

    last = len(scenario.daemons) - 1
    restart_steps = [
        step
        for index, daemon_name in enumerate(scenario.daemons)
        for step in restart(daemon_name, wait_for_recovery=index == last)
    ]
    # The last restart's lifecycle convergence step already waits for BGP++;
    # a FibAgentBgp restarted earlier without a wait still needs its own.
    if (
        "FibAgentBgp" in scenario.daemons[:last]
        and scenario.daemons[last] != "FibAgentBgp"
    ):
        restart_steps.append(
            create_fibagent_bgp_ready_step(
                device_name=device_name,
                convergence_soft_threshold_seconds=600,
                convergence_hard_timeout_seconds=1200,
                convergence_poll_interval_seconds=5,
            )
        )
    return _verified_restart_block(
        device_name=device_name,
        stage_id=scenario.stage_id,
        block=1,
        restarted=list(dict.fromkeys(scenario.daemons)),
        restart_steps=restart_steps,
    )


def _restart_matrix_stages(
    *,
    device_name: str,
    context: ProfileContext,
    expected_established_sessions: int,
    parent_prefixes_to_ignore: t.List[str],
    repeat_count: int,
) -> t.Tuple[t.List[Stage], t.List[SnapshotHealthCheck]]:
    """Build one stage per restart scenario and its snapshot checks.

    Each stage restarts its daemons, waiting for each to recover, then runs the
    EBB-01 postchecks. Its log checks scan only that stage (the first also
    covers setup and prechecks), and its snapshot checks compare the stage end
    with the playbook start. Every restart must replace the daemon's process,
    leave the other daemon's process alone, and bring the restarted daemon's
    memory back within ``_RESTART_MATRIX_MAX_RSS_GROWTH_PCT`` of its memory
    before the restart.
    """
    stages: t.List[Stage] = []
    snapshot_checks: t.List[SnapshotHealthCheck] = []
    for index, scenario in enumerate(_restart_matrix_scenarios(repeat_count)):
        stage_id = scenario.stage_id
        log_window_start_jq_var = (
            "test_case_start_time" if index == 0 else f"{stage_id}_start_time"
        )
        stage_checks = get_profile_checks(
            CheckProfile.DAEMON_RESTART,
            dataclasses.replace(
                context,
                log_window_start_jq_var=log_window_start_jq_var,
                log_window_end_jq_var=None,
                snapshot_post_checkpoint_id=f"stage.{stage_id}.end",
                cpu_characterization=None,
                rss_delta=None,
            ),
        )
        restart_steps, memory_checks = _scenario_restart_steps(
            scenario,
            device_name=device_name,
            expected_established_sessions=expected_established_sessions,
            parent_prefixes_to_ignore=parent_prefixes_to_ignore,
        )
        stages.append(
            create_steps_stage(
                steps=[
                    *(
                        []
                        if index == 0
                        else [create_record_jq_timestamp_step(log_window_start_jq_var)]
                    ),
                    *restart_steps,
                    create_validation_step(
                        point_in_time_checks=[
                            check(
                                check_id=(
                                    f"{stage_id}_"
                                    f"{check.check_id or check.name.name.lower()}"
                                )
                            )
                            for check in [*stage_checks.postchecks, *memory_checks]
                        ],
                        description=f"{stage_id}: post-restart checks",
                        start_traffic=False,
                        fail_on_failure=True,
                    ),
                ],
                description=scenario.description,
                stage_id=stage_id,
            )
        )
        snapshot_checks.extend(stage_checks.snapshot_checks)
    return stages, snapshot_checks


def get_bgp_ebb_daemon_restart_playbook(
    device_name: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    expected_established_sessions: int,
    profile: BgpPlusPlusProfile = BgpPlusPlusProfile.BGP_PLUS_PLUS_WITHOUT_OPEN_R,
    cpu_baseline: float = 8.0,
    memory_threshold: int = Gigabyte.GIG_5.value,
    cpu_util_terminate_on_error: bool = False,
    memory_terminate_on_error: bool = False,
    enable_thread_cpu_monitoring: bool = False,
    thread_name_filter: t.Optional[t.List[str]] = None,
    enable_offcpu_profiling: bool = False,
    enable_perf_profiling: bool = False,
    enable_bgp_events: bool = False,
    enable_socket_monitoring: bool = False,
    precheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    postcheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    expected_peer_identity: t.Optional[t.Dict[str, str]] = None,
    parent_prefixes_to_ignore: t.Optional[t.List[str]] = None,
    exclude_bgp_mon: bool = True,
    reactivate_device_groups: bool = False,
    cycle_device_groups_before_restart: bool = False,
    characterization: CharacterizationConfig = DISABLED,
    bgp_mon_parent_network: str | None = None,
    ibgp_pnh_start_ipv4s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_start_ipv6s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_count: t.Optional[int] = None,
    ibgp_pnh_step: t.Optional[int] = None,
    enable_restart_matrix: bool = False,
    restart_matrix_repeat_count: int = 3,
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
) -> Playbook:
    """
    Build CICD-EBB-01: BGP daemon restart.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    This playbook tests the BGP daemon restart behavior by:
    1. Setting up BGP restart prerequisites
    2. Running standard prechecks (session state, hardware capacity, etc.)
    3. Executing the BGP restart test stage
    4. Running standard postchecks (convergence, service restart verification)

    Args:
        device_name: Name of the device under test
        peergroup_ibgp_v6: IPv6 iBGP peer group name for session checks
        peergroup_ibgp_v4: IPv4 iBGP peer group name for session checks
        profile: BGP++ profile (with or without Open/R)
        cpu_baseline: CPU baseline threshold for prechecks (default: 6.0)
        memory_threshold: Memory threshold in bytes (default: 5GB)
        cpu_util_terminate_on_error: Terminate test on CPU threshold breach
        memory_terminate_on_error: Terminate test on memory threshold breach
        enable_thread_cpu_monitoring: Enable per-thread CPU monitoring
        thread_name_filter: List of thread name prefixes to monitor
        enable_offcpu_profiling: Enable off-CPU profiling
        enable_perf_profiling: Enable perf profiling for flame graphs
        enable_bgp_events: Enable BGP event annotation on timeline
        enable_socket_monitoring: Enable socket statistics monitoring
        reactivate_device_groups: Re-apply enabled IXIA device groups while
            BGP++ is down so emulated peers are listening before restart.
        cycle_device_groups_before_restart: Disable and verify every matched
            IXIA device group before re-enabling it, forcing a peer FSM
            transition even when the groups were already active.
        precheck_thresholds: Custom precheck thresholds (uses defaults if None)
        postcheck_thresholds: Custom postcheck thresholds (uses defaults if None)
        enable_restart_matrix: Replace the single BGP++ restart with the
            FibAgentBgp/BGP++ restart matrix, one stage per scenario, each
            ending with the EBB-01 postchecks. Default False keeps the
            single BGP++ restart.
        restart_matrix_repeat_count: Restarts in each repeated-restart stage
            of the matrix (S2 FibAgentBgp, S4 BGP++).

    Returns:
        Playbook configured for BGP daemon restart testing
    """
    if thread_name_filter is None:
        thread_name_filter = ["fi"]  # Fiber threads by default

    if precheck_thresholds is None:
        precheck_thresholds = get_precheck_thresholds()

    if postcheck_thresholds is None:
        postcheck_thresholds = get_postcheck_thresholds()

    bgp_mon_scope = BgpMonScope(
        exclude=exclude_bgp_mon,
        parent_network=bgp_mon_parent_network,
    )
    all_parent_prefixes_to_ignore = _all_parent_prefixes_to_ignore(
        parent_prefixes_to_ignore,
        bgp_mon_scope,
    )

    # Same phase as the _characterized() bracket below: the bracket writes
    # these jq vars and these configs read them back.
    cpu_characterization, rss_delta = _characterization_profile_configs(
        PHASE_CONVERGENCE, characterization
    )
    restart_context = ProfileContext(
        peergroup_ibgp_v6=peergroup_ibgp_v6,
        peergroup_ibgp_v4=peergroup_ibgp_v4,
        precheck_thresholds=precheck_thresholds,
        postcheck_thresholds=postcheck_thresholds,
        cpu_baseline=cpu_baseline,
        check_ibgp_pnh=(profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R),
        ibgp_pnh_start_ipv4s=_optional_pnh_route_starts(ibgp_pnh_start_ipv4s),
        ibgp_pnh_start_ipv6s=_optional_pnh_route_starts(ibgp_pnh_start_ipv6s),
        ibgp_pnh_count=ibgp_pnh_count,
        ibgp_pnh_step=ibgp_pnh_step,
        expected_peer_identity=expected_peer_identity,
        parent_prefixes_to_ignore=parent_prefixes_to_ignore,
        expected_established_sessions=expected_established_sessions,
        bgp_mon=bgp_mon_scope,
        cpu_characterization=cpu_characterization,
        rss_delta=rss_delta,
        precheck_convergence=precheck_convergence,
    )
    if enable_restart_matrix:
        restart_context = dataclasses.replace(
            restart_context,
            expected_restarted_services=_RESTART_MATRIX_EXPECTED_RESTARTS,
        )
        restart_stages, stage_snapshot_checks = _restart_matrix_stages(
            device_name=device_name,
            context=restart_context,
            expected_established_sessions=expected_established_sessions,
            parent_prefixes_to_ignore=all_parent_prefixes_to_ignore,
            repeat_count=restart_matrix_repeat_count,
        )
    else:
        restart_stages = [
            create_bgp_restart_test_stage(
                device_name=device_name,
                enable_thread_cpu_monitoring=enable_thread_cpu_monitoring,
                thread_name_filter=thread_name_filter,
                enable_offcpu_profiling=enable_offcpu_profiling,
                enable_perf_profiling=enable_perf_profiling,
                enable_bgp_events=enable_bgp_events,
                enable_socket_monitoring=enable_socket_monitoring,
                reactivate_device_groups=reactivate_device_groups,
                cycle_device_groups_before_restart=cycle_device_groups_before_restart,
                adaptive_convergence=True,
                expected_established_sessions=expected_established_sessions,
                parent_prefixes_to_ignore=all_parent_prefixes_to_ignore,
            ),
        ]
        stage_snapshot_checks = []
    restart_checks = get_profile_checks(CheckProfile.DAEMON_RESTART, restart_context)
    return Playbook(
        name="bgp_ebb_daemon_restart_playbook",
        setup_steps=create_bgp_restart_setup_steps(
            device_name=device_name,
            start_with_active_peers=True,
            expected_established_sessions=expected_established_sessions,
            parent_prefixes_to_ignore=all_parent_prefixes_to_ignore,
        ),
        prechecks=restart_checks.prechecks,
        postchecks=restart_checks.postchecks,
        snapshot_checks=[*restart_checks.snapshot_checks, *stage_snapshot_checks],
        periodic_tasks=create_standard_periodic_tasks(
            device_name=device_name,
            memory_threshold=memory_threshold,
            cpu_util_terminate_on_error=cpu_util_terminate_on_error,
            memory_terminate_on_error=memory_terminate_on_error,
        ),
        stages=_characterized(
            restart_stages,
            playbook_name="bgp_ebb_daemon_restart_playbook",
            phase=PHASE_CONVERGENCE,
            device_name=device_name,
            config=characterization,
        ),
    )


def get_bgp_ebb_cold_start_playbook(
    device_name: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    expected_established_sessions: int,
    profile: BgpPlusPlusProfile = BgpPlusPlusProfile.BGP_PLUS_PLUS_WITHOUT_OPEN_R,
    cpu_baseline: float = 8.0,
    memory_threshold: int = Gigabyte.GIG_5.value,
    cpu_util_terminate_on_error: bool = False,
    memory_terminate_on_error: bool = False,
    enable_thread_cpu_monitoring: bool = True,
    thread_name_filter: t.Optional[t.List[str]] = None,
    thread_cpu_monitoring_interval_seconds: int = 2,
    enable_offcpu_profiling: bool = False,
    enable_perf_profiling: bool = False,
    enable_bgp_events: bool = False,
    enable_socket_monitoring: bool = False,
    fail_on_eor_expired: bool = False,
    precheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    postcheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    expected_peer_identity: t.Optional[t.Dict[str, str]] = None,
    parent_prefixes_to_ignore: t.Optional[t.List[str]] = None,
    exclude_bgp_mon: bool = True,
    enable_rss_delta_gate: bool = True,
    bgp_mon_parent_network: str | None = None,
    ibgp_pnh_start_ipv4s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_start_ipv6s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_count: t.Optional[int] = None,
    ibgp_pnh_step: t.Optional[int] = None,
    gateway_resolution_device_group_names: t.Sequence[str] = (),
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
) -> Playbook:
    """
    Build CICD-EBB-02: BGP cold start.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    This playbook tests the BGP cold start behavior by:
    1. Setting up BGP restart prerequisites
    2. Running standard prechecks
    3. Executing the cold start test stage with CPU/perf profiling
    4. Running standard postchecks (with EOR expiry tolerance)

    Cold start differs from daemon restart in that:
    - It simulates a full BGP process restart from scratch
    - Thread CPU monitoring is enabled by default
    - Perf profiling is enabled by default for performance analysis
    - EOR (End of RIB) expiry is tolerated by default

    Args:
        device_name: Name of the device under test
        peergroup_ibgp_v6: IPv6 iBGP peer group name for session checks
        peergroup_ibgp_v4: IPv4 iBGP peer group name for session checks
        profile: BGP++ profile (with or without Open/R)
        memory_threshold: Memory threshold in bytes (default: 5GB)
        cpu_util_terminate_on_error: Terminate test on CPU threshold breach
        memory_terminate_on_error: Terminate test on memory threshold breach
        enable_thread_cpu_monitoring: Enable per-thread CPU monitoring (default: True)
        thread_name_filter: List of thread name prefixes to monitor
        thread_cpu_monitoring_interval_seconds: Monitoring interval (default: 2s)
        enable_offcpu_profiling: Enable off-CPU profiling
        enable_perf_profiling: Enable perf profiling for flame graphs (default: True)
        enable_bgp_events: Enable BGP event annotation on timeline
        enable_socket_monitoring: Enable socket statistics monitoring
        fail_on_eor_expired: Whether to fail if EOR expires (default: False)
        precheck_thresholds: Custom precheck thresholds (uses defaults if None)
        postcheck_thresholds: Custom postcheck thresholds (uses defaults if None)
        enable_rss_delta_gate: Enable the observe-only RSS delta-from-baseline
            characterization (RSS START/STOP bracket + RSS_DELTA_CHECK reader)
            around convergence (default: True). Observe-only: reports settled
            baseline/current/peak/growth into the results table, no threshold.
        gateway_resolution_device_group_names: IXIA device groups whose
            gateway MACs must resolve right after the cold-start enable and
            before convergence is observed. Empty skips the gate.

    Returns:
        Playbook configured for BGP cold start testing
    """
    if thread_name_filter is None:
        thread_name_filter = [
            "fi",  # Fiber threads
            "pe",  # PeerManager threads
            "ri",  # RIB threads
        ]

    if precheck_thresholds is None:
        precheck_thresholds = get_precheck_thresholds()

    if postcheck_thresholds is None:
        postcheck_thresholds = get_postcheck_thresholds()

    bgp_mon_scope = BgpMonScope(
        exclude=exclude_bgp_mon,
        parent_network=bgp_mon_parent_network,
    )
    all_parent_prefixes_to_ignore = _all_parent_prefixes_to_ignore(
        parent_prefixes_to_ignore,
        bgp_mon_scope,
    )

    cold_start_checks = get_profile_checks(
        CheckProfile.COLD_START,
        ProfileContext(
            peergroup_ibgp_v6=peergroup_ibgp_v6,
            peergroup_ibgp_v4=peergroup_ibgp_v4,
            precheck_thresholds=precheck_thresholds,
            postcheck_thresholds=postcheck_thresholds,
            cpu_baseline=cpu_baseline,
            check_ibgp_pnh=(profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R),
            ibgp_pnh_start_ipv4s=_optional_pnh_route_starts(ibgp_pnh_start_ipv4s),
            ibgp_pnh_start_ipv6s=_optional_pnh_route_starts(ibgp_pnh_start_ipv6s),
            ibgp_pnh_count=ibgp_pnh_count,
            ibgp_pnh_step=ibgp_pnh_step,
            expected_peer_identity=expected_peer_identity,
            expected_established_sessions=expected_established_sessions,
            bgp_mon=bgp_mon_scope,
            fail_on_eor_expired=fail_on_eor_expired,
            # Observe-only characterization postchecks (results land in the
            # POST-HEALTH CHECK RESULTS table). CPU percentile is reported from
            # the stage START/STOP collector's stashed summary; RSS delta is a
            # self-soaking postcheck. Both observe-only (no threshold) for now.
            cpu_characterization=CpuCharacterizationConfig(
                summary_jq_var=characterization_summary_jq_var(
                    KIND_CPU_PERCENTILE, PHASE_CONVERGENCE
                ),
            ),
            rss_delta=(
                RssDeltaConfig(
                    summary_jq_var=characterization_summary_jq_var(
                        KIND_RSS_DELTA, PHASE_CONVERGENCE
                    ),
                )
                if enable_rss_delta_gate
                else None
            ),
            precheck_convergence=precheck_convergence,
        ),
    )
    stages = [
        # enable_cpu_percentile_characterization=True brackets the convergence
        # with an embeddable bgpcpp CPU percentile START/STOP pair (START before
        # the toggle, STOP after Step 6). STOP stashes the percentile summary into
        # a jq var that the CPU_PERCENTILE_CHECK postcheck reports. Fully
        # sequential; the thread monitor stays a separate step.
        create_cold_start_test_stage(
            device_name=device_name,
            enable_thread_cpu_monitoring=enable_thread_cpu_monitoring,
            thread_name_filter=thread_name_filter,
            enable_offcpu_profiling=enable_offcpu_profiling,
            thread_cpu_monitoring_interval_seconds=thread_cpu_monitoring_interval_seconds,
            enable_perf_profiling=enable_perf_profiling,
            enable_bgp_events=enable_bgp_events,
            enable_socket_monitoring=enable_socket_monitoring,
            adaptive_convergence=True,
            expected_established_sessions=expected_established_sessions,
            parent_prefixes_to_ignore=all_parent_prefixes_to_ignore,
            enable_cpu_percentile_characterization=True,
            enable_rss_delta_characterization=enable_rss_delta_gate,
            # Must match the Playbook name below: it is the identity embedded
            # in the characterization session key and every TAAC_CHAR log line.
            # The catalog audit pins that name to the factory name, so this is
            # the string to keep in step with, not the other way round.
            characterization_playbook_name="bgp_ebb_cold_start_playbook",
            gateway_resolution_device_group_names=gateway_resolution_device_group_names,
        ),
    ]
    return Playbook(
        name="bgp_ebb_cold_start_playbook",
        setup_steps=create_bgp_restart_setup_steps(
            device_name=device_name,
            validate_device_group_toggle=True,
        ),
        prechecks=cold_start_checks.prechecks,
        postchecks=cold_start_checks.postchecks,
        snapshot_checks=cold_start_checks.snapshot_checks,
        periodic_tasks=create_standard_periodic_tasks(
            device_name=device_name,
            memory_threshold=memory_threshold,
            cpu_util_terminate_on_error=cpu_util_terminate_on_error,
            memory_terminate_on_error=memory_terminate_on_error,
        ),
        stages=stages,
    )


def _ebb_scale(scale: "EbbScaleProfile | None") -> "EbbScaleProfile":
    """The given EBB scale, or the scheduled FY26 one.

    Local import keeps the topology constants off this module's import path.
    """
    if scale is not None:
        return scale
    from taac.abstractions.topologies.ebb_full_scale import (
        EBB_FY26_SCALE,
    )

    return EBB_FY26_SCALE


def _bgp_ebb_attribute_churn(
    duration_seconds: int,
    scale: "EbbScaleProfile",
    prefix_sources: t.Mapping[str, t.Mapping[str, object]] | None = None,
) -> AttributeChurn:
    return AttributeChurn(
        scenario=ChurnScenario(
            scenario_id="bgp_ebb_attribute_churn",
            workload=ChurnWorkload(
                families=(
                    AttributeFamily(
                        name="med",
                        phases=(
                            AttributePhase(name="plane_1_preferred", value=100),
                            AttributePhase(name="reference", value=200),
                            AttributePhase(name="plane_1_nonpreferred", value=300),
                        ),
                    ),
                    AttributeFamily(
                        name="origin",
                        phases=(
                            AttributePhase(name="plane_1_preferred", value="igp"),
                            AttributePhase(name="reference", value="egp"),
                            AttributePhase(
                                name="plane_1_nonpreferred", value="incomplete"
                            ),
                        ),
                    ),
                    AttributeFamily(
                        name="local_pref",
                        phases=(
                            AttributePhase(name="plane_1_preferred", value=200),
                            AttributePhase(name="reference", value=100),
                            AttributePhase(name="plane_1_nonpreferred", value=50),
                        ),
                    ),
                )
            ),
            preparation=PreparationPolicy(
                initial_resolution_timeout_seconds=(
                    DEFAULT_ATTRIBUTE_CHURN_GEOMETRY_TIMEOUT_SECONDS
                ),
                baseline_capture_timeout_seconds=(
                    DEFAULT_ATTRIBUTE_CHURN_SNAPSHOT_TIMEOUT_SECONDS
                ),
                total_timeout_seconds=(
                    duration_seconds + DEFAULT_ATTRIBUTE_CHURN_WORK_RESERVE_SECONDS
                ),
            ),
            execution=ExecutionPolicy(
                duration_seconds=duration_seconds,
                cadence_seconds=scale.attribute_churn_cadence_seconds,
                max_iterations=100_000,
            ),
            recovery=RecoveryPolicy(
                total_timeout_seconds=DEFAULT_ATTRIBUTE_CHURN_CLEANUP_TIMEOUT_SECONDS,
                restore_observation_timeout_seconds=(
                    DEFAULT_ATTRIBUTE_CHURN_RESTORE_TIMEOUT_SECONDS
                ),
                ixia_restore_timeout_seconds=(
                    DEFAULT_ATTRIBUTE_CHURN_IXIA_RESTORE_TIMEOUT_SECONDS
                ),
                cancellation_grace_seconds=(
                    DEFAULT_ATTRIBUTE_CHURN_CANCELLATION_GRACE_SECONDS
                ),
            ),
        ),
        selector=AttributeTargetSelector(
            prefix_pools=tuple(
                AttributePoolIdentity(
                    afi=afi,
                    plane=plane,
                    name=f"PREFIX_POOL_IBGP_{afi.upper()}_PLANE_{plane}_REMOTE_EB",
                )
                for afi in ("ipv4", "ipv6")
                for plane in range(1, 5)
            ),
            peer_count_per_pool=scale.ibgp_peers_per_group,
            row_selection=UniformRowSelection(rows_per_pool=7),
        ),
        baseline_expectation=BaselineExpectation(
            block_geometry=BlockGeometryExpectation(
                routes_per_block=scale.routes_per_he_peer,
                samples_per_block=2,
            )
        ),
        prefix_sources=prefix_sources or {},
        ixia_apply_timeout_seconds=scale.attribute_churn_ixia_apply_timeout_seconds,
    )


def get_bgp_ebb_attribute_churn_playbook(
    device_name: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    total_session_count: int,
    profile,  # BgpPlusPlusProfile
    ibgp_route_next_hop_starts: t.Mapping[str, t.Mapping[str, str]],
    precheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    exclude_bgp_mon: bool = True,
    duration_seconds: int = DEFAULT_ATTRIBUTE_CHURN_DURATION_SECONDS,
    transient_observation_logging: str = "off",
    characterization: CharacterizationConfig = DISABLED,
    characterization_gates: CharacterizationGates = NO_CHARACTERIZATION_GATES,
    bgp_mon_parent_network: str | None = None,
    ibgp_pnh_start_ipv4s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_start_ipv6s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_count: t.Optional[int] = None,
    ibgp_pnh_step: t.Optional[int] = None,
    scale: "EbbScaleProfile | None" = None,
    ibgp_prefix_sources: t.Mapping[str, t.Mapping[str, object]] | None = None,
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
) -> Playbook:
    """Build CICD-EBB-10: BGP attribute churn.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    Drives deterministic MED, origin, and local-pref transitions on seven
    dual-stack plane-1 peer blocks. Planes 2-4 provide controlled comparison
    paths. Every transition is verified through IXIA readback, exact DUT RIB
    state, and selected source-session receive counters before all mutated
    state is restored. AS-path mutation remains excluded because IxNetwork
    cannot change the route element while its BGP peer is started.

    Args:
        device_name: DUT hostname (used for setup steps and periodic tasks).
        peergroup_ibgp_v6: IBGP IPv6 peer-group name on the DUT (passed to
            standard prechecks to assert expected established sessions).
        peergroup_ibgp_v4: IBGP IPv4 peer-group name on the DUT.
        total_session_count: Total expected established BGP sessions used
            by precheck/postcheck health checks.
        profile: `BgpPlusPlusProfile` enum value; enables the IBGP-PNH
            precheck when the OpenR variant is selected.
        ibgp_route_next_hop_starts: Per-plane first iBGP route next hop from
            the bound topology (`ebb_ibgp_route_next_hop_starts`), so exact RIB
            checks expect the chassis the run is wired to.
        precheck_thresholds: Custom precheck thresholds (uses defaults if None).
        duration_seconds: Active monotonic churn window, divided evenly
            across MED, origin, and local-pref.
        transient_observation_logging: `off` suppresses retryable convergence
            warnings; `extended` logs each retry with its stack trace.
        scale: EBB fleet profile the per-pool peer rows and route blocks come
            from; the scheduled FY26 profile when omitted.

    Returns:
        A `Playbook` named `bgp_ebb_attribute_churn_playbook` with standard
        BGP++ prechecks/postchecks, full session snapshots, standard periodic
        tasks (CPU/memory @ 9 GiB, non-terminating), and one audited custom
        attribute-churn stage.
    """
    bgp_mon_scope = BgpMonScope(
        exclude=exclude_bgp_mon,
        parent_network=bgp_mon_parent_network,
    )
    # Same phase as the _characterized() bracket below: the bracket writes
    # these jq vars and these configs read them back.
    cpu_characterization, rss_delta = _characterization_profile_configs(
        PHASE_WORKLOAD, characterization, characterization_gates
    )
    instability_checks = get_profile_checks(
        CheckProfile.CHURN_STORM,
        ProfileContext(
            peergroup_ibgp_v6=peergroup_ibgp_v6,
            peergroup_ibgp_v4=peergroup_ibgp_v4,
            precheck_thresholds=precheck_thresholds,
            expected_established_sessions=total_session_count,
            check_ibgp_pnh=(profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R),
            ibgp_pnh_start_ipv4s=_optional_pnh_route_starts(ibgp_pnh_start_ipv4s),
            ibgp_pnh_start_ipv6s=_optional_pnh_route_starts(ibgp_pnh_start_ipv6s),
            ibgp_pnh_count=ibgp_pnh_count,
            ibgp_pnh_step=ibgp_pnh_step,
            bgp_mon=bgp_mon_scope,
            full_session_snapshot=True,
            cpu_characterization=cpu_characterization,
            rss_delta=rss_delta,
            precheck_convergence=precheck_convergence,
        ),
    )
    playbook_name = "bgp_ebb_attribute_churn_playbook"
    return create_dice_unified_churn_playbook(
        restore_topology_baseline=True,
        spec=attribute_churn_spec(
            playbook_name=playbook_name,
            device=device_name,
            setup_steps=create_bgp_instability_setup_steps(device_name=device_name),
            prechecks=instability_checks.prechecks,
            postchecks=instability_checks.postchecks,
            snapshot_checks=instability_checks.snapshot_checks,
            periodic_tasks=create_standard_periodic_tasks(
                device_name=device_name,
                memory_threshold=Gigabyte.GIG_9.value,
                cpu_util_terminate_on_error=False,
                memory_terminate_on_error=False,
            ),
            action_factory=lambda: _characterized(
                [
                    create_bgp_ebb_attribute_churn_stage(
                        hostname=device_name,
                        attribute_churn=_bgp_ebb_attribute_churn(
                            duration_seconds,
                            _ebb_scale(scale),
                            ibgp_prefix_sources,
                        ),
                        poll_interval_seconds=5,
                        transition_timeout_seconds=_ebb_scale(
                            scale
                        ).attribute_churn_transition_timeout_seconds,
                        reference_setup_timeout_seconds=120,
                        quiet_window_seconds=120,
                        max_lookup_concurrency=8,
                        transient_observation_logging=(transient_observation_logging),
                        openr_mode=(
                            "standalone"
                            if profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R
                            else "none"
                        ),
                        ibgp_route_next_hop_starts=ibgp_route_next_hop_starts,
                    )
                ],
                playbook_name=playbook_name,
                phase=PHASE_WORKLOAD,
                device_name=device_name,
                config=characterization,
            ),
        ),
    )


def _bgp_ebb_route_storm(
    *,
    ixia_interface_mimic_ibgp: str,
    observer_peer_parent_prefix: str,
    expected_established_sessions: int,
    cycles: int,
    quiet_window_seconds: int,
    bounded_validation: bool,
    scale: "EbbScaleProfile",
) -> RouteStorm:
    selected_peer_rows = route_storm_selected_peer_rows(scale.ibgp_peers_per_group)
    shard_peer_counts = route_storm_shard_peer_counts(
        scale.ibgp_peers_per_group,
        scale.routes_per_he_peer,
        DEFAULT_ROUTE_STORM_MAX_ROUTE_ROWS,
    )
    route_batch_rows = max(shard_peer_counts) * scale.routes_per_he_peer
    return RouteStorm(
        expected_established_sessions=expected_established_sessions,
        selector=RouteStormTargetSelector(
            ixia_interface_mimic_ibgp=ixia_interface_mimic_ibgp,
            observer_peer_parent_prefix=observer_peer_parent_prefix,
            ipv4_prefix_pool_name="PREFIX_POOL_IBGP_IPV4_PLANE_1_REMOTE_EB",
            ipv6_prefix_pool_name="PREFIX_POOL_IBGP_IPV6_PLANE_1_REMOTE_EB",
            peer_count_per_plane=scale.ibgp_peers_per_group,
            selected_peer_rows=selected_peer_rows,
        ),
        geometry=RouteStormGeometry(
            routes_per_peer=scale.routes_per_he_peer,
            samples_per_block=2,
        ),
        cycle=RouteStormCyclePolicy(
            cycles=cycles,
            advertise_seconds=30,
            withdraw_seconds=30,
        ),
        observation=RouteStormObservationPolicy(
            poll_interval_seconds=5,
            convergence_hard_timeout_seconds=300,
            session_establish_timeout_seconds=300,
            restore_timeout_seconds=300,
            quiet_window_seconds=quiet_window_seconds,
            max_lookup_concurrency=1,
        ),
        heavy_setup=RouteStormHeavySetup(
            hard_timeout_seconds=1_800,
            route_batch_rows=route_batch_rows,
        ),
        attributes=RouteStormAttributeShape(
            as_path_pool_size=10,
            as_path_length=255,
            as_set_length=255,
            communities_per_route=32,
            extended_communities_per_route=16,
        ),
        bounded_validation=bounded_validation,
    )


def get_bgp_ebb_route_storm_playbook(
    device_name: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    total_session_count: int,
    ixia_interface_mimic_ibgp: str,
    observer_peer_parent_prefix: str,
    profile,  # BgpPlusPlusProfile
    precheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    exclude_bgp_mon: bool = True,
    cycles: int = 60,
    quiet_window_seconds: int = 120,
    bounded_validation: bool = False,
    scale: "EbbScaleProfile | None" = None,
    characterization: CharacterizationConfig = DISABLED,
    characterization_gates: CharacterizationGates = NO_CHARACTERIZATION_GATES,
    bgp_mon_parent_network: str | None = None,
    ibgp_pnh_start_ipv4s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_start_ipv6s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_count: t.Optional[int] = None,
    ibgp_pnh_step: t.Optional[int] = None,
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
) -> Playbook:
    """Build CICD-EBB-11: BGP route storm.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    Drives seven scale-derived dual-stack plane-1 peer rows through 60 verified
    advertise/withdraw cycles with a deterministic supported heavy-attribute
    shape. IXIA route shards are derived from the scale and capped at 15,750
    rows while preserving FY26's three-shard serialization. It does not restart
    the parent network group or apply route state through the global topology
    update. It proves each transition on IXIA and the DUT, and restores the
    exact captured baseline.

    Args:
        device_name: DUT hostname (used for setup steps and periodic tasks).
        peergroup_ibgp_v6: IBGP IPv6 peer-group name (precheck assertion).
        peergroup_ibgp_v4: IBGP IPv4 peer-group name (precheck assertion).
        total_session_count: Total expected established BGP sessions.
        ixia_interface_mimic_ibgp: IXIA logical interface name that mimics
            the IBGP peers; route-storm and revert stages target this.
        observer_peer_parent_prefix: Parent prefix selecting BGP-MON sessions
            that are excluded from the fail-closed measured session count.
        profile: `BgpPlusPlusProfile` enum value; enables IBGP-PNH precheck
            when the OpenR variant is selected.
        precheck_thresholds: Custom precheck thresholds (uses defaults if None).
        scale: EBB fleet profile for peer rows, routes per peer, and IXIA shard
            geometry; the scheduled FY26 profile when omitted.

    Returns:
        A `Playbook` named `bgp_ebb_route_storm_playbook` with standard
        BGP++ prechecks/postchecks, core-dump snapshots, and one audited
        failure-safe route-storm stage.
    """
    bgp_mon_scope = BgpMonScope(
        exclude=exclude_bgp_mon,
        parent_network=bgp_mon_parent_network,
    )
    # Same phase as the _characterized() bracket below: the bracket writes
    # these jq vars and these configs read them back.
    cpu_characterization, rss_delta = _characterization_profile_configs(
        PHASE_WORKLOAD, characterization, characterization_gates
    )
    instability_checks = get_profile_checks(
        CheckProfile.CHURN_STORM,
        ProfileContext(
            peergroup_ibgp_v6=peergroup_ibgp_v6,
            peergroup_ibgp_v4=peergroup_ibgp_v4,
            precheck_thresholds=precheck_thresholds,
            expected_established_sessions=total_session_count,
            check_cpu_load_average=False,
            check_ibgp_pnh=(profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R),
            ibgp_pnh_start_ipv4s=_optional_pnh_route_starts(ibgp_pnh_start_ipv4s),
            ibgp_pnh_start_ipv6s=_optional_pnh_route_starts(ibgp_pnh_start_ipv6s),
            ibgp_pnh_count=ibgp_pnh_count,
            ibgp_pnh_step=ibgp_pnh_step,
            bgp_mon=bgp_mon_scope,
            cpu_characterization=cpu_characterization,
            rss_delta=rss_delta,
            precheck_convergence=precheck_convergence,
        ),
    )
    playbook_name = "bgp_ebb_route_storm_playbook"
    return create_dice_unified_churn_playbook(
        restore_topology_baseline=True,
        spec=route_churn_spec(
            playbook_name=playbook_name,
            device=device_name,
            setup_steps=create_bgp_instability_setup_steps(device_name=device_name),
            prechecks=instability_checks.prechecks,
            postchecks=instability_checks.postchecks,
            snapshot_checks=instability_checks.snapshot_checks,
            periodic_tasks=(),
            action_factory=lambda: _characterized(
                [
                    create_bgp_ebb_route_storm_stage(
                        hostname=device_name,
                        route_storm=_bgp_ebb_route_storm(
                            ixia_interface_mimic_ibgp=ixia_interface_mimic_ibgp,
                            observer_peer_parent_prefix=observer_peer_parent_prefix,
                            expected_established_sessions=total_session_count,
                            cycles=cycles,
                            quiet_window_seconds=quiet_window_seconds,
                            bounded_validation=bounded_validation,
                            scale=_ebb_scale(scale),
                        ),
                    ),
                ],
                playbook_name=playbook_name,
                phase=PHASE_WORKLOAD,
                device_name=device_name,
                config=characterization,
            ),
        ),
    )


def get_bgp_ebb_igp_pnh_metric_oscillation_playbook(
    device_name: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    local_link: t.Dict[str, t.Any],
    other_link: t.Dict[str, t.Any],
    expected_established_sessions: int = 0,
    profile: BgpPlusPlusProfile = BgpPlusPlusProfile.BGP_PLUS_PLUS_WITHOUT_OPEN_R,
    cpu_baseline: float = 8.0,
    memory_threshold: int = Gigabyte.GIG_5.value,
    cpu_util_terminate_on_error: bool = False,
    memory_terminate_on_error: bool = False,
    start_ipv4s: t.Optional[t.List[str]] = None,
    start_ipv6s: t.Optional[t.List[str]] = None,
    count: int = 63,
    step_size: int = 2,
    ibgp_pnh_count: t.Optional[int] = None,
    ibgp_pnh_step: t.Optional[int] = None,
    duration: int = 2400,
    frequency: int = 30,
    precheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    postcheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    expected_peer_identity: t.Optional[t.Dict[str, str]] = None,
    exclude_bgp_mon: bool = True,
    characterization: CharacterizationConfig = DISABLED,
    characterization_gates: CharacterizationGates = NO_CHARACTERIZATION_GATES,
    bgp_mon_parent_network: str | None = None,
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
) -> Playbook:
    """
    Build CICD-EBB-07: IGP PNH metric oscillation.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    This playbook tests BGP behavior during IGP metric oscillations by:
    1. Setting up BGP instability prerequisites
    2. Running standard prechecks
    3. Performing acknowledged Open/R metric oscillations
    4. Restoring the metric baseline and running session-stability postchecks

    Args:
        device_name: Name of the device under test
        peergroup_ibgp_v6: IPv6 iBGP peer group name for session checks
        peergroup_ibgp_v4: IPv4 iBGP peer group name for session checks
        profile: BGP++ profile (with or without Open/R)
        memory_threshold: Memory threshold in bytes (default: 5GB)
        cpu_util_terminate_on_error: Terminate test on CPU threshold breach
        memory_terminate_on_error: Terminate test on memory threshold breach
        start_ipv4s: List of starting IPv4 addresses for Open/R routes
        start_ipv6s: List of starting IPv6 addresses for Open/R routes
        local_link: Local link dict for Open/R route configuration (device-specific)
        other_link: Other link dict for Open/R route configuration (device-specific)
        expected_established_sessions: Expected number of established BGP sessions
        count: Number of routes for metric oscillation (default: 63)
        step_size: Step size for route generation (default: 2)
        duration: Duration of metric oscillation in seconds (default: 2400)
        frequency: Frequency of oscillation in seconds (default: 30)
        precheck_thresholds: Custom precheck thresholds (uses defaults if None)
        postcheck_thresholds: Custom postcheck thresholds (uses defaults if None)

    Returns:
        Playbook configured for BGP IGP instability PNH metric oscillation testing
    """
    if start_ipv4s is None:
        start_ipv4s = DEFAULT_OPENR_START_IPV4S

    if start_ipv6s is None:
        start_ipv6s = DEFAULT_OPENR_START_IPV6S

    if precheck_thresholds is None:
        precheck_thresholds = get_precheck_thresholds()

    if postcheck_thresholds is None:
        postcheck_thresholds = get_postcheck_thresholds()

    bgp_mon_scope = BgpMonScope(
        exclude=exclude_bgp_mon,
        parent_network=bgp_mon_parent_network,
    )

    # Same phase as the _characterized() bracket below: the bracket writes
    # these jq vars and these configs read them back.
    cpu_characterization, rss_delta = _characterization_profile_configs(
        PHASE_WORKLOAD, characterization, characterization_gates
    )
    igp_checks = get_profile_checks(
        CheckProfile.IGP_INSTABILITY,
        ProfileContext(
            peergroup_ibgp_v6=peergroup_ibgp_v6,
            peergroup_ibgp_v4=peergroup_ibgp_v4,
            precheck_thresholds=precheck_thresholds,
            postcheck_thresholds=postcheck_thresholds,
            expected_established_sessions=expected_established_sessions,
            cpu_baseline=cpu_baseline,
            check_ibgp_pnh=(profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R),
            ibgp_pnh_start_ipv4s=tuple(start_ipv4s),
            ibgp_pnh_start_ipv6s=tuple(start_ipv6s),
            ibgp_pnh_count=ibgp_pnh_count,
            ibgp_pnh_step=ibgp_pnh_step,
            expected_peer_identity=expected_peer_identity,
            bgp_mon=bgp_mon_scope,
            cpu_characterization=cpu_characterization,
            rss_delta=rss_delta,
            precheck_convergence=precheck_convergence,
        ),
    )
    playbook_name = "bgp_ebb_igp_pnh_metric_oscillation_playbook"
    return create_dice_unified_churn_playbook(
        spec=igp_churn_spec(
            playbook_name=playbook_name,
            device=device_name,
            setup_steps=create_bgp_instability_setup_steps(device_name=device_name),
            prechecks=igp_checks.prechecks,
            postchecks=igp_checks.postchecks,
            snapshot_checks=igp_checks.snapshot_checks,
            periodic_tasks=create_standard_periodic_tasks(
                device_name=device_name,
                memory_threshold=memory_threshold,
                cpu_util_terminate_on_error=cpu_util_terminate_on_error,
                memory_terminate_on_error=memory_terminate_on_error,
            ),
            action_factory=lambda: _characterized(
                [
                    create_steps_stage(
                        steps=[
                            create_igp_metric_churn_step(
                                IgpMetricChurn.create(
                                    hostname=device_name,
                                    start_ipv4s=start_ipv4s,
                                    start_ipv6s=start_ipv6s,
                                    local_link=local_link,
                                    other_link=other_link,
                                    count=count,
                                    step=step_size,
                                    duration=duration,
                                    frequency=frequency,
                                )
                            ),
                        ],
                    )
                ],
                playbook_name=playbook_name,
                phase=PHASE_WORKLOAD,
                device_name=device_name,
                config=characterization,
            ),
            cleanup_steps=[
                create_openr_route_action_step(
                    device_name=device_name,
                    start_ipv4s=start_ipv4s,
                    start_ipv6s=start_ipv6s,
                    local_link=local_link,
                    other_link=other_link,
                    action=OpenRRouteAction.INJECT.value,
                    count=count,
                    step=step_size,
                    description="Re-inject Open/R routes to restore original metrics",
                ),
            ],
        )
    )


def _validate_route_registry_policy_sources(
    *,
    baseline: t.Mapping[str, t.Mapping[str, object]] | None,
    expanded: t.Mapping[str, t.Mapping[str, object]] | None,
    expected_route_count: int,
    runtime_prefix_start_index: int,
    runtime_prefix_end_index: int,
) -> None:
    if baseline is None and expanded is None:
        return
    if baseline is None or expanded is None:
        raise ValueError(
            "baseline and expanded formulaic policy sources must be provided together"
        )
    if runtime_prefix_start_index != expected_route_count:
        raise ValueError("formulaic policy baseline must start at N")
    delta = runtime_prefix_end_index - runtime_prefix_start_index
    if delta != 100:
        raise ValueError("formulaic policy workload must use the N+100 window")
    if not baseline or set(baseline) != set(expanded):
        raise ValueError("baseline and expanded formulaic policy statements must match")
    geometry_fields = {
        "start_prefix",
        "prefix_step",
        "prefix_length",
        "parent_networks",
    }
    for statement in baseline:
        baseline_source = baseline[statement]
        expanded_source = expanded[statement]
        if any(
            baseline_source.get(field) != expanded_source.get(field)
            for field in geometry_fields
        ):
            raise ValueError(
                f"formulaic policy geometry differs for statement {statement}"
            )
        if baseline_source.get("count") != expected_route_count:
            raise ValueError(f"formulaic baseline count is not N for {statement}")
        if expanded_source.get("count") != expected_route_count + delta:
            raise ValueError(f"formulaic expanded count is not N+100 for {statement}")


def get_bgp_ebb_route_registry_runtime_update_playbook(
    device_name: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    expected_established_sessions: t.Optional[int] = None,
    profile: BgpPlusPlusProfile = BgpPlusPlusProfile.BGP_PLUS_PLUS_WITHOUT_OPEN_R,
    cpu_baseline: float = 6.0,
    memory_threshold: int = Gigabyte.GIG_5.value,
    cpu_util_terminate_on_error: bool = False,
    memory_terminate_on_error: bool = False,
    ebgp_peer_description: str = "EBGP",
    prefix_pool_regex: str = r"^PREFIX_POOL_IPV[46]_EBGP$",
    expected_prefix_pool_names: t.Sequence[str] = (
        "PREFIX_POOL_IPV4_EBGP",
        "PREFIX_POOL_IPV6_EBGP",
    ),
    exact_ebgp_peer_group_names: t.Sequence[str] = (
        RUNTIME_UPDATE_EXACT_PEER_GROUP_NAMES
    ),
    soak_time_seconds: int = 120,
    expected_route_count: int = 750,
    expected_route_count_histogram_by_afi: t.Optional[
        t.Mapping[str, t.Mapping[int, int]]
    ] = None,
    expanded_route_count_histogram_by_afi: t.Optional[
        t.Mapping[str, t.Mapping[int, int]]
    ] = None,
    peer_prefix_exclusion_blocks_by_pool: t.Optional[
        t.Mapping[str, t.Sequence[t.Mapping[str, object]]]
    ] = None,
    runtime_prefix_start_index: int = 750,
    runtime_prefix_end_index: int = 850,
    baseline_policy_path: str = "taac/test_bgp_policies/ebb_route_registry_prefix_list_750.json",
    expanded_policy_path: str = "taac/test_bgp_policies/ebb_route_registry_prefix_list_850.json",
    baseline_policy_prefix_sources: t.Mapping[str, t.Mapping[str, object]]
    | None = None,
    expanded_policy_prefix_sources: t.Mapping[str, t.Mapping[str, object]]
    | None = None,
    precheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    postcheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    exclude_bgp_mon: bool = True,
    characterization: CharacterizationConfig = DISABLED,
    characterization_gates: CharacterizationGates = NO_CHARACTERIZATION_GATES,
    bgp_mon_parent_network: str | None = None,
    ibgp_pnh_start_ipv4s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_start_ipv6s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_count: t.Optional[int] = None,
    ibgp_pnh_step: t.Optional[int] = None,
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
) -> Playbook:
    """
    Build CICD-EBB-12: Route-registry runtime update.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    This playbook tests BGP's handling of prefix-list runtime updates by:
    1. Setting up route registry prefix-list prerequisites
    2. Running standard prechecks + route count verification
    3. Dynamically adding/removing prefixes from prefix-lists via setRouteFilterPolicy
    4. Verifying route counts change accordingly without BGP restart

    Args:
        device_name: Name of the device under test
        peergroup_ibgp_v6: IPv6 iBGP peer group name for session checks
        peergroup_ibgp_v4: IPv4 iBGP peer group name for session checks
        expected_established_sessions: Optional positive established-session count
        profile: BGP++ profile (with or without Open/R)
        cpu_baseline: CPU baseline threshold for prechecks (default: 6.0)
        memory_threshold: Memory threshold in bytes (default: 5GB)
        cpu_util_terminate_on_error: Terminate test on CPU threshold breach
        memory_terminate_on_error: Terminate test on memory threshold breach
        ebgp_peer_description: Deprecated compatibility parameter; ignored
            because CICD-EBB-12 is locked to exact EB-FA peer-group names
        prefix_pool_regex: Anchored regex matching the IPv4 and IPv6 eBGP pools
        exact_ebgp_peer_group_names: Exact eBGP peer-group names in required
            IPv6, IPv4 order
        soak_time_seconds: Soak duration for BGP stability (default: 120s)
        expected_route_count: Expected baseline eBGP route count (default: 750)
        expected_route_count_histogram_by_afi: Optional exact baseline
            distribution for each address family
        expanded_route_count_histogram_by_afi: Optional exact expanded and
            restored distribution for each address family
        peer_prefix_exclusion_blocks_by_pool: Optional topology-authored sparse
            activation blocks keyed by IXIA prefix-pool name
        runtime_prefix_start_index: First test prefix index (default: 750)
        runtime_prefix_end_index: Last test prefix index (default: 850)
        baseline_policy_path: Policy that accepts only the baseline route set
        expanded_policy_path: Policy that also accepts the runtime-update slice
        precheck_thresholds: Custom precheck thresholds (uses defaults if None)
        postcheck_thresholds: Custom postcheck thresholds (uses defaults if None)

    Returns:
        Playbook configured for BGP route registry prefix-list runtime update testing
    """
    _validate_route_registry_policy_sources(
        baseline=baseline_policy_prefix_sources,
        expanded=expanded_policy_prefix_sources,
        expected_route_count=expected_route_count,
        runtime_prefix_start_index=runtime_prefix_start_index,
        runtime_prefix_end_index=runtime_prefix_end_index,
    )
    if precheck_thresholds is None:
        precheck_thresholds = get_precheck_thresholds()

    if postcheck_thresholds is None:
        postcheck_thresholds = get_postcheck_thresholds()

    # None intentionally preserves this generic builder's no-exact-cardinality
    # mode; zero is invalid. The topology-bound full-scale factory always
    # supplies its positive non-monitor session total.
    if expected_established_sessions is not None and (
        isinstance(expected_established_sessions, bool)
        or not isinstance(expected_established_sessions, int)
        or expected_established_sessions < 1
    ):
        raise ValueError("expected_established_sessions must be a positive integer")
    if not expected_prefix_pool_names or len(set(expected_prefix_pool_names)) != len(
        expected_prefix_pool_names
    ):
        raise ValueError("expected_prefix_pool_names must be nonempty and unique")
    if not exact_ebgp_peer_group_names or len(set(exact_ebgp_peer_group_names)) != len(
        exact_ebgp_peer_group_names
    ):
        raise ValueError("exact_ebgp_peer_group_names must be nonempty and unique")
    bgp_mon_scope = BgpMonScope(
        exclude=exclude_bgp_mon,
        parent_network=bgp_mon_parent_network,
    )
    parent_prefixes_to_ignore = bgp_mon_scope.ignore_prefixes() or []
    cpu_characterization, rss_delta = _characterization_profile_configs(
        PHASE_WORKLOAD, characterization, characterization_gates
    )
    runtime_update_checks = get_profile_checks(
        CheckProfile.RUNTIME_UPDATE,
        ProfileContext(
            peergroup_ibgp_v6=peergroup_ibgp_v6,
            peergroup_ibgp_v4=peergroup_ibgp_v4,
            precheck_thresholds=precheck_thresholds,
            postcheck_thresholds=postcheck_thresholds,
            cpu_baseline=cpu_baseline,
            expected_established_sessions=expected_established_sessions,
            check_ibgp_pnh=(profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R),
            ibgp_pnh_start_ipv4s=_optional_pnh_route_starts(ibgp_pnh_start_ipv4s),
            ibgp_pnh_start_ipv6s=_optional_pnh_route_starts(ibgp_pnh_start_ipv6s),
            ibgp_pnh_count=ibgp_pnh_count,
            ibgp_pnh_step=ibgp_pnh_step,
            bgp_mon=bgp_mon_scope,
            exact_ebgp_peer_group_names=tuple(exact_ebgp_peer_group_names),
            route_count_expected=(
                None
                if expected_route_count_histogram_by_afi is not None
                else expected_route_count
            ),
            route_count_histogram_by_afi=(expected_route_count_histogram_by_afi),
            cpu_characterization=cpu_characterization,
            rss_delta=rss_delta,
            precheck_convergence=precheck_convergence,
        ),
    )
    return Playbook(
        name="bgp_ebb_route_registry_runtime_update_playbook",
        setup_steps=create_route_registry_prefix_list_setup_steps(
            device_name=device_name,
            exact_peer_group_names=list(exact_ebgp_peer_group_names),
            prefix_start_index=runtime_prefix_start_index,
            prefix_end_index=runtime_prefix_end_index,
            prefix_pool_regex=prefix_pool_regex,
            expected_prefix_pool_names=expected_prefix_pool_names,
            baseline_policy_path=baseline_policy_path,
            baseline_policy_prefix_sources=baseline_policy_prefix_sources,
            verify_trigger_readback=True,
            verify_policy_readback=True,
            expected_route_count=(
                None
                if expected_route_count_histogram_by_afi is not None
                else expected_route_count
            ),
            expected_route_count_histogram_by_afi=(
                expected_route_count_histogram_by_afi
            ),
            convergence_soft_threshold_seconds=180,
            convergence_hard_timeout_seconds=300,
            convergence_poll_interval_seconds=5,
        ),
        prechecks=runtime_update_checks.prechecks,
        postchecks=runtime_update_checks.postchecks,
        snapshot_checks=runtime_update_checks.snapshot_checks,
        periodic_tasks=create_standard_periodic_tasks(
            device_name=device_name,
            memory_threshold=memory_threshold,
            cpu_util_terminate_on_error=cpu_util_terminate_on_error,
            memory_terminate_on_error=memory_terminate_on_error,
        ),
        stages=_characterized(
            [
                create_route_registry_runtime_update_stage(
                    device_name=device_name,
                    exact_peer_group_names=list(exact_ebgp_peer_group_names),
                    prefix_pool_regex=prefix_pool_regex,
                    prefix_start_index=runtime_prefix_start_index,
                    prefix_end_index=runtime_prefix_end_index,
                    expected_prefix_pool_names=expected_prefix_pool_names,
                    soak_time_seconds=soak_time_seconds,
                    baseline_route_count=expected_route_count,
                    baseline_route_count_histogram_by_afi=(
                        expected_route_count_histogram_by_afi
                    ),
                    expanded_route_count_histogram_by_afi=(
                        expanded_route_count_histogram_by_afi
                    ),
                    peer_prefix_exclusion_blocks_by_pool=(
                        peer_prefix_exclusion_blocks_by_pool
                    ),
                    convergence_soft_threshold_seconds=180,
                    convergence_hard_timeout_seconds=300,
                    convergence_poll_interval_seconds=5,
                    expanded_policy_path=expanded_policy_path,
                    baseline_policy_path=baseline_policy_path,
                    expanded_policy_prefix_sources=expanded_policy_prefix_sources,
                    baseline_policy_prefix_sources=baseline_policy_prefix_sources,
                    verify_trigger_readback=True,
                    verify_policy_readback=True,
                    expected_established_sessions=expected_established_sessions,
                    parent_prefixes_to_ignore=parent_prefixes_to_ignore,
                )
            ],
            playbook_name="bgp_ebb_route_registry_runtime_update_playbook",
            phase=PHASE_WORKLOAD,
            device_name=device_name,
            config=characterization,
        ),
        cleanup_steps=[
            create_route_registry_cleanup_step(
                device_name=device_name,
                prefix_pool_names=expected_prefix_pool_names,
                prefix_start_index=runtime_prefix_start_index,
                prefix_end_index=runtime_prefix_end_index,
                expanded_policy_path=expanded_policy_path,
                expanded_policy_prefix_sources=expanded_policy_prefix_sources,
                expected_route_count=(
                    None
                    if expanded_route_count_histogram_by_afi is not None
                    else expected_route_count
                    + runtime_prefix_end_index
                    - runtime_prefix_start_index
                ),
                expected_route_count_histogram_by_afi=(
                    expanded_route_count_histogram_by_afi
                ),
                peer_prefix_exclusion_blocks_by_pool=(
                    peer_prefix_exclusion_blocks_by_pool
                ),
                ebgp_peer_description=ebgp_peer_description,
                exact_peer_group_names=list(exact_ebgp_peer_group_names),
                expected_established_sessions=expected_established_sessions,
                parent_prefixes_to_ignore=parent_prefixes_to_ignore,
            ),
        ],
    )


def get_bgp_ebb_multipath_group_oscillation_playbook(
    device_name: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    expected_established_sessions: int = 0,
    profile: BgpPlusPlusProfile = BgpPlusPlusProfile.BGP_PLUS_PLUS_WITHOUT_OPEN_R,
    cpu_baseline: float = 8.0,
    memory_threshold: int = Gigabyte.GIG_5.value,
    cpu_util_terminate_on_error: bool = False,
    memory_terminate_on_error: bool = False,
    ipv4_peer_regex: str = ".*IPV4_EBGP$",
    ipv6_peer_regex: str = ".*IPV6_EBGP$",
    ipv4_session_count: int = 140,
    ipv6_session_count: int = 140,
    test_duration_seconds: int = 1800,
    oscillation_interval_seconds: int = 280,
    min_peers_to_stop: int = 1,
    max_peers_to_stop: int = 11,
    cycle_count: int | None = None,
    expected_min_baseline_width: t.Optional[int] = None,
    expected_max_baseline_width: t.Optional[int] = None,
    min_multipath_width: t.Optional[int] = None,
    precheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    postcheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    exclude_bgp_mon: bool = True,
    characterization: CharacterizationConfig = DISABLED,
    characterization_gates: CharacterizationGates = NO_CHARACTERIZATION_GATES,
    bgp_mon_parent_network: str | None = None,
    ibgp_pnh_start_ipv4s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_start_ipv6s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_count: t.Optional[int] = None,
    ibgp_pnh_step: t.Optional[int] = None,
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
) -> Playbook:
    """
    Build CICD-EBB-09: Multipath-group oscillation.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    Test Case 5.2.4: BGP Instability - Multipath Group Oscillations

    This playbook tests BGP stability during multipath group oscillations by:
    1. Setting up BGP instability prerequisites
    2. Running standard prechecks
    3. Measuring the live multipath group width as the baseline
    4. Fluctuating multipath groups by deactivating exact IXIA eBGP rows
    5. Verifying multipath groups reduce/restore relative to the measured baseline
    6. Running standard postchecks (no convergence check)

    Args:
        device_name: Name of the device under test
        peergroup_ibgp_v6: IPv6 iBGP peer group name for session checks
        peergroup_ibgp_v4: IPv4 iBGP peer group name for session checks
        expected_established_sessions: Expected number of established BGP sessions
        profile: BGP++ profile (with or without Open/R)
        cpu_baseline: CPU baseline threshold for prechecks (default: 8.0)
        memory_threshold: Memory threshold in bytes (default: 5GB)
        cpu_util_terminate_on_error: Terminate test on CPU threshold breach
        memory_terminate_on_error: Terminate test on memory threshold breach
        ipv4_peer_regex: Regex to match IPv4 eBGP peers (default: ".*IPV4_EBGP$")
        ipv6_peer_regex: Regex to match IPv6 eBGP peers (default: ".*IPV6_EBGP$")
        ipv4_session_count: Number of IPv4 eBGP sessions on the IXIA side
            (default: 140). Used only for peer-selection indexing — NOT assumed to
            equal the DUT-side multipath group width, which is measured live.
        ipv6_session_count: Number of IPv6 eBGP sessions on the IXIA side.
        test_duration_seconds: Total oscillation test duration (default: 1800s)
        oscillation_interval_seconds: Interval between oscillations (default: 280s)
        min_peers_to_stop: Minimum peers to deactivate per cycle (default: 1)
        max_peers_to_stop: Maximum peers to deactivate per cycle (default: 11)
        cycle_count: Optional cycle count for a bounded validation run. The
            cataloged playbook uses six cycles when this value is not set.
        expected_min_baseline_width: Optional sanity lower bound on the measured
            multipath width. Discovery fails if the measurement is below.
        expected_max_baseline_width: Optional sanity upper bound.
        min_multipath_width: Floor for distribution scan (default None, delegates downstream).
        precheck_thresholds: Custom precheck thresholds (uses defaults if None)
        postcheck_thresholds: Custom postcheck thresholds (uses defaults if None)
        exclude_bgp_mon: Exclude the BGP-MON parent prefix from session
            inventory checks, including the recovered-state cleanup gate.
        bgp_mon_parent_network: Bound topology BGP-MON parent network.

    Returns:
        Playbook configured for BGP multipath group oscillation testing
    """
    if precheck_thresholds is None:
        precheck_thresholds = get_precheck_thresholds()

    if postcheck_thresholds is None:
        postcheck_thresholds = get_postcheck_thresholds()

    bgp_mon_scope = BgpMonScope(
        exclude=exclude_bgp_mon,
        parent_network=bgp_mon_parent_network,
    )

    # Same phase as the _characterized() bracket below: the bracket writes
    # these jq vars and these configs read them back.
    cpu_characterization, rss_delta = _characterization_profile_configs(
        PHASE_WORKLOAD, characterization, characterization_gates
    )
    osc_checks = get_profile_checks(
        CheckProfile.OSCILLATION,
        ProfileContext(
            peergroup_ibgp_v6=peergroup_ibgp_v6,
            peergroup_ibgp_v4=peergroup_ibgp_v4,
            precheck_thresholds=precheck_thresholds,
            postcheck_thresholds=postcheck_thresholds,
            expected_established_sessions=expected_established_sessions,
            cpu_baseline=cpu_baseline,
            check_ibgp_pnh=(profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R),
            ibgp_pnh_start_ipv4s=_optional_pnh_route_starts(ibgp_pnh_start_ipv4s),
            ibgp_pnh_start_ipv6s=_optional_pnh_route_starts(ibgp_pnh_start_ipv6s),
            ibgp_pnh_count=ibgp_pnh_count,
            ibgp_pnh_step=ibgp_pnh_step,
            bgp_mon=bgp_mon_scope,
            snapshot_skip_flap=True,
            snapshot_skip_uptime=True,
            cpu_characterization=cpu_characterization,
            rss_delta=rss_delta,
            precheck_convergence=precheck_convergence,
        ),
    )
    playbook_name = "bgp_ebb_multipath_group_oscillation_playbook"
    return create_dice_unified_churn_playbook(
        spec=multipath_churn_spec(
            playbook_name=playbook_name,
            device=device_name,
            setup_steps=create_bgp_instability_setup_steps(device_name=device_name),
            prechecks=osc_checks.prechecks,
            postchecks=osc_checks.postchecks,
            snapshot_checks=osc_checks.snapshot_checks,
            periodic_tasks=create_standard_periodic_tasks(
                device_name=device_name,
                memory_threshold=memory_threshold,
                cpu_util_terminate_on_error=cpu_util_terminate_on_error,
                memory_terminate_on_error=memory_terminate_on_error,
            ),
            action_factory=lambda: _characterized(
                [
                    create_multipath_group_oscillation_stage(
                        hostname=device_name,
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
                    ),
                ],
                playbook_name=playbook_name,
                phase=PHASE_WORKLOAD,
                device_name=device_name,
                config=characterization,
            ),
            cleanup_steps=create_multipath_group_oscillation_cleanup_steps(
                ipv4_peer_regex=ipv4_peer_regex,
                ipv6_peer_regex=ipv6_peer_regex,
                ipv4_session_count_to_restore=ipv4_session_count,
                ipv6_session_count_to_restore=ipv6_session_count,
                expected_established_sessions=expected_established_sessions,
                convergence_wait_seconds=oscillation_interval_seconds // 2,
                parent_prefixes_to_ignore=bgp_mon_scope.ignore_prefixes(),
            ),
        )
    )


def _ebb_drained_prefix_descriptors(
    prefix_end_index: int,
    prefix_start_index: int = 0,
    prefix_pool_regex: str = ".*EBGP.*",
) -> t.List[t.Dict[str, t.Any]]:
    """Descriptors for the eBGP prefixes a FAUU drain touches.

    Thin wrapper over the topology helper, which owns the definition so the
    scale TestConfig builds the identical window. Local import keeps the
    topology constants off this module's import path.

    Args:
        prefix_end_index: Exclusive end of the drained window.
        prefix_start_index: Inclusive start of the drained window.
        prefix_pool_regex: The same regex the drain uses to select IXIA pools,
            so a single-AFI drain does not demand coverage of the other pool.

    Returns:
        One descriptor per matching address family.
    """
    from taac.abstractions.topologies.ebb_full_scale import (
        ebb_drained_prefix_descriptors,
    )

    return ebb_drained_prefix_descriptors(
        prefix_end_index, prefix_start_index, prefix_pool_regex
    )


def get_bgp_ebb_fauu_drain_undrain_playbook(
    device_name: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    expected_established_sessions: int = 0,
    expected_peer_identity: t.Mapping[str, str] | None = None,
    profile: BgpPlusPlusProfile = BgpPlusPlusProfile.BGP_PLUS_PLUS_WITHOUT_OPEN_R,
    precheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    memory_threshold: int = Gigabyte.GIG_5.value,
    cpu_util_terminate_on_error: bool = False,
    memory_terminate_on_error: bool = False,
    prefix_pool_regex: str = ".*EBGP.*",
    prefix_end_index: int = 96,
    tcp_dump_capture_interface_ebgp: str = "",
    tcp_dump_capture_interface_bgpmon: str | None = None,
    tcp_dump_capture_interface_ibgp: str | None = None,
    soak_time_seconds: int = 300,
    exclude_bgp_mon: bool = True,
    bgp_mon_parent_network: str | None = None,
    characterization: CharacterizationConfig = DISABLED,
    characterization_gates: CharacterizationGates = NO_CHARACTERIZATION_GATES,
    tcp_dump_capture_interfaces_ibgp: t.Sequence[str] | None = None,
    ibgp_pnh_start_ipv4s: t.Sequence[str] | None = None,
    ibgp_pnh_start_ipv6s: t.Sequence[str] | None = None,
    ibgp_pnh_count: int | None = None,
    ibgp_pnh_step: int | None = None,
    require_stable_restoration_baseline: bool = False,
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
) -> Playbook:
    """
    Build CICD-EBB-13: FAUU drain and undrain.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    This playbook tests BGP convergence during FAUU (FA Drain/Undrain)
    drain/undrain operations with IXIA-side attribute changes (local_pref + origin).
    Convergence limit is 5 minutes (hardcoded in stage definition).

    Args:
        device_name: Name of the device under test
        peergroup_ibgp_v6: IPv6 iBGP peer group name for session checks
        peergroup_ibgp_v4: IPv4 iBGP peer group name for session checks
        expected_established_sessions: Expected number of established BGP sessions
        profile: BGP++ profile (with or without Open/R)
        precheck_thresholds: Custom precheck thresholds (uses defaults if None)
        memory_threshold: Memory threshold in bytes (default: 5GB)
        cpu_util_terminate_on_error: Terminate test on CPU threshold breach
        memory_terminate_on_error: Terminate test on memory threshold breach
        prefix_pool_regex: Regex to match eBGP prefix pools (default: ".*EBGP.*")
        prefix_end_index: Ending prefix index (default: 96)
        tcp_dump_capture_interface_ebgp: eBGP interface for PCAP capture
        tcp_dump_capture_interface_bgpmon: Legacy auxiliary interface input; accepted but ignored
        tcp_dump_capture_interface_ibgp: Legacy single iBGP capture interface; mutually exclusive with the plural input.
        tcp_dump_capture_interfaces_ibgp: All iBGP capture interfaces; one preserves legacy capture identities, multiple use ordered suffixes.
        ibgp_pnh_start_ipv4s: Optional topology-resolved IPv4 PNH range starts.
        ibgp_pnh_start_ipv6s: Optional topology-resolved IPv6 PNH range starts.
        ibgp_pnh_count: Optional PNH count per range.
        ibgp_pnh_step: Optional PNH address stride.
        soak_time_seconds: Soak time in seconds (default: 300)

    Returns:
        Playbook configured for BGP FAUU drain/undrain testing
    """
    cpu_characterization, rss_delta = _characterization_profile_configs(
        PHASE_WORKLOAD, characterization, characterization_gates
    )
    drain_checks = get_profile_checks(
        CheckProfile.DRAIN_UNDRAIN,
        ProfileContext(
            peergroup_ibgp_v6=peergroup_ibgp_v6,
            peergroup_ibgp_v4=peergroup_ibgp_v4,
            precheck_thresholds=precheck_thresholds,
            expected_established_sessions=expected_established_sessions,
            bgp_mon=BgpMonScope(
                exclude=exclude_bgp_mon,
                parent_network=bgp_mon_parent_network,
            ),
            check_ibgp_pnh=(profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R),
            ibgp_pnh_start_ipv4s=_optional_pnh_route_starts(ibgp_pnh_start_ipv4s),
            ibgp_pnh_start_ipv6s=_optional_pnh_route_starts(ibgp_pnh_start_ipv6s),
            ibgp_pnh_count=ibgp_pnh_count,
            ibgp_pnh_step=ibgp_pnh_step,
            cpu_characterization=cpu_characterization,
            rss_delta=rss_delta,
            precheck_convergence=precheck_convergence,
        ),
    )
    return Playbook(
        name="bgp_ebb_fauu_drain_undrain_playbook",
        setup_steps=create_bgp_instability_setup_steps(device_name=device_name),
        prechecks=drain_checks.prechecks,
        postchecks=drain_checks.postchecks,
        snapshot_checks=drain_checks.snapshot_checks,
        periodic_tasks=create_standard_periodic_tasks(
            device_name=device_name,
            memory_threshold=memory_threshold,
            cpu_util_terminate_on_error=cpu_util_terminate_on_error,
            memory_terminate_on_error=memory_terminate_on_error,
        ),
        stages=_characterized(
            [
                create_fauu_drain_undrain_stage(
                    device_name=device_name,
                    prefix_pool_regex=prefix_pool_regex,
                    prefix_end_index=prefix_end_index,
                    tcp_dump_capture_interface_ebgp=tcp_dump_capture_interface_ebgp,
                    tcp_dump_capture_interface_ibgp=tcp_dump_capture_interface_ibgp,
                    tcp_dump_capture_interfaces_ibgp=tcp_dump_capture_interfaces_ibgp,
                    soak_time_seconds=soak_time_seconds,
                    require_stable_restoration_baseline=(
                        require_stable_restoration_baseline
                    ),
                    expected_established_sessions=expected_established_sessions,
                    expected_peer_addresses=(
                        tuple(sorted(expected_peer_identity))
                        if expected_peer_identity is not None
                        else None
                    ),
                    drained_prefix_descriptors=_ebb_drained_prefix_descriptors(
                        prefix_end_index, prefix_pool_regex=prefix_pool_regex
                    ),
                )
            ],
            playbook_name="bgp_ebb_fauu_drain_undrain_playbook",
            phase=PHASE_WORKLOAD,
            device_name=device_name,
            config=characterization,
        ),
    )


def get_bgp_ebb_plane_drain_undrain_playbook(
    device_name: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    expected_established_sessions: int = 0,
    profile: BgpPlusPlusProfile = BgpPlusPlusProfile.BGP_PLUS_PLUS_WITHOUT_OPEN_R,
    precheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    memory_threshold: int = Gigabyte.GIG_5.value,
    cpu_util_terminate_on_error: bool = False,
    memory_terminate_on_error: bool = False,
    prefix_pool_regex: str = ".*IBGP.*PLANE_.*",
    tcp_dump_capture_interface_ebgp: str = "",
    tcp_dump_capture_interface_bgpmon: str | None = None,
    tcp_dump_capture_interface_ibgp: str = "",
    soak_time_seconds: int = 1200,
    exclude_bgp_mon: bool = True,
    bgp_mon_parent_network: str | None = None,
    characterization: CharacterizationConfig = DISABLED,
    characterization_gates: CharacterizationGates = NO_CHARACTERIZATION_GATES,
    quiescence_window_seconds: int = 30,
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
    tcp_dump_capture_interfaces_ibgp: t.Sequence[str] | None = None,
    ibgp_pnh_start_ipv4s: t.Sequence[str] | None = None,
    ibgp_pnh_start_ipv6s: t.Sequence[str] | None = None,
    ibgp_pnh_count: int | None = None,
    ibgp_pnh_step: int | None = None,
    ebb14_origin_targets: t.Sequence[t.Mapping[str, t.Any]] = (),
) -> Playbook:
    """
    Build CICD-EBB-14: Plane drain and undrain.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    Legacy mode runs separate concurrent IXIA and DUT branches. Nonempty
    ebb14_origin_targets select one coordinated FY27 transition per phase over
    all eight pools, with three-interface capture brackets and full soak holds.
    The Playbook installs FY27 cleanup for exact policy/ORIGIN restoration.
    Convergence gates retain their 600-second limit.

    Args:
        device_name: Name of the device under test
        peergroup_ibgp_v6: IPv6 iBGP peer group name for session checks
        peergroup_ibgp_v4: IPv4 iBGP peer group name for session checks
        expected_established_sessions: Expected number of established BGP sessions
        profile: BGP++ profile (with or without Open/R)
        precheck_thresholds: Custom precheck thresholds (uses defaults if None)
        memory_threshold: Memory threshold in bytes (default: 5GB)
        cpu_util_terminate_on_error: Terminate test on CPU threshold breach
        memory_terminate_on_error: Terminate test on memory threshold breach
        prefix_pool_regex: Regex to match iBGP prefix pools (default: ".*IBGP.*PLANE_.*")
        tcp_dump_capture_interface_ebgp: eBGP interface for PCAP capture
        tcp_dump_capture_interface_bgpmon: Legacy auxiliary interface input; accepted but ignored
        tcp_dump_capture_interface_ibgp: iBGP interface for PCAP capture
        soak_time_seconds: Soak time in seconds (default: 1200)
        quiescence_window_seconds: Counter-based convergence poll stability
            floor in seconds (default: 30s)
        tcp_dump_capture_interfaces_ibgp: All iBGP capture interfaces; one preserves legacy capture identities, multiple use ordered suffixes. Mutually exclusive with the singular input.
        ibgp_pnh_start_ipv4s: Optional topology-resolved IPv4 PNH range starts.
        ibgp_pnh_start_ipv6s: Optional topology-resolved IPv6 PNH range starts.
        ibgp_pnh_count: Optional PNH count per range.
        ibgp_pnh_step: Optional PNH address stride.
        ebb14_origin_targets: Compiled declarations for eight FY27 100x1000
            pools. Requires the canonical all-plane selector and the eBGP plus
            both iBGP capture interfaces. Empty retains the legacy mode.

    Returns:
        Plane drain/undrain Playbook with six stages, capture brackets and
        exact restoration checks; full FY27 targets also install cleanup.
    """
    cpu_characterization, rss_delta = _characterization_profile_configs(
        PHASE_WORKLOAD, characterization, characterization_gates
    )
    drain_checks = get_profile_checks(
        CheckProfile.DRAIN_UNDRAIN,
        ProfileContext(
            peergroup_ibgp_v6=peergroup_ibgp_v6,
            peergroup_ibgp_v4=peergroup_ibgp_v4,
            precheck_thresholds=precheck_thresholds,
            expected_established_sessions=expected_established_sessions,
            bgp_mon=BgpMonScope(
                exclude=exclude_bgp_mon,
                parent_network=bgp_mon_parent_network,
            ),
            check_ibgp_pnh=(profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R),
            ibgp_pnh_start_ipv4s=_optional_pnh_route_starts(ibgp_pnh_start_ipv4s),
            ibgp_pnh_start_ipv6s=_optional_pnh_route_starts(ibgp_pnh_start_ipv6s),
            ibgp_pnh_count=ibgp_pnh_count,
            ibgp_pnh_step=ibgp_pnh_step,
            cpu_characterization=cpu_characterization,
            rss_delta=rss_delta,
            precheck_convergence=precheck_convergence,
        ),
    )
    return Playbook(
        name="bgp_ebb_plane_drain_undrain_playbook",
        setup_steps=create_bgp_instability_setup_steps(device_name=device_name),
        prechecks=drain_checks.prechecks,
        postchecks=drain_checks.postchecks,
        snapshot_checks=drain_checks.snapshot_checks,
        cleanup_steps=(
            [create_ebb14_fy27_phase_step(device_name, "cleanup", ebb14_origin_targets)]
            if ebb14_origin_targets
            else None
        ),
        periodic_tasks=create_standard_periodic_tasks(
            device_name=device_name,
            memory_threshold=memory_threshold,
            cpu_util_terminate_on_error=cpu_util_terminate_on_error,
            memory_terminate_on_error=memory_terminate_on_error,
        ),
        stages=_characterized(
            [
                *create_plane_drain_undrain_stage(
                    device_name=device_name,
                    prefix_pool_regex=prefix_pool_regex,
                    tcp_dump_capture_interface_ebgp=tcp_dump_capture_interface_ebgp,
                    tcp_dump_capture_interface_ibgp=tcp_dump_capture_interface_ibgp,
                    tcp_dump_capture_interfaces_ibgp=tcp_dump_capture_interfaces_ibgp,
                    ebb14_origin_targets=ebb14_origin_targets,
                    soak_time_seconds=soak_time_seconds,
                    quiescence_window_seconds=quiescence_window_seconds,
                )
            ],
            playbook_name="bgp_ebb_plane_drain_undrain_playbook",
            phase=PHASE_WORKLOAD,
            device_name=device_name,
            config=characterization,
        ),
    )


def get_bgp_ebb_longevity_playbook(
    device_name: str,
    duration: int,
    community_churn_frequency: int = 60,
    postcheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    exclude_bgp_mon: bool = True,
    characterization: CharacterizationConfig = DISABLED,
    characterization_gates: CharacterizationGates = NO_CHARACTERIZATION_GATES,
    bgp_mon_parent_network: str | None = None,
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
) -> Playbook:
    """
    Build CICD-EBB-15: Longevity.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    Runs a long-duration soak with IN-STAGE community churn (add/remove every
    ``community_churn_frequency`` seconds, each cycle returning the RIB to
    baseline) followed by a quiesce window, after which the SOAK_NO_PRECHECK
    post-checks run on the quiesced device. Churn is in-stage (not background
    ``periodic_tasks``) so it ends before the post-checks rather than racing
    them.

    Args:
        device_name: Target device hostname
        duration: Soak duration in seconds
        community_churn_frequency: Seconds between community add/remove cycles
        postcheck_thresholds: Hardware capacity thresholds for postchecks
        exclude_bgp_mon: Exclude BGP MON peers from session / snapshot checks

    Returns:
        Playbook configured for BGP longevity soak testing
    """
    bgp_mon_scope = BgpMonScope(
        exclude=exclude_bgp_mon,
        parent_network=bgp_mon_parent_network,
    )
    # SOAK_NO_PRECHECK has no prechecks (the prechecks field is left unset).
    # Same phase as the _characterized() bracket below: the bracket writes
    # these jq vars and these configs read them back.
    cpu_characterization, rss_delta = _characterization_profile_configs(
        PHASE_SOAK, characterization, characterization_gates
    )
    soak_checks = get_profile_checks(
        CheckProfile.SOAK_NO_PRECHECK,
        ProfileContext(
            postcheck_thresholds=postcheck_thresholds,
            check_bgp_convergence=False,
            bgp_mon=bgp_mon_scope,
            cpu_characterization=cpu_characterization,
            rss_delta=rss_delta,
            precheck_convergence=precheck_convergence,
        ),
    )
    playbook_name = "bgp_ebb_longevity_playbook"
    return create_dice_unified_churn_playbook(
        spec=longevity_churn_spec(
            playbook_name=playbook_name,
            device=device_name,
            setup_steps=create_bgp_instability_setup_steps(device_name=device_name),
            prechecks=(),
            postchecks=soak_checks.postchecks,
            snapshot_checks=soak_checks.snapshot_checks,
            periodic_tasks=(),
            action_factory=lambda: _characterized(
                [
                    create_longevity_churn_stage(
                        test_duration_seconds=duration,
                        churn_interval_seconds=community_churn_frequency,
                    )
                ],
                playbook_name=playbook_name,
                phase=PHASE_SOAK,
                device_name=device_name,
                config=characterization,
            ),
        )
    )


def get_bgp_ebb_ebgp_route_oscillation_playbook(
    device_name: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    expected_established_sessions: int = 0,
    profile: BgpPlusPlusProfile = BgpPlusPlusProfile.BGP_PLUS_PLUS_WITHOUT_OPEN_R,
    cpu_baseline: float = 8.0,
    memory_threshold: int = Gigabyte.GIG_5.value,
    cpu_util_terminate_on_error: bool = False,
    memory_terminate_on_error: bool = False,
    prefix_pool_regex: str = r"^PREFIX_POOL_IPV[46]_EBGP$",
    expected_prefix_pool_names: t.Sequence[str] = (
        "PREFIX_POOL_IPV4_EBGP",
        "PREFIX_POOL_IPV6_EBGP",
    ),
    prefix_pool_names_by_afi: t.Mapping[str, str] | None = None,
    prefix_start_index: int = 0,
    prefix_end_index: int = 750,
    advertise_transition_soft_threshold_seconds: float | None = None,
    precheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    postcheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    expected_peer_identity: t.Optional[t.Dict[str, str]] = None,
    parent_prefixes_to_ignore: t.Optional[t.List[str]] = None,
    exclude_bgp_mon: bool = True,
    characterization: CharacterizationConfig = DISABLED,
    characterization_gates: CharacterizationGates = NO_CHARACTERIZATION_GATES,
    bgp_mon_parent_network: str | None = None,
    ibgp_pnh_start_ipv4s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_start_ipv6s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_count: t.Optional[int] = None,
    ibgp_pnh_step: t.Optional[int] = None,
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
) -> Playbook:
    """
    Build CICD-EBB-05: eBGP route oscillation.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    This playbook tests BGP stability during eBGP route advertisement/withdrawal
    oscillations by repeatedly advertising and withdrawing prefixes from eBGP peers.
    """
    if precheck_thresholds is None:
        precheck_thresholds = get_precheck_thresholds()

    if postcheck_thresholds is None:
        postcheck_thresholds = get_postcheck_thresholds()

    bgp_mon_scope = BgpMonScope(
        exclude=exclude_bgp_mon,
        parent_network=bgp_mon_parent_network,
    )
    all_parent_prefixes_to_ignore = _all_parent_prefixes_to_ignore(
        parent_prefixes_to_ignore,
        bgp_mon_scope,
    )

    # Same phase as the _characterized() bracket below: the bracket writes
    # these jq vars and these configs read them back.
    cpu_characterization, rss_delta = _characterization_profile_configs(
        PHASE_WORKLOAD, characterization, characterization_gates
    )
    osc_checks = get_profile_checks(
        CheckProfile.OSCILLATION,
        ProfileContext(
            peergroup_ibgp_v6=peergroup_ibgp_v6,
            peergroup_ibgp_v4=peergroup_ibgp_v4,
            precheck_thresholds=precheck_thresholds,
            postcheck_thresholds=postcheck_thresholds,
            expected_established_sessions=expected_established_sessions,
            cpu_baseline=cpu_baseline,
            check_ibgp_pnh=(profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R),
            ibgp_pnh_start_ipv4s=_optional_pnh_route_starts(ibgp_pnh_start_ipv4s),
            ibgp_pnh_start_ipv6s=_optional_pnh_route_starts(ibgp_pnh_start_ipv6s),
            ibgp_pnh_count=ibgp_pnh_count,
            ibgp_pnh_step=ibgp_pnh_step,
            expected_peer_identity=expected_peer_identity,
            bgp_mon=bgp_mon_scope,
            parent_prefixes_to_ignore=all_parent_prefixes_to_ignore,
            cpu_characterization=cpu_characterization,
            rss_delta=rss_delta,
            precheck_convergence=precheck_convergence,
        ),
    )
    playbook_name = "bgp_ebb_ebgp_route_oscillation_playbook"
    return create_dice_unified_churn_playbook(
        spec=route_churn_spec(
            playbook_name=playbook_name,
            device=device_name,
            setup_steps=create_bgp_instability_setup_steps(device_name=device_name),
            prechecks=osc_checks.prechecks,
            postchecks=osc_checks.postchecks,
            snapshot_checks=osc_checks.snapshot_checks,
            periodic_tasks=create_standard_periodic_tasks(
                device_name=device_name,
                memory_threshold=memory_threshold,
                cpu_util_terminate_on_error=cpu_util_terminate_on_error,
                memory_terminate_on_error=memory_terminate_on_error,
            ),
            action_factory=lambda: _characterized(
                [
                    create_route_churn_stage(
                        hostname=device_name,
                        route_churn=RouteChurn.from_step_params(
                            {
                                "scenario_id": "bgp_ebb_ebgp_route_oscillation",
                                "prefix_pool_regex": prefix_pool_regex,
                                "expected_prefix_pool_names": (
                                    expected_prefix_pool_names
                                ),
                                "prefix_pool_names_by_afi": (prefix_pool_names_by_afi),
                                "expected_established_sessions": (
                                    expected_established_sessions
                                ),
                                "prefix_start_index": prefix_start_index,
                                "prefix_end_index": prefix_end_index,
                                "advertise_transition_soft_threshold_seconds": (
                                    advertise_transition_soft_threshold_seconds
                                ),
                                "test_duration_seconds": 3600,
                                "withdraw_time": 60,
                                "readvertise_time": 60,
                                "parent_prefixes_to_ignore": (
                                    all_parent_prefixes_to_ignore
                                ),
                            }
                        ),
                        description=(
                            "Run validated dual-stack eBGP route oscillations"
                        ),
                    )
                ],
                playbook_name=playbook_name,
                phase=PHASE_WORKLOAD,
                device_name=device_name,
                config=characterization,
            ),
        )
    )


def get_bgp_ebb_ibgp_route_oscillation_playbook(
    device_name: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    expected_established_sessions: int = 0,
    profile: BgpPlusPlusProfile = BgpPlusPlusProfile.BGP_PLUS_PLUS_WITHOUT_OPEN_R,
    cpu_baseline: float = 8.0,
    memory_threshold: int = Gigabyte.GIG_5.value,
    cpu_util_terminate_on_error: bool = False,
    memory_terminate_on_error: bool = False,
    prefix_pool_regex: str = r"^PREFIX_POOL_IBGP_IPV[46]_PLANE_[1-4]_REMOTE_EB$",
    expected_prefix_pool_names: t.Sequence[str] = (
        "PREFIX_POOL_IBGP_IPV4_PLANE_1_REMOTE_EB",
        "PREFIX_POOL_IBGP_IPV4_PLANE_2_REMOTE_EB",
        "PREFIX_POOL_IBGP_IPV4_PLANE_3_REMOTE_EB",
        "PREFIX_POOL_IBGP_IPV4_PLANE_4_REMOTE_EB",
        "PREFIX_POOL_IBGP_IPV6_PLANE_1_REMOTE_EB",
        "PREFIX_POOL_IBGP_IPV6_PLANE_2_REMOTE_EB",
        "PREFIX_POOL_IBGP_IPV6_PLANE_3_REMOTE_EB",
        "PREFIX_POOL_IBGP_IPV6_PLANE_4_REMOTE_EB",
    ),
    prefix_start_index: int = 0,
    prefix_end_index: int = 750,
    advertise_transition_soft_threshold_seconds: float | None = None,
    transition_hard_timeout_seconds: float | None = None,
    precheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    postcheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    expected_peer_identity: t.Optional[t.Dict[str, str]] = None,
    parent_prefixes_to_ignore: t.Optional[t.List[str]] = None,
    exclude_bgp_mon: bool = True,
    characterization: CharacterizationConfig = DISABLED,
    characterization_gates: CharacterizationGates = NO_CHARACTERIZATION_GATES,
    bgp_mon_parent_network: str | None = None,
    ibgp_pnh_start_ipv4s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_start_ipv6s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_count: t.Optional[int] = None,
    ibgp_pnh_step: t.Optional[int] = None,
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
) -> Playbook:
    """
    Build CICD-EBB-06: iBGP route oscillation.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    This playbook tests BGP stability during iBGP route advertisement/withdrawal
    oscillations by repeatedly advertising and withdrawing prefixes from iBGP peers.
    """
    if precheck_thresholds is None:
        precheck_thresholds = get_precheck_thresholds()

    if postcheck_thresholds is None:
        postcheck_thresholds = get_postcheck_thresholds()

    bgp_mon_scope = BgpMonScope(
        exclude=exclude_bgp_mon,
        parent_network=bgp_mon_parent_network,
    )
    all_parent_prefixes_to_ignore = _all_parent_prefixes_to_ignore(
        parent_prefixes_to_ignore,
        bgp_mon_scope,
    )

    # Same phase as the _characterized() bracket below: the bracket writes
    # these jq vars and these configs read them back.
    cpu_characterization, rss_delta = _characterization_profile_configs(
        PHASE_WORKLOAD, characterization, characterization_gates
    )
    osc_checks = get_profile_checks(
        CheckProfile.OSCILLATION,
        ProfileContext(
            peergroup_ibgp_v6=peergroup_ibgp_v6,
            peergroup_ibgp_v4=peergroup_ibgp_v4,
            precheck_thresholds=precheck_thresholds,
            postcheck_thresholds=postcheck_thresholds,
            expected_established_sessions=expected_established_sessions,
            cpu_baseline=cpu_baseline,
            check_ibgp_pnh=(profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R),
            ibgp_pnh_start_ipv4s=_optional_pnh_route_starts(ibgp_pnh_start_ipv4s),
            ibgp_pnh_start_ipv6s=_optional_pnh_route_starts(ibgp_pnh_start_ipv6s),
            ibgp_pnh_count=ibgp_pnh_count,
            ibgp_pnh_step=ibgp_pnh_step,
            expected_peer_identity=expected_peer_identity,
            bgp_mon=bgp_mon_scope,
            parent_prefixes_to_ignore=all_parent_prefixes_to_ignore,
            cpu_characterization=cpu_characterization,
            rss_delta=rss_delta,
            precheck_convergence=precheck_convergence,
        ),
    )
    playbook_name = "bgp_ebb_ibgp_route_oscillation_playbook"
    return create_dice_unified_churn_playbook(
        spec=route_churn_spec(
            playbook_name=playbook_name,
            device=device_name,
            setup_steps=create_bgp_instability_setup_steps(device_name=device_name),
            prechecks=osc_checks.prechecks,
            postchecks=osc_checks.postchecks,
            snapshot_checks=osc_checks.snapshot_checks,
            periodic_tasks=create_standard_periodic_tasks(
                device_name=device_name,
                memory_threshold=memory_threshold,
                cpu_util_terminate_on_error=cpu_util_terminate_on_error,
                memory_terminate_on_error=memory_terminate_on_error,
            ),
            action_factory=lambda: _characterized(
                [
                    create_route_churn_stage(
                        hostname=device_name,
                        route_churn=RouteChurn.from_step_params(
                            {
                                "scenario_id": EBB_IBGP_ROUTE_OSCILLATION_SCENARIO_ID,
                                "prefix_pool_regex": prefix_pool_regex,
                                "expected_prefix_pool_names": (
                                    expected_prefix_pool_names
                                ),
                                "expected_established_sessions": (
                                    expected_established_sessions
                                ),
                                "prefix_start_index": prefix_start_index,
                                "prefix_end_index": prefix_end_index,
                                "advertise_transition_soft_threshold_seconds": (
                                    advertise_transition_soft_threshold_seconds
                                ),
                                # Per-cycle transitions carry no SLA: late
                                # convergence is recorded, the hard timeout
                                # and the final restoration still block.
                                "transition_sla_blocking": False,
                                **(
                                    {
                                        "transition_hard_timeout_seconds": (
                                            transition_hard_timeout_seconds
                                        )
                                    }
                                    if transition_hard_timeout_seconds is not None
                                    else {}
                                ),
                                "test_duration_seconds": 3600,
                                "withdraw_time": 60,
                                "readvertise_time": 60,
                                "parent_prefixes_to_ignore": (
                                    all_parent_prefixes_to_ignore
                                ),
                            }
                        ),
                    )
                ],
                playbook_name=playbook_name,
                phase=PHASE_WORKLOAD,
                device_name=device_name,
                config=characterization,
            ),
        )
    )


def get_bgp_ebb_igp_unresolvable_pnh_playbook(
    device_name: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    local_link: t.Dict[str, t.Any],
    other_link: t.Dict[str, t.Any],
    expected_in_scope_sessions: int,
    profile: BgpPlusPlusProfile = BgpPlusPlusProfile.BGP_PLUS_PLUS_WITHOUT_OPEN_R,
    cpu_baseline: float = 8.0,
    memory_threshold: int = Gigabyte.GIG_5.value,
    cpu_util_terminate_on_error: bool = False,
    memory_terminate_on_error: bool = False,
    start_ipv4s: t.Optional[t.List[str]] = None,
    start_ipv6s: t.Optional[t.List[str]] = None,
    restore_start_ipv4s: t.Optional[t.Sequence[str]] = None,
    restore_start_ipv6s: t.Optional[t.Sequence[str]] = None,
    count: int = 63,
    step_size: int = 2,
    ibgp_pnh_count: t.Optional[int] = None,
    ibgp_pnh_step: t.Optional[int] = None,
    precheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    postcheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    expected_peer_identity: t.Optional[t.Dict[str, str]] = None,
    exclude_bgp_mon: bool = True,
    bgp_mon_parent_network: t.Optional[str] = None,
    tcp_dump_capture_interface: t.Optional[str] = None,
    characterization: CharacterizationConfig = DISABLED,
    characterization_gates: CharacterizationGates = NO_CHARACTERIZATION_GATES,
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
) -> Playbook:
    """
    Build CICD-EBB-08: IGP unresolvable PNH.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    This playbook tests BGP behavior when protocol next-hops become unresolvable by:
    1. Setting up BGP instability prerequisites
    2. Running standard prechecks
    3. Executing the unresolvable PNHs stage (deleting Open/R routes)
    4. Validating BGP++ UPDATE sends, no non-monitor withdrawals, and sustained stability
    5. Cleanup: re-injecting deleted routes to restore original state

    ``tcp_dump_capture_interface`` is retained as an ignored compatibility
    parameter while callers migrate to the counter-based validation.

    ``start_ipv4s`` and ``start_ipv6s`` scope the destructive stimulus, while
    the corresponding ``restore_start_*`` values carry the complete bound PNH
    inventory needed by readiness checks and cleanup.
    """
    if start_ipv4s is None:
        start_ipv4s = [DEFAULT_OPENR_START_IPV4S[0]]

    if start_ipv6s is None:
        start_ipv6s = [DEFAULT_OPENR_START_IPV6S[0]]

    if restore_start_ipv4s is None:
        restore_start_ipv4s = list(
            dict.fromkeys([*DEFAULT_OPENR_START_IPV4S, *start_ipv4s])
        )
    else:
        restore_start_ipv4s = list(restore_start_ipv4s)
    if restore_start_ipv6s is None:
        restore_start_ipv6s = list(
            dict.fromkeys([*DEFAULT_OPENR_START_IPV6S, *start_ipv6s])
        )
    else:
        restore_start_ipv6s = list(restore_start_ipv6s)

    if precheck_thresholds is None:
        precheck_thresholds = get_precheck_thresholds()

    if postcheck_thresholds is None:
        postcheck_thresholds = get_postcheck_thresholds()

    bgp_mon_scope = BgpMonScope(
        exclude=exclude_bgp_mon,
        parent_network=bgp_mon_parent_network,
    )
    # Same phase as the _characterized() bracket below: the bracket writes
    # these jq vars and these configs read them back.
    cpu_characterization, rss_delta = _characterization_profile_configs(
        PHASE_WORKLOAD, characterization, characterization_gates
    )
    # Readiness and withdrawal snapshots must count the same scoped peer set.
    igp_checks = get_profile_checks(
        CheckProfile.IGP_INSTABILITY,
        ProfileContext(
            peergroup_ibgp_v6=peergroup_ibgp_v6,
            peergroup_ibgp_v4=peergroup_ibgp_v4,
            precheck_thresholds=precheck_thresholds,
            postcheck_thresholds=postcheck_thresholds,
            expected_established_sessions=expected_in_scope_sessions,
            cpu_baseline=cpu_baseline,
            check_ibgp_pnh=(profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R),
            ibgp_pnh_start_ipv4s=tuple(restore_start_ipv4s),
            ibgp_pnh_start_ipv6s=tuple(restore_start_ipv6s),
            ibgp_pnh_count=ibgp_pnh_count,
            ibgp_pnh_step=ibgp_pnh_step,
            expected_peer_identity=expected_peer_identity,
            bgp_mon=bgp_mon_scope,
            cpu_characterization=cpu_characterization,
            rss_delta=rss_delta,
            precheck_convergence=precheck_convergence,
        ),
    )
    playbook_name = "bgp_ebb_igp_unresolvable_pnh_playbook"
    return create_dice_unified_churn_playbook(
        spec=igp_churn_spec(
            playbook_name=playbook_name,
            device=device_name,
            setup_steps=create_bgp_instability_setup_steps(device_name=device_name),
            prechecks=igp_checks.prechecks,
            postchecks=igp_checks.postchecks,
            snapshot_checks=igp_checks.snapshot_checks,
            periodic_tasks=create_standard_periodic_tasks(
                device_name=device_name,
                memory_threshold=memory_threshold,
                cpu_util_terminate_on_error=cpu_util_terminate_on_error,
                memory_terminate_on_error=memory_terminate_on_error,
            ),
            action_factory=lambda: _characterized(
                [
                    create_validated_bgp_igp_instability_unresolvable_pnhs_stage(
                        device_name=device_name,
                        start_ipv4s=start_ipv4s,
                        start_ipv6s=start_ipv6s,
                        restore_start_ipv4s=restore_start_ipv4s,
                        restore_start_ipv6s=restore_start_ipv6s,
                        local_link=local_link,
                        other_link=other_link,
                        count=count,
                        step=step_size,
                        expected_in_scope_sessions=expected_in_scope_sessions,
                        parent_prefixes_to_ignore=(
                            bgp_mon_scope.ignore_prefixes() or ()
                        ),
                    )
                ],
                playbook_name=playbook_name,
                phase=PHASE_WORKLOAD,
                device_name=device_name,
                config=characterization,
            ),
            cleanup_steps=[
                create_openr_route_action_step(
                    device_name=device_name,
                    start_ipv4s=restore_start_ipv4s,
                    start_ipv6s=restore_start_ipv6s,
                    local_link=local_link,
                    other_link=other_link,
                    action=OpenRRouteAction.INJECT.value,
                    count=count,
                    step=step_size,
                    description="Re-inject Open/R routes to restore deleted routes",
                ),
            ],
        )
    )


def get_bgp_ebb_ebgp_session_oscillation_playbook(
    device_name: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    ipv4_session_count: int,
    ipv6_session_count: int,
    expected_established_sessions: int = 0,
    profile: BgpPlusPlusProfile = BgpPlusPlusProfile.BGP_PLUS_PLUS_WITHOUT_OPEN_R,
    cpu_baseline: float = 8.0,
    memory_threshold: int = Gigabyte.GIG_5.value,
    cpu_util_terminate_on_error: bool = False,
    memory_terminate_on_error: bool = False,
    ipv4_peer_regex: str = ".*IPV4_EBGP$",
    ipv6_peer_regex: str = ".*IPV6_EBGP$",
    test_duration_seconds: int = 1800,
    uptime_seconds: int = 30,
    downtime_seconds: int = 30,
    sessions_per_cycle: int = 70,
    precheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    postcheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    expected_peer_identity: t.Optional[t.Dict[str, str]] = None,
    parent_prefixes_to_ignore: t.Optional[t.List[str]] = None,
    exclude_bgp_mon: bool = True,
    characterization: CharacterizationConfig = DISABLED,
    characterization_gates: CharacterizationGates = NO_CHARACTERIZATION_GATES,
    bgp_mon_parent_network: str | None = None,
    ibgp_pnh_start_ipv4s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_start_ipv6s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_count: t.Optional[int] = None,
    ibgp_pnh_step: t.Optional[int] = None,
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
) -> Playbook:
    """
    Build CICD-EBB-03: eBGP session oscillation.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    Deterministically rotates through eBGP session subsets in cycles.
    """
    if precheck_thresholds is None:
        precheck_thresholds = get_precheck_thresholds()

    if postcheck_thresholds is None:
        postcheck_thresholds = get_postcheck_thresholds()

    bgp_mon_scope = BgpMonScope(
        exclude=exclude_bgp_mon,
        parent_network=bgp_mon_parent_network,
    )
    all_parent_prefixes_to_ignore = _all_parent_prefixes_to_ignore(
        parent_prefixes_to_ignore,
        bgp_mon_scope,
    )

    cpu_characterization, rss_delta = _characterization_profile_configs(
        PHASE_WORKLOAD, characterization, characterization_gates
    )
    osc_checks = get_profile_checks(
        CheckProfile.OSCILLATION,
        ProfileContext(
            peergroup_ibgp_v6=peergroup_ibgp_v6,
            peergroup_ibgp_v4=peergroup_ibgp_v4,
            precheck_thresholds=precheck_thresholds,
            postcheck_thresholds=postcheck_thresholds,
            expected_established_sessions=expected_established_sessions,
            cpu_baseline=cpu_baseline,
            check_ibgp_pnh=(profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R),
            ibgp_pnh_start_ipv4s=_optional_pnh_route_starts(ibgp_pnh_start_ipv4s),
            ibgp_pnh_start_ipv6s=_optional_pnh_route_starts(ibgp_pnh_start_ipv6s),
            ibgp_pnh_count=ibgp_pnh_count,
            ibgp_pnh_step=ibgp_pnh_step,
            expected_peer_identity=expected_peer_identity,
            parent_prefixes_to_ignore=all_parent_prefixes_to_ignore,
            bgp_mon=bgp_mon_scope,
            snapshot_skip_flap=True,
            snapshot_skip_uptime=True,
            cpu_characterization=cpu_characterization,
            rss_delta=rss_delta,
            precheck_convergence=precheck_convergence,
        ),
    )
    playbook_name = "bgp_ebb_ebgp_session_oscillation_playbook"
    return create_dice_unified_churn_playbook(
        spec=session_churn_spec(
            playbook_name=playbook_name,
            device=device_name,
            setup_steps=create_bgp_instability_setup_steps(device_name=device_name),
            prechecks=osc_checks.prechecks,
            postchecks=osc_checks.postchecks,
            snapshot_checks=osc_checks.snapshot_checks,
            periodic_tasks=create_standard_periodic_tasks(
                device_name=device_name,
                memory_threshold=memory_threshold,
                cpu_util_terminate_on_error=cpu_util_terminate_on_error,
                memory_terminate_on_error=memory_terminate_on_error,
            ),
            action_factory=lambda: _characterized(
                [
                    create_session_churn_stage(
                        hostname=device_name,
                        session_churn=SessionChurn.from_step_params(
                            {
                                "scenario_id": "bgp_ebb_ebgp_session_oscillation",
                                "session_groups": (
                                    {
                                        "name": "ebgp_ipv4",
                                        "peer_regex": ipv4_peer_regex,
                                        "session_count": ipv4_session_count,
                                        "sessions_per_cycle": sessions_per_cycle // 2,
                                    },
                                    {
                                        "name": "ebgp_ipv6",
                                        "peer_regex": ipv6_peer_regex,
                                        "session_count": ipv6_session_count,
                                        "sessions_per_cycle": (
                                            sessions_per_cycle - sessions_per_cycle // 2
                                        ),
                                    },
                                ),
                                "cycle_schedule": (("ebgp_ipv4", "ebgp_ipv6"),),
                                "expected_established_sessions": (
                                    expected_established_sessions
                                ),
                                "test_duration_seconds": test_duration_seconds,
                                "uptime_seconds": uptime_seconds,
                                "downtime_seconds": downtime_seconds,
                                "parent_prefixes_to_ignore": (
                                    all_parent_prefixes_to_ignore
                                ),
                                "ixia_restore_timeout_floor_seconds": 180,
                            }
                        ),
                        description=(
                            "Run validated dual-stack eBGP session oscillations"
                        ),
                    ),
                ],
                playbook_name=playbook_name,
                phase=PHASE_WORKLOAD,
                device_name=device_name,
                config=characterization,
            ),
        )
    )


def get_bgp_ebb_ibgp_plane_session_oscillation_playbook(
    device_name: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    ipv4_sessions_per_plane: int,
    ipv6_sessions_per_plane: int,
    expected_established_sessions: int = 0,
    profile: BgpPlusPlusProfile = BgpPlusPlusProfile.BGP_PLUS_PLUS_WITHOUT_OPEN_R,
    cpu_baseline: float = 8.0,
    memory_threshold: int = Gigabyte.GIG_5.value,
    cpu_util_terminate_on_error: bool = False,
    memory_terminate_on_error: bool = False,
    ipv4_peer_regex: str = ".*IPV4_IBGP.*",
    ipv6_peer_regex: str = ".*IPV6_IBGP.*",
    test_duration_seconds: int = 1800,
    uptime_seconds: int = 30,
    downtime_seconds: int = 30,
    sessions_per_plane: int = 16,
    tornado_planes: t.Optional[t.List[int]] = None,
    session_type: str = "both",
    precheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    postcheck_thresholds: t.Optional[HardwareCapacityThresholds] = None,
    expected_peer_identity: t.Optional[t.Dict[str, str]] = None,
    parent_prefixes_to_ignore: t.Optional[t.List[str]] = None,
    exclude_bgp_mon: bool = True,
    characterization: CharacterizationConfig = DISABLED,
    characterization_gates: CharacterizationGates = NO_CHARACTERIZATION_GATES,
    bgp_mon_parent_network: str | None = None,
    ibgp_pnh_start_ipv4s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_start_ipv6s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_count: t.Optional[int] = None,
    ibgp_pnh_step: t.Optional[int] = None,
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
) -> Playbook:
    """
    Build CICD-EBB-04: iBGP plane session oscillation.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    Disrupts iBGP sessions across tornado planes in cycles.
    """
    if tornado_planes is None:
        tornado_planes = [1, 2, 3, 4]

    if precheck_thresholds is None:
        precheck_thresholds = get_precheck_thresholds()

    if postcheck_thresholds is None:
        postcheck_thresholds = get_postcheck_thresholds()

    bgp_mon_scope = BgpMonScope(
        exclude=exclude_bgp_mon,
        parent_network=bgp_mon_parent_network,
    )
    all_parent_prefixes_to_ignore = _all_parent_prefixes_to_ignore(
        parent_prefixes_to_ignore,
        bgp_mon_scope,
    )

    cpu_characterization, rss_delta = _characterization_profile_configs(
        PHASE_WORKLOAD, characterization, characterization_gates
    )
    osc_checks = get_profile_checks(
        CheckProfile.OSCILLATION,
        ProfileContext(
            peergroup_ibgp_v6=peergroup_ibgp_v6,
            peergroup_ibgp_v4=peergroup_ibgp_v4,
            precheck_thresholds=precheck_thresholds,
            postcheck_thresholds=postcheck_thresholds,
            expected_established_sessions=expected_established_sessions,
            cpu_baseline=cpu_baseline,
            check_ibgp_pnh=(profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R),
            ibgp_pnh_start_ipv4s=_optional_pnh_route_starts(ibgp_pnh_start_ipv4s),
            ibgp_pnh_start_ipv6s=_optional_pnh_route_starts(ibgp_pnh_start_ipv6s),
            ibgp_pnh_count=ibgp_pnh_count,
            ibgp_pnh_step=ibgp_pnh_step,
            expected_peer_identity=expected_peer_identity,
            parent_prefixes_to_ignore=all_parent_prefixes_to_ignore,
            bgp_mon=bgp_mon_scope,
            snapshot_skip_flap=True,
            snapshot_skip_uptime=True,
            cpu_characterization=cpu_characterization,
            rss_delta=rss_delta,
            precheck_convergence=precheck_convergence,
        ),
    )
    playbook_name = "bgp_ebb_ibgp_plane_session_oscillation_playbook"
    plane_definitions = generate_tornado_plane_definitions(
        ipv4_peer_regex=ipv4_peer_regex,
        ipv6_peer_regex=ipv6_peer_regex,
        tornado_planes=tornado_planes,
        session_type=session_type,
        ipv4_sessions_per_plane=ipv4_sessions_per_plane,
        ipv6_sessions_per_plane=ipv6_sessions_per_plane,
    )
    ipv4_width = sessions_per_plane // 2
    ipv6_width = sessions_per_plane - ipv4_width
    session_groups: list[dict[str, t.Any]] = []
    cycle_schedule: list[list[str]] = []
    for definition in plane_definitions:
        plane_num = int(definition["plane_num"])
        role = str(definition["role"]).lower()
        group_prefix = f"plane_{plane_num}_{role}"
        ipv4_name = f"{group_prefix}_ipv4"
        ipv6_name = f"{group_prefix}_ipv6"
        session_groups.extend(
            [
                {
                    "name": ipv4_name,
                    "peer_regex": definition["ipv4_regex"],
                    "session_count": definition["ipv4_session_count"],
                    "sessions_per_cycle": ipv4_width,
                },
                {
                    "name": ipv6_name,
                    "peer_regex": definition["ipv6_regex"],
                    "session_count": definition["ipv6_session_count"],
                    "sessions_per_cycle": ipv6_width,
                },
            ]
        )
        cycle_schedule.append([ipv4_name, ipv6_name])
    return create_dice_unified_churn_playbook(
        spec=session_churn_spec(
            playbook_name=playbook_name,
            device=device_name,
            setup_steps=create_bgp_instability_setup_steps(device_name=device_name),
            prechecks=osc_checks.prechecks,
            postchecks=osc_checks.postchecks,
            snapshot_checks=osc_checks.snapshot_checks,
            periodic_tasks=create_standard_periodic_tasks(
                device_name=device_name,
                memory_threshold=memory_threshold,
                cpu_util_terminate_on_error=cpu_util_terminate_on_error,
                memory_terminate_on_error=memory_terminate_on_error,
            ),
            action_factory=lambda: _characterized(
                [
                    create_session_churn_stage(
                        hostname=device_name,
                        session_churn=SessionChurn.from_step_params(
                            {
                                "scenario_id": (
                                    "bgp_ebb_ibgp_plane_session_oscillation"
                                ),
                                "session_groups": session_groups,
                                "cycle_schedule": cycle_schedule,
                                "expected_established_sessions": (
                                    expected_established_sessions
                                ),
                                "test_duration_seconds": test_duration_seconds,
                                "uptime_seconds": uptime_seconds,
                                "downtime_seconds": downtime_seconds,
                                "parent_prefixes_to_ignore": (
                                    all_parent_prefixes_to_ignore
                                ),
                                "ixia_restore_timeout_floor_seconds": 600,
                            }
                        ),
                        description=(
                            "Run validated per-plane iBGP session oscillations"
                        ),
                    ),
                ],
                playbook_name=playbook_name,
                phase=PHASE_WORKLOAD,
                device_name=device_name,
                config=characterization,
            ),
        )
    )


def get_bgp_ebb_nexthop_group_count_threshold_playbook(
    device_name: str,
    expected_established_sessions: int,
    route_count_expected: int,
    ixia_items_by_afi: t.Mapping[str, t.Mapping[str, t.Any]],
    exact_ebgp_peer_group_names: tuple[str, ...] = (
        RUNTIME_UPDATE_EXACT_PEER_GROUP_NAMES
    ),
    prefix_pool_scope_regex: str | None = None,
    route_count_histogram_by_afi: t.Optional[
        t.Mapping[str, t.Mapping[int, int]]
    ] = None,
    nexthop_group_threshold: int = 8192,
    seed: int = 160016,
    target_membership_width: int | None = None,
    inactive_paths_per_afi: int | None = None,
    minimum_distinct_memberships_per_afi: int = 750,
    minimum_changed_paths_per_epoch: int = 5_000,
    epoch_count: int = 48,
    epoch_interval_seconds: int = 25,
    soak_duration: int = 300,
    convergence_threshold: int = 600,
    minimum_observed_bgp_multiway_memberships: int = 1001,
    minimum_paused_fibagent_samples: int = 1,
    minimum_confirmed_pause_fap_samples: int = 3,
    minimum_observed_multiway_groups: int = 1,
    control_plane_sample_interval_seconds: int = 5,
    control_plane_read_timeout_seconds: int = 180,
    nexthop_group_poll_interval_seconds: int = 60,
    nexthop_group_min_samples: int = 6,
    nexthop_group_min_consecutive_samples: int = 3,
    fibagent_nhg_watermark_high: int = 1000,
    fibagent_nhg_watermark_low: int = 1000,
    restoration_stage_prefix_count: int | None = None,
    ixia_apply_timeout_seconds: int | None = None,
    ixia_operation_timeout_seconds: int | None = None,
    entry_stage_prefix_count: int | None = None,
    enable_update_group: bool = True,
    exclude_bgp_mon: bool = True,
    bgp_mon_parent_network: str | None = None,
    characterization: CharacterizationConfig = DISABLED,
    characterization_gates: CharacterizationGates = NO_CHARACTERIZATION_GATES,
    precheck_convergence: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
) -> Playbook:
    """Build CICD-EBB-16: High-cardinality nexthop-group random storm.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and triage guidance.

    Creates independent selected-path membership per prefix, proves the DUT
    sustained the requested BGP multipath NHG floor, then verifies recovery.
    Halfway through the storm, restarts FibAgentBgp while it is paused and
    requires it to come back paused at the high watermark.

    Args:
        restoration_stage_prefix_count: When set, restore the baseline this
            many prefixes per AFI at a time instead of all at once. A one-shot
            restore builds wide per-prefix intermediate groups that can
            transiently overflow the Jericho2 FecLevel2 table.
        ixia_apply_timeout_seconds: Bound for one accepted IXIA ApplyOnTheFly,
            or None for the step default.
        ixia_operation_timeout_seconds: Bound for one whole IXIA epoch
            operation, or None for the step default.
        entry_stage_prefix_count: When set, move the first epoch away from the
            baseline this many prefixes per AFI at a time, for the same
            FecLevel2 reason as `restoration_stage_prefix_count`.
    """
    target_prefix_counts = tuple(
        items.get("target_prefix_count") for items in ixia_items_by_afi.values()
    )
    if (
        not target_prefix_counts
        or len(set(target_prefix_counts)) != 1
        or isinstance(target_prefix_counts[0], bool)
        or not isinstance(target_prefix_counts[0], int)
        or target_prefix_counts[0] <= 0
    ):
        raise ValueError(
            "CICD-EBB-16 requires one positive target prefix count per AFI"
        )
    if inactive_paths_per_afi is None and target_membership_width is None:
        inactive_paths_per_afi = 4 * t.cast(int, target_prefix_counts[0])
    cpu_characterization, rss_delta = _characterization_profile_configs(
        PHASE_WORKLOAD, characterization, characterization_gates
    )
    soak_checks = get_profile_checks(
        CheckProfile.SOAK_READINESS_GATED,
        ProfileContext(
            check_bgp_convergence=True,
            convergence_threshold=convergence_threshold,
            expected_established_sessions=expected_established_sessions,
            route_count_expected=(
                None
                if route_count_histogram_by_afi is not None
                else route_count_expected
            ),
            route_count_histogram_by_afi=route_count_histogram_by_afi,
            exact_ebgp_peer_group_names=exact_ebgp_peer_group_names,
            enable_update_group=enable_update_group,
            bgp_mon=BgpMonScope(
                exclude=exclude_bgp_mon,
                parent_network=bgp_mon_parent_network,
            ),
            cpu_characterization=cpu_characterization,
            rss_delta=rss_delta,
            precheck_convergence=precheck_convergence,
        ),
    )
    return Playbook(
        name="bgp_ebb_nexthop_group_count_threshold_playbook",
        setup_steps=create_bgp_instability_setup_steps(
            device_name=device_name,
        ),
        prechecks=soak_checks.prechecks,
        snapshot_checks=soak_checks.snapshot_checks,
        periodic_tasks=create_standard_periodic_tasks(
            device_name=device_name,
        )
        + [
            create_nexthop_group_poll_periodic_task(
                device_name=device_name,
                threshold=nexthop_group_threshold,
                interval=nexthop_group_poll_interval_seconds,
                min_ecmp_width=2,
                min_observed_groups=fibagent_nhg_watermark_high,
                min_observed_multiway_groups=minimum_observed_multiway_groups,
                # No floor on hardware-programmed rows: while paused, FibAgent
                # keeps NHGs no route uses until reconciliation, and EOS leaves
                # unreferenced groups out of hardware, so that count stays below
                # the high watermark. min_observed_groups checks EOS reached it.
                max_programmed_groups=fibagent_nhg_watermark_high,
                max_programmed_groups_hardware_check=True,
                min_observed_groups_consecutive_samples=(
                    nexthop_group_min_consecutive_samples
                ),
                min_samples=nexthop_group_min_samples,
            ),
        ],
        postchecks=[
            # Staged restoration still briefly overflows FecLevel2 on a wide
            # enough prefix set, and EOS reports that recovery in the same
            # window. See `restoration_stage_prefix_count` above.
            allow_expected_recovered_resource_logs(check)
            for check in soak_checks.postchecks
        ],
        stages=_characterized(
            [
                create_bgp_nhg_random_storm_stage(
                    hostname=device_name,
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
                    minimum_paused_fibagent_samples=(minimum_paused_fibagent_samples),
                    minimum_confirmed_pause_fap_samples=(
                        minimum_confirmed_pause_fap_samples
                    ),
                    fibagent_nhg_watermark_high=fibagent_nhg_watermark_high,
                    fibagent_nhg_watermark_low=fibagent_nhg_watermark_low,
                    enable_control_plane_validation=True,
                    control_plane_sample_interval_seconds=(
                        control_plane_sample_interval_seconds
                    ),
                    control_plane_read_timeout_seconds=(
                        control_plane_read_timeout_seconds
                    ),
                    minimum_changed_paths_per_epoch=minimum_changed_paths_per_epoch,
                    epoch_count=epoch_count,
                    epoch_interval_seconds=epoch_interval_seconds,
                    restoration_stage_prefix_count=restoration_stage_prefix_count,
                    fibagent_restart_after_epoch=(
                        epoch_count // 2 if epoch_count > 1 else None
                    ),
                    ixia_apply_timeout_seconds=ixia_apply_timeout_seconds,
                    ixia_operation_timeout_seconds=ixia_operation_timeout_seconds,
                    entry_stage_prefix_count=entry_stage_prefix_count,
                ),
                create_steps_stage(
                    steps=[
                        create_longevity_step(
                            duration=soak_duration,
                            description=f"Soak after final prefix changes for {soak_duration} seconds",
                        ),
                    ],
                ),
            ],
            playbook_name="bgp_ebb_nexthop_group_count_threshold_playbook",
            phase=PHASE_WORKLOAD,
            device_name=device_name,
            config=characterization,
        ),
    )


def get_bgp_ebb_related_peer_compute_playbook(
    *,
    device_name: str,
    egress_peer_counts: list[int],
    prefix_count: int,
    ebgp_peer_count: int,
    per_iteration_setup_steps_factory: PerIterationSetupStepsFactory | None = None,
) -> Playbook:
    """Build CICD-EBB-17: Comp Scale Session Sweep.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and current gaps.
    """
    return create_performance_scaling_egress_peer_sweep_playbook(
        device_name=device_name,
        egress_peer_counts=egress_peer_counts,
        prefix_count=prefix_count,
        ebgp_peer_count=ebgp_peer_count,
        per_iteration_setup_steps_factory=per_iteration_setup_steps_factory,
    )


def get_bgp_ebb_transient_memory_route_scale_playbook(
    *,
    description: str,
    stages: list[Stage],
) -> Playbook:
    """Build CICD-EBB-19: Memory Scale Route Sweep.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and current gaps.
    """
    return build_case2_playbook(
        name="bgp_plus_plus_sc3_transient_memory_route_scale_test",
        description=description,
        stages=stages,
    )


def get_bgp_ebb_transient_memory_peer_scale_playbook(
    *,
    device_name: str,
    ixia_interface_mimic_ebgp: str,
    ingress_peer_counts: list[int],
    total_prefix_count: int,
    prefix_pool_regex: str,
    prefix_start: str,
    prefix_length: int,
    ibgp_peer_count: int,
    address_families: list[str],
    stable_sample_window_seconds: int,
    convergence_wait_seconds: int,
    acceptance_gate_mode: str | None = None,
    rib_out_gate_mode: str | None = None,
    measurement_gate_mode: str | None = None,
    memory_ceiling_gate_mode: str | None = None,
    transient_gate_mode: str | None = None,
    transient_memory_ceiling_mb: float = SC4_TRANSIENT_MEMORY_CEILING_MB,
    max_peak_memory_mb: float = SC4_MAX_PEAK_MEMORY_MB,
) -> Playbook:
    """Build CICD-EBB-20: Memory Scale eBGP Sweep.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and current gaps.
    """
    return create_transient_memory_ingress_peer_scale_playbook(
        device_name=device_name,
        ixia_interface_mimic_ebgp=ixia_interface_mimic_ebgp,
        ingress_peer_counts=ingress_peer_counts,
        total_prefix_count=total_prefix_count,
        prefix_pool_regex=prefix_pool_regex,
        prefix_start=prefix_start,
        prefix_length=prefix_length,
        ibgp_peer_count=ibgp_peer_count,
        address_families=address_families,
        stable_sample_window_seconds=stable_sample_window_seconds,
        convergence_wait_seconds=convergence_wait_seconds,
        acceptance_gate_mode=acceptance_gate_mode,
        rib_out_gate_mode=rib_out_gate_mode,
        measurement_gate_mode=measurement_gate_mode,
        memory_ceiling_gate_mode=memory_ceiling_gate_mode,
        transient_gate_mode=transient_gate_mode,
        transient_memory_ceiling_mb=transient_memory_ceiling_mb,
        max_peak_memory_mb=max_peak_memory_mb,
    )


def get_bgp_ebb_churn_processing_playbook(
    *,
    description: str,
    snapshot_checks: list[SnapshotHealthCheck],
    periodic_tasks: list[PeriodicTask],
    prechecks: list[PointInTimeHealthCheck],
    postchecks: list[PointInTimeHealthCheck],
    stages: list[Stage],
) -> Playbook:
    """Build CICD-EBB-22: Fixed Batch Route Churn Sweep.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and current gaps.
    """
    return build_case6_playbook(
        name="bgp_plus_plus_route_churn_prefix_scaling_test",
        description=description,
        snapshot_checks=snapshot_checks,
        periodic_tasks=periodic_tasks,
        prechecks=prechecks,
        postchecks=postchecks,
        stages=stages,
    )


def get_bgp_ebb_update_packing_playbook(
    *,
    device_name: str,
    ixia_interface_mimic_ibgp: str,
    ibgp_peer_count: int,
    prefixes_per_peer: int,
    ixia_interface_mimic_ebgp: str,
    ebgp_peer_count: int,
    test_address_families: list[str],
    as_path_pool,
    community_pool,
    communities_per_route: int,
    ibgp_route_acceptance_communities: list[str] | None,
    ebgp_route_acceptance_communities: list[str] | None,
    capture_duration_seconds: int,
    min_packed_size: int,
    min_advertised_nlri: int = 0,
    restart_bgp_for_complete_view: bool,
) -> Playbook:
    """Build CICD-EBB-21: Update Packing.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and current gaps.
    """
    return Playbook(
        name="bgp_ebb_update_packing_playbook",
        description="Validate BGP++ UPDATE message packing efficiency",
        stages=[
            create_steps_stage(
                steps=[
                    create_custom_step(
                        params_dict={
                            "custom_step_name": "test_bgp_update_packing_eos_bgp_plus_plus",
                            "hostname": device_name,
                            "ixia_interface_mimic_ibgp": ixia_interface_mimic_ibgp,
                            "ibgp_peer_count": ibgp_peer_count,
                            "prefixes_per_peer": prefixes_per_peer,
                            "ixia_interface_mimic_ebgp": ixia_interface_mimic_ebgp,
                            "ebgp_peer_count": ebgp_peer_count,
                            "test_address_families": test_address_families,
                            "as_path_pool": as_path_pool,
                            "community_pool": community_pool,
                            "communities_per_route": communities_per_route,
                            "ibgp_route_acceptance_communities": (
                                ibgp_route_acceptance_communities
                                if ibgp_route_acceptance_communities
                                else []
                            ),
                            "ebgp_route_acceptance_communities": (
                                ebgp_route_acceptance_communities
                                if ebgp_route_acceptance_communities
                                else []
                            ),
                            "capture_duration_seconds": capture_duration_seconds,
                            "min_packed_size": min_packed_size,
                            "min_advertised_nlri": min_advertised_nlri,
                            "restart_bgp_for_complete_view": restart_bgp_for_complete_view,
                        },
                    ),
                ],
            )
        ],
    )


def get_bgp_ebb_separable_policy_evaluation_playbook(
    *,
    device_name: str,
    prefix_counts: t.Sequence[int],
    prefix_capacity: int,
    prefix_pool_names_by_afi: t.Mapping[str, str],
    peer_group_names_by_afi: t.Mapping[str, str],
    peer_counts_by_afi: t.Mapping[str, int],
    expected_peers: t.Sequence[t.Mapping[str, t.Any]],
    expected_local_as_4_byte: int,
    expect_update_group_enabled: bool,
    max_absolute_overhead_us: float,
    max_slope_overhead_us_per_10k: float,
) -> Playbook:
    """Build CICD-EBB-23: Policy Eval Overhead Sweep.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and current gaps.
    """
    state_key = "ebb23_policy_evaluation"
    arm_specs = (
        (
            "baseline",
            "ACCEPT_ALL",
            "taac/arista_performance_scaling_test_bgpcpp_configs/"
            "bgpcpp_config_test_case8_accept_all",
        ),
        (
            "candidate",
            "EB-FA-IN",
            "taac/arista_performance_scaling_test_bgpcpp_configs/"
            "bgpcpp_config_test_case8_eb_fa_in_no_prefix",
        ),
    )
    steps = [
        create_policy_evaluation_sweep_control_step(
            action="initialize",
            state_key=state_key,
            description="Initialize paired EBB23 policy-evaluation evidence",
        )
    ]
    for prefix_index, prefix_count in enumerate(prefix_counts):
        ordered_arm_specs = (
            arm_specs if prefix_index % 2 == 0 else tuple(reversed(arm_specs))
        )
        for arm, policy_name, policy_configerator_path in ordered_arm_specs:
            steps.extend(
                create_policy_evaluation_point_steps(
                    device_name=device_name,
                    arm=arm,
                    policy_name=policy_name,
                    policy_configerator_path=policy_configerator_path,
                    prefix_count=prefix_count,
                    prefix_capacity=prefix_capacity,
                    prefix_pool_names_by_afi=prefix_pool_names_by_afi,
                    peer_group_names_by_afi=peer_group_names_by_afi,
                    peer_counts_by_afi=peer_counts_by_afi,
                    expected_peers=expected_peers,
                    expected_local_as_4_byte=expected_local_as_4_byte,
                    expect_update_group_enabled=expect_update_group_enabled,
                    allowed_prefix_counts=prefix_counts,
                    state_key=state_key,
                    evidence_label_prefix="ebb23",
                )
            )
    steps.append(
        create_policy_evaluation_sweep_control_step(
            action="evaluate",
            state_key=state_key,
            prefix_counts=prefix_counts,
            max_absolute_overhead_us=max_absolute_overhead_us,
            max_slope_overhead_us_per_10k=max_slope_overhead_us_per_10k,
            check_name="ebb23_policy_evaluation_overhead",
            description="Gate paired EBB23 absolute overhead and route-scale slope",
        )
    )
    return Playbook(
        name="bgp_ebb_separable_policy_evaluation_playbook",
        description=(
            "Compare accept-all and complex separable-policy processing cost "
            "across an equal-attribute route-count sweep"
        ),
        stages=[create_steps_stage(steps=steps)],
    )


def get_bgp_ebb_constant_attribute_storage_playbook(
    *,
    device_name: str,
    ixia_interface_mimic_ebgp: str,
    constant_ebgp_peer_count: int,
    constant_ibgp_peer_count: int,
    ixia_interface_mimic_ibgp: str | None,
    constant_total_paths: int,
    unique_combination_counts: list[int],
    test_address_families: list[str],
    soak_time_minutes: int,
    attribute_pool_size: int,
    constant_acceptance_communities: list[str] | None,
    test_route_withdrawal: bool,
    withdrawal_wait_minutes: int,
    dump_attribute_assignments: bool,
    verify_received_prefixes: bool,
    acceptance_gate_mode: str,
    memory_growth_gate_mode: str,
    include_legacy_setup_params: bool,
    ebgp_remote_as: int,
    ibgp_local_as: int | None,
    ixia_ebgp_ic_parent_network_v6: str,
    ixia_ebgp_ic_parent_network_v4: str,
    ixia_ibgp_ic_parent_network_v6: str | None,
    ixia_ibgp_ic_parent_network_v4: str | None,
    peergroup_ebgp_v6: str | None,
    peergroup_ebgp_v4: str | None,
    peergroup_ibgp_v6: str | None,
    peergroup_ibgp_v4: str | None,
    ssh_password: str,
) -> Playbook:
    """Build CICD-EBB-18: Storage Scale Attribute Sweep.

    See `fbcode/neteng/test_infra/routing_qualification/catalogs/taac/bgp_ebb_catalog.yaml` for the test contract and current gaps.
    """
    return Playbook(
        name="bgp_ebb_constant_attribute_storage_playbook",
        description="Test BGP++ constant attribute storage with varying unique combination counts",
        stages=[
            create_steps_stage(
                steps=[
                    create_custom_step(
                        params_dict={
                            "custom_step_name": "test_constant_attribute_storage_varying_combinations_eos_bgp_plus_plus",
                            "hostname": device_name,
                            "ixia_interface_mimic_ebgp": ixia_interface_mimic_ebgp,
                            "constant_ebgp_peer_count": constant_ebgp_peer_count,
                            "constant_ibgp_peer_count": constant_ibgp_peer_count,
                            "ixia_interface_mimic_ibgp": ixia_interface_mimic_ibgp,
                            "constant_total_paths": constant_total_paths,
                            "unique_combination_counts": unique_combination_counts,
                            "test_address_families": test_address_families,
                            "soak_time_minutes": soak_time_minutes,
                            # Entries in EACH of the three attribute pools. A
                            # pool entry is one COMPLETE attribute, so the DUT
                            # stores 3x this many for the whole sweep and at
                            # most attribute_pool_size**3 distinct
                            # attribute-sets can be requested.
                            "attribute_pool_size": attribute_pool_size,
                            "attach_communities_for_ebgp_prefixes": constant_acceptance_communities,
                            "test_route_withdrawal": test_route_withdrawal,
                            "withdrawal_wait_minutes": withdrawal_wait_minutes,
                            "dump_attribute_assignments": dump_attribute_assignments,
                            "verify_received_prefixes": verify_received_prefixes,
                            "acceptance_gate_mode": acceptance_gate_mode,
                            "memory_growth_gate_mode": memory_growth_gate_mode,
                            **(
                                {
                                    "ebgp_remote_as": ebgp_remote_as,
                                    "ibgp_remote_as": ibgp_local_as,
                                    "ixia_ebgp_ic_parent_network_v6": ixia_ebgp_ic_parent_network_v6,
                                    "ixia_ebgp_ic_parent_network_v4": ixia_ebgp_ic_parent_network_v4,
                                    "ixia_ibgp_ic_parent_network_v6": ixia_ibgp_ic_parent_network_v6,
                                    "ixia_ibgp_ic_parent_network_v4": ixia_ibgp_ic_parent_network_v4,
                                    "peergroup_ebgp_v6": peergroup_ebgp_v6,
                                    "peergroup_ebgp_v4": peergroup_ebgp_v4,
                                    "peergroup_ibgp_v6": peergroup_ibgp_v6,
                                    "peergroup_ibgp_v4": peergroup_ibgp_v4,
                                    "ssh_password": ssh_password,
                                }
                                if include_legacy_setup_params
                                else {}
                            ),
                        }
                    ),
                ],
            )
        ],
    )


def get_bgp_ebb_queue_memory_monitoring_playbook(
    *,
    device_name: str,
    monitoring_duration_minutes: int,
    monitoring_interval_seconds: int,
    ebgp_as_paths,
    ebgp_peer_count: int,
    ixia_interface_mimic_ebgp: str,
    monitor_cpu_stress: bool,
) -> Playbook:
    """Build the deferred queue and memory monitoring playbook."""
    return Playbook(
        name="bgp_ebb_queue_memory_monitoring_playbook",
        description="Monitor BGP++ queue and memory under route churn",
        snapshot_checks=[
            # CORE_DUMPS_CHECK is intentionally omitted because it catches
            # unrelated crashes such as OpenR. The custom step's PID monitor
            # detects BGP++ crashes directly.
            #
            # IXIA flaps routes, not BGP sessions, so skip only the session
            # flap check while retaining the uptime check.
            create_bgp_session_snapshot_check(
                skip_flap_check=True,
                skip_uptime_check=False,
            ),
        ],
        stages=[
            create_steps_stage(
                steps=[
                    create_custom_step(
                        params_dict={
                            "custom_step_name": "test_bgp_queue_memory_monitor_eos_bgp_plus_plus",
                            "hostname": device_name,
                            "duration_minutes": monitoring_duration_minutes,
                            "interval_seconds": monitoring_interval_seconds,
                            "focused_queues": ["AdjRibIn"],
                            "as_path_pool": ebgp_as_paths,
                            "ebgp_peer_count": ebgp_peer_count,
                            "ixia_interface_ebgp": ixia_interface_mimic_ebgp,
                            "monitor_cpu_stress": monitor_cpu_stress,
                        },
                    ),
                ],
            )
        ],
    )


def get_bgp_ebb_bounded_ecmp_sets_playbook(
    *,
    device_name: str,
) -> Playbook:
    """Build the deferred bounded-ECMP-sets playbook."""
    profile_checks = get_profile_checks(
        CheckProfile.PERF_SCALING_BOUNDED_ECMP, ProfileContext()
    )
    return Playbook(
        name="bgp_ebb_bounded_ecmp_sets_playbook",
        description="Test BGP++ performance with bounded ECMP sets",
        snapshot_checks=profile_checks.snapshot_checks,
        periodic_tasks=create_standard_periodic_tasks(
            device_name=device_name,
            memory_threshold=Gigabyte.GIG_5.value,
            cpu_util_terminate_on_error=False,
            memory_terminate_on_error=False,
        )
        + [
            create_nexthop_group_poll_periodic_task(
                device_name=device_name,
                threshold=50,
            ),
        ],
        postchecks=profile_checks.postchecks,
        setup_steps=create_bgp_instability_setup_steps(device_name=device_name),
        stages=[
            create_route_oscillations_stage(
                device_name=device_name,
                prefix_pool_regex=".*EBGP.*",
                prefix_start_index=0,
                prefix_end_index=5000,
                test_duration_seconds=1200,
                spread=True,
            ),
            create_steps_stage(
                steps=[
                    create_longevity_step(
                        duration=300,
                        description="Soak after final prefix changes for 300 seconds",
                    ),
                ],
            ),
        ],
    )
