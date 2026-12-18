# pyre-unsafe
import dataclasses
import json
import typing as t

from taac.constants import Gigabyte
from taac.health_checks.healthcheck_definitions import (
    create_bgp_convergence_check,
    create_bgp_graceful_restart_check,
    create_bgp_peer_route_snapshot_check,
    create_bgp_rib_fib_consistency_check,
    create_bgp_session_establish_check,
    create_bgp_session_snapshot_check,
    create_bgp_stale_route_check,
    create_bgp_tcpdump_check,
    create_core_dumps_snapshot_check,
    create_cpu_utilization_check,
    create_drain_state_check,
    create_file_exists_check,
    create_hardware_capacity_check,
    create_ibgp_pnh_metric_check,
    create_log_parsing_check,
    create_memory_utilization_check,
    create_service_restart_check,
    create_system_cpu_load_average_check,
    create_unclean_exit_check,
)
from taac.health_checks.retry_policy import get_retry_kwargs
from taac.utils.hardware_capacity_utils import (
    get_postcheck_thresholds,
    get_precheck_thresholds,
    HardwareCapacityThresholds,
)
from taac.health_check.health_check import types as hc_types
from taac.test_as_a_config.types import PointInTimeHealthCheck, SnapshotHealthCheck

_MEMORY_THRESHOLD_BY_SERVICE_PRECHECK = {
    "bgpd": Gigabyte.GIG_4_POINT_5.value,
    "fsdb": Gigabyte.GIG_5.value,
    "qsfp_service": Gigabyte.GIG_2.value,
    "fboss_sw_agent": Gigabyte.GIG_9.value,
    "fboss_hw_agent@0": Gigabyte.GIG_8.value,
}

_MEMORY_THRESHOLD_BY_SERVICE_POSTCHECK = {
    "bgpd": Gigabyte.GIG_10.value,
    "fsdb": Gigabyte.GIG_5.value,
    "qsfp_service": Gigabyte.GIG_2.value,
    "fboss_sw_agent": Gigabyte.GIG_9.value,
    "fboss_hw_agent@0": Gigabyte.GIG_8.value,
}

# Standard BGP Prechecks
BGP_STANDARD_PRECHECKS = [
    create_bgp_session_establish_check(),
    create_drain_state_check(),
    create_memory_utilization_check(
        threshold=Gigabyte.GIG_5.value,
        # pyrefly: ignore [bad-argument-type]
        threshold_by_service=_MEMORY_THRESHOLD_BY_SERVICE_PRECHECK,
        start_time_jq_var="test_case_start_time",
    ),
    create_cpu_utilization_check(
        threshold=400.0, start_time_jq_var="test_case_start_time"
    ),
]

# Standard BGP Snapshot Checks
BGP_STANDARD_SNAPSHOT_CHECKS = [
    create_core_dumps_snapshot_check(),
    create_bgp_peer_route_snapshot_check(),
]

# Standard BGP Postchecks
BGP_STANDARD_POSTCHECKS = [
    create_bgp_convergence_check(convergence_threshold=600, fail_on_eor_expired=False),
    create_unclean_exit_check(),
    create_bgp_stale_route_check(),
    create_memory_utilization_check(
        threshold=Gigabyte.GIG_5.value,
        # pyrefly: ignore [bad-argument-type]
        threshold_by_service=_MEMORY_THRESHOLD_BY_SERVICE_POSTCHECK,
        start_time_jq_var="test_case_start_time",
    ),
    create_cpu_utilization_check(
        threshold=400.0, start_time_jq_var="test_case_start_time"
    ),
    create_drain_state_check(),
]


# Single source of truth for the standard EBB RIB-FIB consistency check budget
# and heal-latency probe knobs, shared by both the precheck and the postcheck so
# the two cannot drift apart. The 5x30s exponential-backoff budget (re-checks at
# ~30/75/142/244/396s) rides out post-restart RIB->FIB re-convergence
# (~117.8s observed on bag011); the 480s probe cap still self-classifies any
# residual FAIL as transient vs persistent.
_RIB_FIB_RETRY_COUNT = 5
_RIB_FIB_RETRY_DELAY_SECONDS = 30
_RIB_FIB_HEAL_LATENCY_MAX_SEC = 480
_RIB_FIB_HEAL_LATENCY_POLL_SEC = 10

# Standard BGP session-establish check retry budget, shared by the precheck and
# postcheck so the two cannot drift apart (exponential backoff, multiplier 1.5x:
# 10s, 15s, 22.5s).
_BGP_SESSION_RETRY_COUNT = 3
_BGP_SESSION_RETRY_DELAY_SECONDS = 10.0

# BGP convergence-time threshold (seconds): the soft SLA the pre- and
# postcheck convergence checks score against. Unchanged FY26 value; the gates
# that need a different budget take one per binding rather than moving this.
_BGP_CONVERGENCE_THRESHOLD_SECONDS = 600

# Hard observation cap for the precheck's convergence check, i.e. how long it
# self-waits for the device to publish the initialization events. Equal to the
# soft threshold by default, which is the runtime's own behaviour when the cap
# is omitted; a binding whose startup convergence legitimately runs past the
# SLA raises this so the gate still measures and reports the real duration
# instead of reporting "no events within the hard timeout".
_BGP_PRECHECK_CONVERGENCE_HARD_TIMEOUT_SECONDS = _BGP_CONVERGENCE_THRESHOLD_SECONDS


@dataclasses.dataclass(frozen=True)
class PrecheckConvergenceBudget:
    """How the startup-convergence precheck scores one binding's cold start.

    The three values are meaningless apart. A soft SLA without a hard
    observation cap cannot measure a breach -- the observer stops at the cap
    and reports "no events" instead of the real duration -- and relaxing the
    verdict without keeping the SLA would stop recording the breach at all.
    Binding them into one value is the same reasoning as ``BgpMonScope``: it
    makes "raised the cap but forgot the verdict" unrepresentable, and a
    future per-binding knob is added here rather than at every call site.

    ``fail_on_converged_late=False`` keeps the SLA and still measures and
    reports a breach, but lets a device that demonstrably reached INITIALIZED
    satisfy the readiness gate. The gate still fails a device that never
    reached it: that is ``NOT_CONVERGED``, not ``CONVERGED_LATE``.
    """

    threshold_seconds: int = _BGP_CONVERGENCE_THRESHOLD_SECONDS
    hard_timeout_seconds: int = _BGP_PRECHECK_CONVERGENCE_HARD_TIMEOUT_SECONDS
    fail_on_converged_late: bool = True

    def __post_init__(self) -> None:
        if self.threshold_seconds <= 0:
            raise ValueError("threshold_seconds must be positive")
        if self.hard_timeout_seconds < self.threshold_seconds:
            raise ValueError(
                "hard_timeout_seconds "
                f"({self.hard_timeout_seconds}) must be >= threshold_seconds "
                f"({self.threshold_seconds})"
            )


# Shared default, hoisted for the same reason as DEFAULT_BGP_MON_SCOPE: a
# constructor call in an argument default is evaluated once at definition time
# (FLAKE8 B008), and the frozen instance is safe to share.
DEFAULT_PRECHECK_CONVERGENCE_BUDGET = PrecheckConvergenceBudget()

# Budget for a binding whose device stalls between EOR_SENT and INITIALIZED.
#
# The SLA is deliberately unchanged at 600s: the stall is a BGP++ (Thames)
# regression, not a testbed-readiness fault, and the breach stays visible in
# the precheck's result message, the results table and the check's logged
# convergence record. What changes is who the breach stops. The record the
# precheck reads is the daemon's own boot-time event history, so one slow
# startup fails the readiness gate of every playbook scheduled on that boot --
# the later ones replaying the identical record in a fraction of a second,
# with no test stage ever running. Measured on R331.1: nrqeb006 non-UG
# 893.58s total with a 465.07s EOR_SENT -> INITIALIZED tail, nrqeb009 non-UG
# 719.55s with a 451.11s tail, both re-failing their second playbook on the
# replayed record; the healthy comparators on the same release are 70.85s
# (nrqeb007 non-UG, 44.74s tail) and 494.89s (nrqeb009 UG, 18.42s tail).
#
# The cap is raised to the postcheck's lifecycle hard timeout so the gate
# keeps observing past the SLA and reports the real duration instead of "no
# events within the hard timeout", and a device that never reaches
# INITIALIZED still fails the gate: that outcome is NOT_CONVERGED, which this
# budget does not relax.
STARTUP_CONVERGENCE_STALL_ADVISORY_BUDGET = PrecheckConvergenceBudget(
    hard_timeout_seconds=1200,
    fail_on_converged_late=False,
)


def bgp_mon_ignore_prefix(bgp_mon_parent_network: str | None = None) -> str:
    """Return the BGP-MON parent prefix these checks exclude.

    The monitors sit on a chassis-specific parent network, so the prefix is
    derived rather than constant. Deriving it in one place is the point: three
    check factories need the same value, and a copy that drifts would exclude
    the wrong subnet, silently changing what every standard check counts. That
    is the same class of duplication that put ixia11 next hops on ixia03.

    Args:
        bgp_mon_parent_network: Chassis BGP-MON parent network. None selects
            the ixia11 default, matching the behaviour of the call sites this
            replaced.

    Returns:
        The ``/80`` parent prefix to ignore.
    """
    # Deferred for the same reason as the call sites this replaced: importing
    # bgp_ebb_constants at module scope closes an import cycle that only
    # surfaces under TAAC_OSS=1.
    from taac.testconfigs.routing.util.bgp_ebb_constants import (
        IXIA_BGP_MON_IC_PARENT_NETWORK,
    )

    return f"{bgp_mon_parent_network or IXIA_BGP_MON_IC_PARENT_NETWORK}::/80"


@dataclasses.dataclass(frozen=True)
class BgpMonScope:
    """Which BGP-MON peers the standard checks exclude, and on which chassis.

    ``exclude`` and ``parent_network`` are meaningless apart: excluding without
    knowing the chassis excludes the wrong subnet, and naming a chassis while
    not excluding does nothing. Passing them as two independent kwargs made it
    possible to thread one and forget the other -- which is exactly what
    happened in ``_soak_no_precheck``, whose postchecks took ``exclude_bgp_mon``
    but not the parent network. Binding them into one value makes that class of
    omission unrepresentable, and means a future chassis-varying field is added
    here rather than at every call site.
    """

    exclude: bool = True
    parent_network: str | None = None

    def ignore_prefixes(self) -> list[str] | None:
        """Return the ``parent_prefixes_to_ignore`` entries for this scope.

        Returns:
            A single-entry list holding the chassis BGP-MON parent prefix, or
            None when BGP-MON peers are not excluded (the checks' own "no
            prefixes to ignore" sentinel).
        """
        return [bgp_mon_ignore_prefix(self.parent_network)] if self.exclude else None


# Shared default for the three factories. Hoisted to module scope because a
# constructor call in an argument default is evaluated once at definition time
# (FLAKE8 B008); BgpMonScope is frozen, so one shared instance is safe.
DEFAULT_BGP_MON_SCOPE = BgpMonScope()

FULL_SCALE_FEC_PRECHECK_THRESHOLD = 25_000


def get_ebb_full_scale_precheck_thresholds() -> HardwareCapacityThresholds:
    thresholds = get_precheck_thresholds()
    thresholds.fec_threshold = FULL_SCALE_FEC_PRECHECK_THRESHOLD
    thresholds.check_ecmp_levels = False
    return thresholds


def create_standard_prechecks(
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    precheck_thresholds=None,
    expected_established_sessions: int | None = 0,
    cpu_baseline: float = 5.0,
    check_cpu_load_average: bool = True,
    check_ibgp_pnh: bool = False,
    ibgp_pnh_start_ipv4s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_start_ipv6s: t.Optional[t.Sequence[str]] = None,
    ibgp_pnh_count: t.Optional[int] = None,
    ibgp_pnh_step: t.Optional[int] = None,
    check_bgp_convergence: bool = True,
    convergence_budget: PrecheckConvergenceBudget = (
        DEFAULT_PRECHECK_CONVERGENCE_BUDGET
    ),
    check_hardware_capacity: bool = True,
    rp_file_path: str | None = None,
    bgp_session_retry_count: int = _BGP_SESSION_RETRY_COUNT,
    bgp_session_retry_delay_seconds: float = _BGP_SESSION_RETRY_DELAY_SECONDS,
    bgp_mon: BgpMonScope = DEFAULT_BGP_MON_SCOPE,
    rib_fib_precheck_json_params: dict | None = None,
    rib_fib_precheck_retry_count: int = _RIB_FIB_RETRY_COUNT,
    rib_fib_precheck_retry_delay_seconds: int = _RIB_FIB_RETRY_DELAY_SECONDS,
    skip_rib_fib_precheck: bool = False,
    rib_fib_record_heal_latency: bool = True,
    rib_fib_heal_latency_max_sec: int = _RIB_FIB_HEAL_LATENCY_MAX_SEC,
    rib_fib_heal_latency_poll_sec: int = _RIB_FIB_HEAL_LATENCY_POLL_SEC,
) -> list[PointInTimeHealthCheck]:
    """
    Create standard prechecks for BGP tests.

    Args:
        peergroup_ibgp_v6: IPv6 iBGP peer group name
        peergroup_ibgp_v4: IPv4 iBGP peer group name
        precheck_thresholds: Hardware capacity thresholds (optional)
        expected_established_sessions: Expected number of established BGP sessions
        cpu_baseline: CPU load average baseline threshold. The gate fails when
            the 1, 5 OR 15-minute average exceeds it, so in practice the
            volatile 1-minute figure decides. Applies to the callers that do
            not pass a value of their own, currently the churn/storm and
            drain-undrain profiles; the standard-shape profiles thread 8.0
            (6.0 for runtime update) through ProfileContext. Raised from 4.0
            because the gate samples immediately after setup has converged the
            full session count, so the 1-minute average still carries that
            convergence and 4.0 left no headroom for it.
        check_cpu_load_average: Add the startup CPU load-average gate. Disable
            when resource utilization is collected by non-terminating periodic
            telemetry instead.
        check_ibgp_pnh: Enable iBGP PNH metric check (only for Open/R profiles)
        ibgp_pnh_start_ipv4s: IPv4 route-range starts from the bound topology.
        ibgp_pnh_start_ipv6s: IPv6 route-range starts from the bound topology.
        ibgp_pnh_count: Synthetic nodes per range, from the resolved Open/R
            injection plan, so readiness covers the whole injected range
            rather than its first address.
        ibgp_pnh_step: Address stride within a range, from the same plan.
        check_bgp_convergence: Add the BGP++ initialization-events convergence
            precheck (default True). Asserts the device reached INITIALIZED
            within the convergence threshold (self-waits up to the hard
            timeout). The strict canonical-sequence and EOR-timer-expiry
            assertions stay relaxed; see the comment at the check for why.
        convergence_budget: Per-binding budget for the startup-convergence
            precheck: the soft SLA it scores against, the hard cap it observes
            for, and whether a late-but-complete convergence fails the gate.
            Defaults to the shared FY26 budget (600s SLA, cap equal to it,
            late convergence fatal).
        check_hardware_capacity: Add the startup FEC/ECMP capacity gate.
            Defaults to True for existing EBB callers. Set False when the
            qualification case does not define hardware-capacity preconditions.
        rp_file_path: Path to routing policy file (optional)
        bgp_session_retry_count: Number of retries for the BGP session
            establish check on FAIL (default 3). Retries the full
            data-fetch + validation cycle with exponential backoff
            (multiplier 1.5x). Set to 0 for single-shot behavior.
        bgp_session_retry_delay_seconds: Base delay in seconds before the
            first retry (default 10.0). Subsequent delays grow by 1.5x:
            10s, 15s, 22.5s.
        bgp_mon: Which BGP-MON peers to exclude from session establish checks
            via ``parent_prefixes_to_ignore``, and on which chassis. BGP_MON
            IXIA peers flap frequently and cause false health check failures,
            so the default excludes them on the default chassis.
        rib_fib_precheck_json_params: Optional extra params forwarded to the
            RIB-FIB consistency precheck (e.g. parent prefixes to ignore).
            Mirrors ``rib_fib_json_params`` on ``create_standard_postchecks``.
        rib_fib_precheck_retry_count: Retry count for the RIB-FIB consistency
            precheck on FAIL (default 5). The precheck runs right after setup —
            including a BGP daemon restart / cold start — where RIB->FIB is
            still converging (~117.8s observed on a daemon-restart re-converge),
            so it retries the full data-fetch + validation cycle with
            exponential backoff (multiplier 1.5x) to let convergence settle
            before failing a transient. Set to 0 for single-shot behavior.
        rib_fib_precheck_retry_delay_seconds: Base delay in seconds before the
            first retry (default 30). Subsequent delays grow by 1.5x:
            30s, 45s, 67.5s, 101s, 152s (re-checks at ~30/75/142/244/396s).
        skip_rib_fib_precheck: Opt-out hatch for the RIB-FIB consistency
            precheck. Default False (precheck always runs). Set True only for
            chained-playbook scenarios that legitimately accept drift carried
            over from a prior playbook.
        rib_fib_record_heal_latency: Opt in to the post-verdict heal-latency
            probe on RIB-FIB precheck FAIL (paste P2390924278). Default
            **True** for all EBB conveyor configs so a precheck FAIL is
            self-classifying — healed-within-Xs (transient, recovery
            race carried over from a prior playbook / setup) vs
            did-not-heal-within (persistent — the real bug). Probe is
            diagnostic-only; never alters PASS/FAIL.
        rib_fib_heal_latency_max_sec: Probe cap for the precheck
            (default 480s, covers observed ~430s cold-boot heal).
        rib_fib_heal_latency_poll_sec: Probe poll interval (default 10s).

    Returns:
        List of standard precheck health checks
    """
    # Lazy import to avoid a load-time circular import: importing the conveyor
    # package eagerly pulls in ebb testconfigs that import back into
    # playbook_definitions. Deferring to call-time breaks the cycle. This only
    # surfaced under TAAC_OSS=1, where the internal-module load order that
    # otherwise masks the cycle is absent.
    if precheck_thresholds is None:
        precheck_thresholds = get_precheck_thresholds()

    bgp_mon_ignore = bgp_mon.ignore_prefixes()

    prechecks = [
        # Pre-condition 1: Verify no established BGP sessions between DUT and traffic generators
        create_bgp_session_establish_check(
            expected_established_sessions_static=expected_established_sessions,
            parent_prefixes_to_ignore=bgp_mon_ignore,
            check_id="startup_bgp_session_verification",
            retry_count=bgp_session_retry_count,
            retry_delay_seconds=bgp_session_retry_delay_seconds,
        ),
        *(
            [
                # Pre-condition 2: Confirm CPU load-average is stable and within baseline levels
                create_system_cpu_load_average_check(
                    baseline=cpu_baseline,
                    check_id="startup_cpu_load_average_baseline",
                )
            ]
            if check_cpu_load_average
            else []
        ),
        # Pre-condition 3: Make sure that GR is not enabled on iBGP-mesh (IPv6)
        create_bgp_graceful_restart_check(
            peer_group_name=peergroup_ibgp_v6,
            expected_graceful_restart_enabled=False,
            check_id="startup_bgp_graceful_restart_disabled_check_v6",
        ),
        # Pre-condition 3: Make sure that GR is not enabled on iBGP-mesh (IPv4)
        create_bgp_graceful_restart_check(
            peer_group_name=peergroup_ibgp_v4,
            expected_graceful_restart_enabled=False,
            check_id="startup_bgp_graceful_restart_disabled_check_v4",
        ),
    ]

    if check_hardware_capacity:
        prechecks.append(
            create_hardware_capacity_check(
                fec_threshold=precheck_thresholds.fec_threshold,
                ecmp_threshold=precheck_thresholds.ecmp_threshold,
                max_ecmp_level1=precheck_thresholds.max_ecmp_level1,
                max_ecmp_level2=precheck_thresholds.max_ecmp_level2,
                max_ecmp_level3=precheck_thresholds.max_ecmp_level3,
                watermark_delta_threshold=precheck_thresholds.watermark_delta_threshold,
                check_watermarks=precheck_thresholds.check_watermarks,
                check_ecmp_levels=(
                    None if precheck_thresholds.check_ecmp_levels else False
                ),
                check_id="startup_hardware_capacity_baseline",
                **get_retry_kwargs(hc_types.CheckName.HARDWARE_CAPACITY_CHECK),
            )
        )

    # Pre-condition 5: BGP++ initialization-events convergence — assert the
    # device reached INITIALIZED, and score how long that took against the
    # soft SLA. Self-waits up to the hard timeout for post-restart
    # convergence; the hard timeout is passed explicitly so a binding can keep
    # observing past the SLA and report the real duration.
    #
    # The strict canonical-sequence and EOR-timer-expiry assertions are relaxed
    # (fail_on_eor_expired/validate_sequence=False). They were relaxed for a
    # premature EoR timer that BGP++ has since fixed (D109742699, PeerManagerBB:
    # the wait now starts at the first established session). The timer can
    # still expire when an IXIA peer never establishes -- ixia03 peers stall
    # after OPEN, BGP-MON included -- which also emits an out-of-order late
    # ALL_EOR_RECEIVED. Re-enable both once runs converge without expiry.
    if check_bgp_convergence:
        prechecks.append(
            create_bgp_convergence_check(
                convergence_threshold=convergence_budget.threshold_seconds,
                hard_timeout_seconds=convergence_budget.hard_timeout_seconds,
                fail_on_eor_expired=False,
                # Serialize only the opt-out: the runtime already fails a late
                # convergence, so emitting True everywhere would change every
                # config's payload without changing any behaviour.
                fail_on_converged_late=(
                    None if convergence_budget.fail_on_converged_late else False
                ),
                validate_sequence=False,
                check_id="startup_bgp_convergence",
            )
        )

    # Conditionally add iBGP PNH check only for Open/R profiles
    if check_ibgp_pnh:
        prechecks.append(
            create_ibgp_pnh_metric_check(
                expected_openr_metric=10,
                expected_openr_ad=10,
                check_id="startup_ibgp_pnh_verification",
                start_ipv4s=ibgp_pnh_start_ipv4s,
                start_ipv6s=ibgp_pnh_start_ipv6s,
                count=ibgp_pnh_count,
                step=ibgp_pnh_step,
            )
        )

    if rp_file_path is not None:
        prechecks.append(
            create_file_exists_check(
                file_path=rp_file_path,
                check_id="startup_rp_file_exists",
            )
        )

    # Pre-condition 5: RIB-FIB consistency baseline.
    # Detects drift carried over from prior playbook OR from test-setup
    # (the T274256815 setup-time NH-race per RFC P2381158727). The precheck
    # runs right after setup (incl. BGP daemon restart / cold start) where
    # RIB->FIB is still converging (~117.8s observed on a daemon restart),
    # so it retries with exponential backoff to let convergence settle
    # rather than failing a transient recovery race.
    # A FAIL after that budget pins the drift to setup OR a prior playbook;
    # a PASS here followed by a POSTCHECK FAIL pins drift to this
    # playbook's workload. That attribution is the diagnostic value.
    if not skip_rib_fib_precheck:
        prechecks.append(
            create_bgp_rib_fib_consistency_check(
                check_id="rib_fib_consistency_precheck",
                extra_json_params=rib_fib_precheck_json_params,
                retry_count=rib_fib_precheck_retry_count,
                retry_delay_seconds=rib_fib_precheck_retry_delay_seconds,
                record_heal_latency=rib_fib_record_heal_latency,
                heal_latency_max_sec=rib_fib_heal_latency_max_sec,
                heal_latency_poll_sec=rib_fib_heal_latency_poll_sec,
            )
        )

    return prechecks


def create_standard_postchecks(
    postcheck_thresholds=None,
    convergence_threshold: int = _BGP_CONVERGENCE_THRESHOLD_SECONDS,
    convergence_hard_timeout_seconds: int | None = None,
    services_to_check: list[str] | None = None,
    daemons_to_check: list[str] | None = None,
    expected_message_types: list[str] | None = None,
    unexpected_message_types: list[str] | None = None,
    check_bgp_convergence: bool = True,
    fail_on_eor_expired: bool = True,
    expected_restarted_services: list[str] | None = None,
    restart_start_time_jq_var: str | None = None,
    expected_established_session_count: int | None = None,
    rib_fib_json_params: dict | None = None,
    bgp_session_retry_count: int = _BGP_SESSION_RETRY_COUNT,
    bgp_session_retry_delay_seconds: float = _BGP_SESSION_RETRY_DELAY_SECONDS,
    rib_fib_retry_count: int = _RIB_FIB_RETRY_COUNT,
    rib_fib_retry_delay_seconds: float = _RIB_FIB_RETRY_DELAY_SECONDS,
    bgp_mon: BgpMonScope = DEFAULT_BGP_MON_SCOPE,
    rib_fib_record_heal_latency: bool = True,
    rib_fib_heal_latency_max_sec: int = _RIB_FIB_HEAL_LATENCY_MAX_SEC,
    rib_fib_heal_latency_poll_sec: int = _RIB_FIB_HEAL_LATENCY_POLL_SEC,
    log_window_start_jq_var: str = "test_case_start_time",
    log_window_end_jq_var: str | None = "test_case_end_time",
) -> list[PointInTimeHealthCheck]:
    """
    Create standard postchecks for BGP tests.

    Args:
        postcheck_thresholds: Hardware capacity thresholds (optional)
        convergence_threshold: BGP convergence time threshold in seconds
        convergence_hard_timeout_seconds: Optional hard observation cap for BGP
            convergence. When larger than ``convergence_threshold``, an SLA
            breach remains a failure while observation continues to capture the
            actual convergence time.
        services_to_check: List of EOS Sand agents to check via 'show agent uptime'
            (optional, defaults to ["Bgpcpp", "FibAgent", "FibAgentBgp"])
        daemons_to_check: List of EOS daemons to check via 'show daemon'. Daemons
            are distinct from Sand agents and must be checked with a different EOS
            command. (optional, defaults to ["FibBgpGrpc"])
        expected_message_types: Expected BGP message types for tcpdump check (optional)
        unexpected_message_types: Unexpected BGP message types for tcpdump check (optional)
        check_bgp_convergence: Enable BGP convergence check (default: True)
        expected_restarted_services: List of services that were intentionally restarted
            during the test. For these services, the restart check compares uptime
            against restart_start_time (when the restart completed) instead of the full
            test duration to detect silent crashes after the intentional restart.
            Requires restart_start_time_jq_var to be set. (optional)
        restart_start_time_jq_var: jq variable name (e.g., "daemon_restart_time") that
            holds the unix timestamp of when the intentional restart completed. This
            should be recorded via a record_jq_timestamp custom step right after the
            daemon enable step. Required when expected_restarted_services is set.
        expected_established_session_count: Expected number of established BGP sessions.
            When set, the BGP_SESSION_ESTABLISH_CHECK uses this count instead of
            requiring all sessions to be established. Useful for devices where some
            sessions (e.g. BGP MON) remain IDLE. (optional)
        rib_fib_json_params: Optional dict of extra json_params for the RIB-FIB
            consistency check (e.g., {"debug_route_attributes": True}).
        bgp_session_retry_count: Number of retries for the BGP session
            establish check on FAIL (default 3). Retries the full
            data-fetch + validation cycle with exponential backoff
            (multiplier 1.5x). Set to 0 for single-shot behavior.
        bgp_session_retry_delay_seconds: Base delay in seconds before the
            first retry (default 10.0). Subsequent delays grow by 1.5x:
            10s, 15s, 22.5s.
        rib_fib_retry_count: Number of retries for the RIB-FIB consistency
            check on FAIL (default 5). Handles transient mismatches during
            FIB convergence after route churn (~117.8s observed), retrying
            the full cycle with exponential backoff (multiplier 1.5x).
        rib_fib_retry_delay_seconds: Base delay in seconds before the
            first retry (default 30.0). Subsequent delays grow by 1.5x:
            30s, 45s, 67.5s, 101s, 152s (re-checks at ~30/75/142/244/396s).
        bgp_mon: Which BGP-MON peers to exclude from the session establish and
            peer-route checks via ``parent_prefixes_to_ignore``, and on which
            chassis. BGP_MON IXIA peers flap frequently and cause false health
            check failures, so the default excludes them on the default
            chassis. Note this does NOT gate the BGP_TCPDUMP_CHECK, which is
            added purely on the message-type args above.
        rib_fib_record_heal_latency: Opt in to the post-verdict heal-latency
            probe on RIB-FIB postcheck FAIL (paste P2390924278). Default
            **True** for all EBB conveyor configs so a postcheck FAIL is
            self-classifying — healed-within-Xs (transient, recovery
            race after this playbook's workload) vs did-not-heal-within
            (persistent — the real bug). Probe is diagnostic-only;
            never alters PASS/FAIL.
        rib_fib_heal_latency_max_sec: Probe cap for the postcheck
            (default 480s, covers observed ~430s cold-boot heal).
        rib_fib_heal_latency_poll_sec: Probe poll interval (default 10s).
        log_window_start_jq_var: jq variable holding the start of the window the
            two log checks scan (default: playbook start).
        log_window_end_jq_var: jq variable holding the end of that window
            (default: playbook end). ``None`` ends the window when the check
            runs, for checks that run before the playbook ends.

    Returns:
        List of standard postcheck health checks
    """
    # Lazy import to break a load-time circular import (see
    # create_standard_prechecks); required for TAAC_OSS=1.
    if postcheck_thresholds is None:
        postcheck_thresholds = get_postcheck_thresholds()

    if services_to_check is None:
        services_to_check = ["Bgpcpp", "FibAgent", "FibAgentBgp"]

    if daemons_to_check is None:
        daemons_to_check = ["FibBgpGrpc"]

    bgp_mon_ignore = bgp_mon.ignore_prefixes()

    postchecks: list[PointInTimeHealthCheck] = []

    # Conditionally add BGP convergence check. validate_sequence is disabled: a
    # peer that never sends End-of-RIB (e.g. an IXIA peer that never establishes)
    # lets the EoR timer expire and emits an out-of-order late ALL_EOR_RECEIVED.
    # The BGP++ premature-timer fix (D109742699) has landed; re-enable once runs
    # converge without expiry.
    if check_bgp_convergence:
        postchecks.append(
            create_bgp_convergence_check(
                convergence_threshold=convergence_threshold,
                hard_timeout_seconds=convergence_hard_timeout_seconds,
                fail_on_eor_expired=fail_on_eor_expired,
                validate_sequence=False,
                check_id="postcheck_bgp_convergence_time",
            )
        )

    # Run BGP session health check to verify all sessions are established
    if expected_established_session_count is not None:
        bgp_session_check = create_bgp_session_establish_check(
            expected_established_sessions=expected_established_session_count,
            parent_prefixes_to_ignore=bgp_mon_ignore,
            retry_count=bgp_session_retry_count,
            retry_delay_seconds=bgp_session_retry_delay_seconds,
        )
    else:
        bgp_session_check = create_bgp_session_establish_check(
            parent_prefixes_to_ignore=bgp_mon_ignore,
            retry_count=bgp_session_retry_count,
            retry_delay_seconds=bgp_session_retry_delay_seconds,
        )

    postchecks.extend(
        [
            bgp_session_check,
            # Run BGP Stale Route Check
            create_bgp_stale_route_check(),
            # System-level log parsing check
            create_log_parsing_check(
                json_params={
                    "agent_name": "Bgpcpp",
                    "exclude_regex": "Memory Limit Reached",
                },
                start_time_jq_var=log_window_start_jq_var,
                end_time_jq_var=log_window_end_jq_var,
                check_id="system_level_log_check",
            ),
            # BGP time-bound log check
            create_log_parsing_check(
                json_params={"check_system_logs": True},
                start_time_jq_var=log_window_start_jq_var,
                end_time_jq_var=log_window_end_jq_var,
                check_id="bgp_time_bound_check",
            ),
            # RIB-FIB consistency check
            create_bgp_rib_fib_consistency_check(
                check_id="rib_fib_consistency_postcheck",
                extra_json_params=rib_fib_json_params,
                retry_count=rib_fib_retry_count,
                retry_delay_seconds=rib_fib_retry_delay_seconds,
                record_heal_latency=rib_fib_record_heal_latency,
                heal_latency_max_sec=rib_fib_heal_latency_max_sec,
                heal_latency_poll_sec=rib_fib_heal_latency_poll_sec,
            ),
            # Service restart check
            create_service_restart_check(
                services=services_to_check,
                daemons=daemons_to_check,
                expected_restarted_services=expected_restarted_services,
                restart_start_time_jq_var=restart_start_time_jq_var,
            ),
        ]
    )

    if expected_message_types is not None and unexpected_message_types is not None:
        # TCP Dump check
        postchecks.append(
            create_bgp_tcpdump_check(
                expected_message_types=expected_message_types,
                unexpected_message_types=unexpected_message_types,
            )
        )

    return postchecks


EXPECTED_RECOVERED_RESOURCE_MNEMONICS: tuple[str, ...] = (
    "FEC_RESOURCE",
    "ROUTING_MPLS_TUNNEL_RESOURCE",
)


def allow_expected_recovered_resource_logs(
    check: PointInTimeHealthCheck,
) -> PointInTimeHealthCheck:
    """Tolerate an EOS resource-full log the same window recovered from.

    A workload that builds wide intermediate nexthop groups can transiently
    overflow a hardware resource table and recover within seconds. The
    system-log check still fails on a resource that stays full.
    """
    if check.check_id != "bgp_time_bound_check" or check.check_params is None:
        return check
    params = check.check_params
    json_params = json.loads(params.json_params or "{}")
    if not json_params.get("check_system_logs"):
        return check
    json_params["allowed_recovered_resource_mnemonics"] = list(
        EXPECTED_RECOVERED_RESOURCE_MNEMONICS
    )
    return check(check_params=params(json_params=json.dumps(json_params)))


def create_standard_snapshot_checks(
    skip_flap_check: bool = False,
    skip_uptime_check: bool = False,
    pre_snapshot_checkpoint_id: str | None = None,
    post_snapshot_checkpoint_id: str | None = None,
    expected_peer_identity: dict[str, str] | None = None,
    parent_prefixes_to_ignore: list[str] | None = None,
    bgp_mon: BgpMonScope = DEFAULT_BGP_MON_SCOPE,
) -> list[SnapshotHealthCheck]:
    """
    Create standard snapshot checks for BGP tests.

    Args:
        skip_flap_check: Skip BGP session flap detection (default: False)
        skip_uptime_check: Skip BGP session uptime validation (default: False)
        pre_snapshot_checkpoint_id: Custom checkpoint ID for pre-snapshot (default: "test_case_start")
        post_snapshot_checkpoint_id: Custom checkpoint ID for post-snapshot (default: "test_case_end")
        expected_peer_identity: Optional {peer_addr: local_addr} mapping for
            peer identity validation, as returned by get_common_setup_tasks
            or get_update_packing_setup_tasks.
        parent_prefixes_to_ignore: Optional list of CIDR prefixes to ignore in
            BGP session snapshot checks (e.g. ["10.171.28.0/24"] to skip iBGP MP Plane 4 IPv4 peers)
        bgp_mon: Which BGP-MON peers to exclude from snapshot checks (appended
            to ``parent_prefixes_to_ignore``), and on which chassis. BGP_MON
            IXIA peers flap frequently and cause false snapshot check
            failures, so the default excludes them on the default chassis.

    Returns:
        List of standard snapshot health checks
    """
    # Lazy import to break a load-time circular import (see
    # create_standard_prechecks); required for TAAC_OSS=1.
    all_prefixes_to_ignore = list(parent_prefixes_to_ignore or [])
    all_prefixes_to_ignore.extend(bgp_mon.ignore_prefixes() or [])

    return [
        create_core_dumps_snapshot_check(
            pre_snapshot_checkpoint_id=pre_snapshot_checkpoint_id,
            post_snapshot_checkpoint_id=post_snapshot_checkpoint_id,
        ),
        create_bgp_session_snapshot_check(
            parent_prefixes_to_ignore=all_prefixes_to_ignore or None,
            skip_flap_check=skip_flap_check,
            skip_uptime_check=skip_uptime_check,
            expected_peer_identity=expected_peer_identity,
            pre_snapshot_checkpoint_id=pre_snapshot_checkpoint_id,
            post_snapshot_checkpoint_id=post_snapshot_checkpoint_id,
        ),
    ]
