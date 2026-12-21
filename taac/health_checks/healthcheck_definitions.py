# Copyright (c) Meta Platforms, Inc. and affiliates.

# pyre-unsafe
"""Canonical health check factory functions.

Every PointInTimeHealthCheck / SnapshotHealthCheck construction in TAAC
should use a factory from this module.  Gate test
``test_no_inline_healthcheck_construction`` enforces this.

Migration: as inline HC construction in test configs is replaced, the
corresponding factory is added here and the old call site is removed
from the gate-test allowlist.
"""

import json
import typing as t

from taac.utils.characterization import (
    CPU_SUMMARY_JQ_VAR,
    RSS_SUMMARY_JQ_VAR,
)
from taac.utils.json_thrift_utils import thrift_to_json
from taac.health_check.health_check import types as hc_types
from taac.test_as_a_config.types import (
    Params,
    ParamValue,
    PointInTimeHealthCheck,
    SnapshotHealthCheck,
    TransformFunction,
)

_PV = ParamValue


def create_fpf_remote_prefix_lifecycle_check(
    *,
    mode: str = "present",
    runner_device: str = "",
    scalar_expectations: t.Optional[t.List[t.List[t.Any]]] = None,
    a_hrt_positive_expected: t.Optional[t.Dict[str, t.Dict[str, t.List[int]]]] = None,
    a_hrt_remote_failure_expected: t.Optional[
        t.Dict[str, t.Dict[str, t.List[int]]]
    ] = None,
    b_hrt_positive_expected: t.Optional[t.Dict[str, t.Dict[str, t.List[int]]]] = None,
    b_hrt_remote_failure_expected: t.Optional[
        t.Dict[str, t.Dict[str, t.List[int]]]
    ] = None,
    deadline_sec: int = 120,
    outage_tolerant_collectors: t.Optional[t.List[str]] = None,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """Build the exact A/B remote-prefix lifecycle check."""
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FPF_REMOTE_PREFIX_LIFECYCLE_CHECK,
        check_params=Params(
            json_params=json.dumps(
                {
                    "mode": mode,
                    "runner_device": runner_device,
                    "scalar_expectations": scalar_expectations or [],
                    "a_hrt_positive_expected": a_hrt_positive_expected or {},
                    "a_hrt_remote_failure_expected": (
                        a_hrt_remote_failure_expected or {}
                    ),
                    "b_hrt_positive_expected": b_hrt_positive_expected or {},
                    "b_hrt_remote_failure_expected": (
                        b_hrt_remote_failure_expected or {}
                    ),
                    "deadline_sec": deadline_sec,
                    "outage_tolerant_collectors": (outage_tolerant_collectors or []),
                }
            )
        ),
        check_id=check_id,
    )


def _is_same_device_name(left: str, right: str) -> bool:
    def normalize(device_name: str) -> str:
        normalized = device_name.rstrip(".").casefold()
        for suffix in (".facebook.com", ".tfbnw.net"):
            if normalized.endswith(suffix):
                return normalized[: -len(suffix)]
        return normalized

    return normalize(left) == normalize(right)


def create_bare_health_check(check_name: hc_types.CheckName) -> PointInTimeHealthCheck:
    """Wrap a CheckName as a bare PointInTimeHealthCheck (no params).

    Adapter for runtime call sites that have a `CheckName` enum value but no
    static knowledge of which dedicated factory applies. Static call sites
    should prefer the per-CheckName factory below (e.g.
    `create_bgp_session_establish_check`).
    """
    return PointInTimeHealthCheck(name=check_name)


def create_device_core_dumps_check(
    core_dumps_to_ignore: t.Optional[t.List[str]] = None,
    use_start_time: bool = True,
    use_end_time: bool = False,
    start_time_jq_var: str = "test_case_start_time",
    core_dump_processes_to_ignore: t.Optional[t.List[str]] = None,
) -> PointInTimeHealthCheck:
    """DEVICE_CORE_DUMPS_CHECK — detects new device core dumps.

    Only cores whose mtime falls in ``(start_time, end_time]`` are flagged. The
    check itself is fail-safe: if ``start_time`` resolves to 0/null/missing it
    anchors to *now* (flags nothing pre-existing) rather than the epoch (which
    would flag every historical core), and ``end_time`` defaults to *now* when
    not supplied. See ``DeviceCoreDumpsHealthCheck._resolve_time_window``.

    Args:
        core_dumps_to_ignore: Exact core filenames whose dumps should not fail.
        core_dump_processes_to_ignore: Opt-in process names matched against
            FBOSS packaged core/metadata paths; does not change legacy matching.
        use_start_time: When True (default), scopes the check to dumps after
            the jq timestamp named by ``start_time_jq_var``. Set False for the
            bare variant (no check_params).
        use_end_time: When True, additionally emits ``end_time`` from
            ``.test_case_end_time`` to bound the upper edge of the window.
            Note: ``test_case_end_time`` is not yet populated in the jq context
            at POST_TEST-check evaluation time, so it currently resolves to
            null — the check then falls back to *now*, which is the desired
            behavior anyway. Kept for forward-compatibility.
    """
    if (
        not use_start_time
        and not use_end_time
        and core_dumps_to_ignore is None
        and core_dump_processes_to_ignore is None
    ):
        return PointInTimeHealthCheck(name=hc_types.CheckName.DEVICE_CORE_DUMPS_CHECK)
    json_payload: t.Dict[str, t.Any] = {}
    if core_dumps_to_ignore is not None:
        json_payload["core_dumps_to_ignore"] = core_dumps_to_ignore
    if core_dump_processes_to_ignore is not None:
        json_payload["core_dump_processes_to_ignore"] = core_dump_processes_to_ignore
    jq_params: t.Dict[str, str] = {}
    if use_start_time:
        jq_params["start_time"] = f".{start_time_jq_var}"
    if use_end_time:
        jq_params["end_time"] = ".test_case_end_time"
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.DEVICE_CORE_DUMPS_CHECK,
        check_params=Params(
            json_params=json.dumps(json_payload),
            jq_params=jq_params if jq_params else None,
        ),
    )


def create_bgp_session_establish_check(
    ignore_all_prefixes_except: t.Optional[t.List[str]] = None,
    parent_prefixes_to_ignore: t.Optional[t.List[str]] = None,
    expected_established_sessions: t.Optional[int] = None,
    expected_established_sessions_static: t.Optional[int] = None,
    max_established_sessions: t.Optional[int] = None,
    min_established_pct: t.Optional[float] = None,
    max_session_uptime_sec: t.Optional[float] = None,
    session_restarted_after_jq_var: t.Optional[str] = None,
    verbose: bool = False,
    check_id: t.Optional[str] = None,
    check_scope: t.Optional["hc_types.Scope"] = None,
    retry_count: t.Optional[int] = None,
    retry_delay_seconds: t.Optional[float] = None,
    retry_delay_multiplier: t.Optional[float] = None,
) -> PointInTimeHealthCheck:
    """BGP_SESSION_ESTABLISH_CHECK — verifies BGP sessions reach Established.

    Args:
        ignore_all_prefixes_except: When set, only sessions for these peer
            addresses are checked.
        expected_established_sessions: When set, asserts the exact number of
            sessions that should be in Established state (json_params variant).
        expected_established_sessions_static: Same assertion via the
            `static_params` ParamValue variant (used by EBB). Mutually
            exclusive with `expected_established_sessions`.
        max_established_sessions: Maximum number of sessions that may be
            Established. Use this for a MID_TEST assertion that traffic caused
            the expected session degradation.
        min_established_pct: Minimum fraction of sessions that must be
            Established (0.0–1.0). E.g. 0.5 = at least 50% must be up.
            When set, overrides the default all-or-nothing behavior.
        max_session_uptime_sec: When set, additionally validates that at
            least one established session has ``uptime <= max_session_uptime_sec``,
            confirming sessions came up recently after a process restart.
            Use as a postcheck for BGP/agent restart test cases.
        session_restarted_after_jq_var: When set, resolves the named TAAC jq
            variable (normally ``test_case_start_time``) into an epoch and
            requires at least one currently Established session to have been
            established after that epoch. This is suitable for a MID_TEST
            assertion that stress traffic actually caused a BGP flap.
        verbose: Pass ``verbose=True`` through to the check for richer logs.
        retry_count: Number of retries after the initial attempt when the
            check returns FAIL.  0 (default) = single-shot, no retry.
            The retry wraps the **full** data-fetch + validation cycle in
            ``AbstractPointInTimeHealthCheck.run()``, so each attempt
            re-fetches live data from the device.
        retry_delay_seconds: Base delay in seconds before the first retry
            (default 5.0).  Subsequent delays grow by
            ``retry_delay_multiplier`` each attempt:
            ``delay(n) = retry_delay_seconds * retry_delay_multiplier ** n``.
        retry_delay_multiplier: Exponential backoff multiplier applied to
            the delay after each retry (default 1.5).
            1.0 = constant delay, 1.5 = 50 % longer each retry,
            2.0 = double each retry.
    """
    count_constraints = sum(
        value is not None
        for value in (
            expected_established_sessions,
            expected_established_sessions_static,
            max_established_sessions,
            min_established_pct,
        )
    )
    if count_constraints > 1:
        raise ValueError(
            "expected_established_sessions, expected_established_sessions_static, "
            "max_established_sessions, and min_established_pct are mutually "
            "exclusive"
        )
    json_payload: t.Dict[str, t.Any] = {}
    if ignore_all_prefixes_except is not None:
        json_payload["ignore_all_prefixes_except"] = ignore_all_prefixes_except
    if expected_established_sessions is not None:
        # JSON key is `expected_established_session_count` to match the
        # underlying check implementation; the Python kwarg name uses the
        # idiomatic plural for ergonomics. Placed before `parent_prefixes_to_ignore`
        # to preserve byte-equivalence with prior inline constructions.
        json_payload["expected_established_session_count"] = (
            expected_established_sessions
        )
    if parent_prefixes_to_ignore is not None:
        json_payload["parent_prefixes_to_ignore"] = parent_prefixes_to_ignore
    if max_established_sessions is not None:
        json_payload["max_established_session_count"] = max_established_sessions
    if min_established_pct is not None:
        json_payload["min_established_pct"] = min_established_pct
    if max_session_uptime_sec is not None:
        json_payload["max_session_uptime_sec"] = max_session_uptime_sec
    if verbose:
        json_payload["verbose"] = True
    if retry_count is not None:
        json_payload["retry_count"] = retry_count
    if retry_delay_seconds is not None:
        json_payload["retry_delay_seconds"] = retry_delay_seconds
    if retry_delay_multiplier is not None:
        json_payload["retry_delay_multiplier"] = retry_delay_multiplier
    static_params = None
    if expected_established_sessions_static is not None:
        # `static_params` is the ParamValue-typed variant (used by EBB)
        static_params = {
            "expected_established_session_count": _PV(
                int_value=expected_established_sessions_static,
            ),
        }
    # Emit check_params=None when no payload to match the inline-construction
    # serialized output (PointInTimeHealthCheck(name=...) → check_params=None).
    jq_params = None
    if session_restarted_after_jq_var is not None:
        jq_params = {"session_restarted_after": f".{session_restarted_after_jq_var}"}
    check_params = None
    if json_payload or static_params or jq_params:
        check_params = Params(
            json_params=json.dumps(json_payload) if json_payload else None,
            static_params=static_params,
            jq_params=jq_params,
        )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.BGP_SESSION_ESTABLISH_CHECK,
        check_params=check_params,
        check_id=check_id,
        check_scope=check_scope,
    )


def create_openr_spark_neighbor_check(
    expected_neighbor_count: t.Optional[int] = None,
    expected_neighbors: t.Optional[t.List[str]] = None,
    allow_zero: bool = False,
    check_id: t.Optional[str] = None,
    check_scope: t.Optional["hc_types.Scope"] = None,
    retry_count: t.Optional[int] = None,
    retry_delay_seconds: t.Optional[float] = None,
    retry_delay_multiplier: t.Optional[float] = None,
    *,
    min_neighbor_count: int | None = None,
) -> PointInTimeHealthCheck:
    """OPENR_SPARK_NEIGHBOR_CHECK — verifies Open/R Spark neighbors are ESTABLISHED.

    Args:
        expected_neighbor_count: Exact number of ESTABLISHED neighbors expected.
            When set, the check FAILs if the count differs. If omitted, the
            count is derived from ``expected_neighbors`` or the device topology.
        min_neighbor_count: Optional lower bound for an explicit expected count.
            Named neighbors and the upper bound remain mandatory.
        expected_neighbors: Optional list of expected neighbor node names. Each
            must be present and ESTABLISHED, otherwise the check FAILs.
        allow_zero: Set True to allow 0 neighbors (e.g. isolated-node test).
            Defaults to False, so an empty neighbor set FAILs.
        retry_count: Number of retries after the initial attempt when the check
            returns FAIL. 0 (default) = single-shot. Each attempt re-fetches
            live data from the device.
        retry_delay_seconds: Base delay in seconds before the first retry.
        retry_delay_multiplier: Exponential backoff multiplier applied to the
            delay after each retry.
    """
    json_payload: t.Dict[str, t.Any] = {}
    if min_neighbor_count is not None:
        if (
            expected_neighbor_count is None
            or not 0 < min_neighbor_count <= expected_neighbor_count
        ):
            raise ValueError(
                "min_neighbor_count must be between 1 and expected_neighbor_count"
            )
        json_payload["min_neighbor_count"] = min_neighbor_count
    if expected_neighbor_count is not None:
        json_payload["expected_neighbor_count"] = expected_neighbor_count
    if expected_neighbors is not None:
        json_payload["expected_neighbors"] = expected_neighbors
    if allow_zero:
        json_payload["allow_zero"] = True
    if retry_count is not None:
        json_payload["retry_count"] = retry_count
    if retry_delay_seconds is not None:
        json_payload["retry_delay_seconds"] = retry_delay_seconds
    if retry_delay_multiplier is not None:
        json_payload["retry_delay_multiplier"] = retry_delay_multiplier
    check_params = None
    if json_payload:
        check_params = Params(json_params=json.dumps(json_payload))
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.OPENR_SPARK_NEIGHBOR_CHECK,
        check_params=check_params,
        check_id=check_id,
        check_scope=check_scope,
    )


def create_openr_kvstore_keys_check(
    expected_nodes: t.Optional[t.List[str]] = None,
    prefixes_per_node: t.Optional[int] = None,
    area: t.Optional[str] = None,
    device_names: t.Optional[t.List[str]] = None,
    expected_nodes_jq_var: t.Optional[str] = None,
    prefixes_per_node_jq_var: t.Optional[str] = None,
    check_id: t.Optional[str] = None,
    check_scope: t.Optional["hc_types.Scope"] = None,
    retry_count: t.Optional[int] = None,
    retry_delay_seconds: t.Optional[float] = None,
    retry_delay_multiplier: t.Optional[float] = None,
) -> PointInTimeHealthCheck:
    """OPENR_KVSTORE_KEYS_CHECK — asserts specific injected KvStore keys exist.

    For each expected synthetic node the check asserts that ``adj:<node>`` is
    present and that exactly ``prefixes_per_node`` keys match
    ``prefix:<node>:``. Scoping to the injected node names is what makes the
    assertion immune to the DUT's own real keys: a lab box already holds
    thousands of genuine ``prefix:`` keys, so a total-based count is satisfied
    by real traffic alone.

    Both expectations are normally sourced from the Open/R scale injection
    step, which derives the node list from the same topology flags it passes to
    the injector. A check with neither FAILs rather than skipping.

    Args:
        expected_nodes: synthetic node names that must be present. A static
            value here overrides ``expected_nodes_jq_var``.
        prefixes_per_node: exact number of ``prefix:`` keys per expected node,
            i.e. the injector's ``num_prefixes_per_node``.
        area: restrict the audit to one KvStore area. Default: all areas.
        device_names: restrict the check to these devices. Device health checks
            run across the whole topology, so a DUT + helper rig must scope the
            assertion to the DUT.
        expected_nodes_jq_var / prefixes_per_node_jq_var: jq variables holding
            the expectations published by the injection step. This is the
            shipped wiring.
        retry_count: retries after the initial attempt when the check FAILs.
            KvStore flooding settles asynchronously, so a short retry is
            usually appropriate here.
    """
    json_payload: t.Dict[str, t.Any] = {}
    for key, value in (
        ("expected_nodes", expected_nodes),
        ("prefixes_per_node", prefixes_per_node),
        ("area", area),
        ("device_names", device_names),
        ("retry_count", retry_count),
        ("retry_delay_seconds", retry_delay_seconds),
        ("retry_delay_multiplier", retry_delay_multiplier),
    ):
        if value is not None:
            json_payload[key] = value

    jq_params: t.Dict[str, str] = {}
    for key, jq_var in (
        ("expected_nodes", expected_nodes_jq_var),
        ("prefixes_per_node", prefixes_per_node_jq_var),
    ):
        # A static expectation wins over the jq-sourced one so a run can
        # deliberately tighten the gate without rewiring the injection step.
        if jq_var is not None and key not in json_payload:
            jq_params[key] = f".{jq_var}"

    check_params = None
    if json_payload or jq_params:
        check_params = Params(
            json_params=json.dumps(json_payload) if json_payload else None,
            jq_params=jq_params or None,
        )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.OPENR_KVSTORE_KEYS_CHECK,
        check_params=check_params,
        check_id=check_id,
        check_scope=check_scope,
    )


def create_bgp_rib_fib_consistency_check(
    extra_json_params: t.Optional[t.Dict[str, t.Any]] = None,
    check_id: t.Optional[str] = None,
    retry_count: t.Optional[int] = None,
    retry_delay_seconds: t.Optional[float] = None,
    retry_delay_multiplier: t.Optional[float] = None,
    record_heal_latency: t.Optional[bool] = None,
    heal_latency_max_sec: t.Optional[int] = None,
    heal_latency_poll_sec: t.Optional[int] = None,
) -> PointInTimeHealthCheck:
    """Create a point-in-time check that the BGP RIB matches the device FIB.

    Walks the BGP best-path RIB and asserts every selected prefix has a
    corresponding FIB entry (and vice versa). Used as a postcheck after
    convergence-affecting events (warmboot, BGP restart, churn stages,
    rogue-prefix injection) to catch RIB-vs-FIB drift.

    Args:
        extra_json_params: Opaque pass-through dict merged into the check's
            json_params (e.g. ``{"parent_prefixes_to_ignore": [...]}`` to
            skip rogue-injection parent prefixes that legitimately diverge).
        check_id: Optional unique identifier for the check (used by the
            framework for downstream lookup / scoping).
        retry_count: Number of retries after the initial attempt when the
            check returns FAIL.  0 (default) = single-shot, no retry.
            The retry wraps the **full** data-fetch + validation cycle in
            ``AbstractPointInTimeHealthCheck.run()``, so each attempt
            re-fetches live data from the device.
        retry_delay_seconds: Base delay in seconds before the first retry
            (default 5.0).  Subsequent delays grow by
            ``retry_delay_multiplier`` each attempt:
            ``delay(n) = retry_delay_seconds * retry_delay_multiplier ** n``.
        retry_delay_multiplier: Exponential backoff multiplier applied to
            the delay after each retry (default 1.5).
            1.0 = constant delay, 1.5 = 50 % longer each retry,
            2.0 = double each retry.
        record_heal_latency: Opt in to the post-verdict heal-latency
            probe (paste P2390924278, T274256815). When True AND the
            normal retry budget yields FAIL, the check spends up to
            ``heal_latency_max_sec`` polling the live RIB-vs-FIB diff
            so the resulting FAIL can be classified transient (healed
            mid-probe) versus persistent (still inconsistent at max).
            The probe is diagnostic-only and never changes the verdict.
            Default (None) = OFF — behavior is byte-identical to today.
        heal_latency_max_sec: Probe cap in seconds (default 480 — chosen
            to cover the observed ~430s cold-boot heal with margin).
            Only consulted when ``record_heal_latency`` is True.
        heal_latency_poll_sec: Probe poll interval in seconds (default
            10). Only consulted when ``record_heal_latency`` is True.

    Returns:
        A `PointInTimeHealthCheck` with `name=BGP_RIB_FIB_CONSISTENCY_CHECK`.
    """
    json_payload: t.Dict[str, t.Any] = {}
    if extra_json_params is not None:
        json_payload.update(extra_json_params)
    if retry_count is not None:
        json_payload["retry_count"] = retry_count
    if retry_delay_seconds is not None:
        json_payload["retry_delay_seconds"] = retry_delay_seconds
    if retry_delay_multiplier is not None:
        json_payload["retry_delay_multiplier"] = retry_delay_multiplier
    if record_heal_latency is not None:
        json_payload["rib_fib_record_heal_latency"] = record_heal_latency
    if heal_latency_max_sec is not None:
        json_payload["rib_fib_heal_latency_max_sec"] = heal_latency_max_sec
    if heal_latency_poll_sec is not None:
        json_payload["rib_fib_heal_latency_poll_sec"] = heal_latency_poll_sec

    check_params = None
    if json_payload:
        check_params = Params(json_params=json.dumps(json_payload))
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.BGP_RIB_FIB_CONSISTENCY_CHECK,
        check_params=check_params,
        check_id=check_id,
    )


def create_bgp_convergence_check(
    convergence_threshold: t.Optional[int] = None,
    hard_timeout_seconds: t.Optional[float] = None,
    poll_interval_seconds: t.Optional[float] = None,
    stability_window_seconds: t.Optional[float] = None,
    predicate_timeout_seconds: t.Optional[float] = None,
    fail_on_eor_expired: t.Optional[bool] = None,
    fail_on_converged_late: t.Optional[bool] = None,
    validate_sequence: t.Optional[bool] = None,
    extra_json_params: t.Optional[t.Dict[str, t.Any]] = None,
    check_id: t.Optional[str] = None,
    retry_count: t.Optional[int] = None,
    retry_delay_seconds: t.Optional[float] = None,
    retry_delay_multiplier: t.Optional[float] = None,
) -> PointInTimeHealthCheck:
    """BGP_CONVERGENCE_CHECK — verifies BGP convergence.

    With no kwargs, emits a bare check (no check_params). When kwargs are
    provided, only the explicitly-set keys are included in the JSON payload —
    preserving inline-construction byte equivalence at sites that omit them.
    `extra_json_params` covers custom variants (e.g. ``{"start_event": "3",
    "end_event": "4"}``) and is merged after the named kwargs.

    `convergence_threshold` remains the soft-SLA field for backward-compatible
    serialized configs. When `hard_timeout_seconds` is omitted, the runtime
    uses that same value as the hard observation cap, preserving the previous
    single-threshold behavior. Supplying a larger hard timeout keeps measuring
    after the SLA is breached without changing the eventual FAIL verdict.

    `fail_on_converged_late` decides whether a convergence that completed but
    breached the soft SLA (`CONVERGED_LATE`) fails the check. Default (None) =
    today's behavior, where only `WITHIN_SLA` passes. Setting it False keeps
    the measured time and the breach in the result message while letting a
    readiness gate pass on a device that did reach the end event; a device that
    never reached it (`NOT_CONVERGED`) still fails.

    `validate_sequence` opts into asserting the BGP++ initialization events
    occurred in the canonical order (terminal INITIALIZED reached, no present
    event out of timestamp order). Default (None) = off — byte-identical to
    today for callers that omit it.

    Args:
        hard_timeout_seconds: Maximum continuous observation time. Defaults at
            runtime to `convergence_threshold` when omitted.
        fail_on_converged_late: Whether a late-but-complete convergence fails
            the check. Runtime default is True.
        poll_interval_seconds: Delay between predicate observations. Runtime
            default is 5 seconds.
        stability_window_seconds: Continuous-convergence confirmation window.
            Runtime default is zero.
        predicate_timeout_seconds: Optional timeout for each device read. The
            overall hard timeout always bounds a predicate call as well.
        retry_count: Number of retries after the initial attempt. 0 (or None,
            the default) = single-shot. The retry wraps the full data-fetch +
            validation cycle in ``AbstractPointInTimeHealthCheck.run()``.
        retry_delay_seconds: Base delay before the first retry (run() default
            5.0 when unset). Subsequent delays grow by ``retry_delay_multiplier``.
        retry_delay_multiplier: Exponential backoff multiplier (run() default
            1.5 when unset).
    """
    observer_params = {
        "convergence_threshold": convergence_threshold,
        "hard_timeout_seconds": hard_timeout_seconds,
        "poll_interval_seconds": poll_interval_seconds,
        "stability_window_seconds": stability_window_seconds,
        "predicate_timeout_seconds": predicate_timeout_seconds,
    }
    json_payload: t.Dict[str, t.Any] = {
        key: value for key, value in observer_params.items() if value is not None
    }
    if fail_on_eor_expired is not None:
        json_payload["fail_on_eor_expired"] = fail_on_eor_expired
    if fail_on_converged_late is not None:
        json_payload["fail_on_converged_late"] = fail_on_converged_late
    if validate_sequence is not None:
        json_payload["validate_sequence"] = validate_sequence
    if extra_json_params is not None:
        json_payload.update(extra_json_params)
    if retry_count is not None:
        json_payload["retry_count"] = retry_count
    if retry_delay_seconds is not None:
        json_payload["retry_delay_seconds"] = retry_delay_seconds
    if retry_delay_multiplier is not None:
        json_payload["retry_delay_multiplier"] = retry_delay_multiplier
    if not json_payload and check_id is None:
        return PointInTimeHealthCheck(name=hc_types.CheckName.BGP_CONVERGENCE_CHECK)
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.BGP_CONVERGENCE_CHECK,
        check_params=(
            Params(json_params=json.dumps(json_payload)) if json_payload else None
        ),
        check_id=check_id,
    )


def create_ixia_packet_loss_check_traffic_split(
    device_name: str,
    expect_loss_traffic: t.List[str],
    no_loss_traffic: t.List[str],
    no_loss_threshold: str = "0.1",
    no_loss_metric: hc_types.PacketLossMetric = hc_types.PacketLossMetric.DURATION,
    no_loss_comparison: hc_types.ComparisonType = (
        hc_types.ComparisonType.LESS_THAN_EQUAL_TO
    ),
    skip_traffic_items: t.Optional[t.List[str]] = None,
    clear_traffic_stats: bool = False,
) -> PointInTimeHealthCheck:
    """IXIA_PACKET_LOSS_CHECK — split-threshold variant.

    Builds a thrift-input check that asserts packet loss is **expected** for
    one set of traffic items and **not exceeded** beyond ``no_loss_threshold``
    for another set. Traffic-item names are formed as
    ``f"{device_name.upper()}_{traffic}"``.

    ``clear_traffic_stats`` zeroes the IXIA counters before sampling. Set it on
    a PREcheck: counters are cumulative for the whole session, and setup's trial
    traffic runs every item at once before routes converge, so an unclear
    precheck samples ~100% loss and fails before the playbook starts. Leave it
    False on a POSTcheck, which should measure the playbook's own window.
    """
    thresholds = []
    if expect_loss_traffic:
        thresholds.append(
            hc_types.PacketLossThreshold(
                names=[
                    f"{device_name.upper()}_{traffic}"
                    for traffic in expect_loss_traffic
                ],
                expect_packet_loss=True,
            )
        )
    if no_loss_traffic:
        thresholds.append(
            hc_types.PacketLossThreshold(
                names=[
                    f"{device_name.upper()}_{traffic}" for traffic in no_loss_traffic
                ],
                str_value=no_loss_threshold,
                metric=no_loss_metric,
                comparison=no_loss_comparison,
                expect_packet_loss=False,
            )
        )
    if not thresholds:
        raise ValueError("packet loss check requires at least one traffic item")

    return PointInTimeHealthCheck(
        name=hc_types.CheckName.IXIA_PACKET_LOSS_CHECK,
        input_json=thrift_to_json(
            hc_types.IxiaPacketLossHealthCheckIn(
                thresholds=thresholds,
                clear_traffic_stats=clear_traffic_stats,
            )
        ),
        check_params=(
            Params(
                json_params=json.dumps(
                    {
                        "skip_traffic_items": [
                            f"{device_name.upper()}_{traffic}"
                            for traffic in skip_traffic_items
                        ]
                    }
                )
            )
            if skip_traffic_items is not None
            else None
        ),
    )


def create_ixia_packet_loss_check(
    thresholds: t.Optional[t.List["hc_types.PacketLossThreshold"]] = None,
    clear_traffic_stats: bool = False,
    priority: t.Optional[int] = None,
    json_params: t.Optional[t.Dict[str, t.Any]] = None,
    sleep_time: int = 10,
    skip_traffic_items: t.Optional[t.List[str]] = None,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """IXIA_PACKET_LOSS_CHECK — generic thrift-input variant.

    Caller supplies a fully-built list of `PacketLossThreshold` values, giving
    full control over threshold metric, expect_packet_loss, str_value,
    namespace patterns, etc. For the common split-threshold pattern (one set
    expects loss, another set expects no loss) prefer
    `create_ixia_packet_loss_check_traffic_split`. Pass `clear_traffic_stats=True`
    with `thresholds=None` for the post-reboot stats-clear-only variant.
    `priority` controls the check's run priority (higher = runs first).
    `json_params` selects the legacy untyped check_params.json_params variant
    (e.g. `{"expect_loss": True}`).
    `sleep_time` is the seconds the check waits between stopping traffic and
    sampling stats (lets in-flight frames drain before measuring); default 10.
    `check_id` provides a stable identifier when the same check type is used
    more than once in a playbook.
    """
    if json_params is not None:
        if skip_traffic_items is not None:
            json_params = {
                **json_params,
                "skip_traffic_items": skip_traffic_items,
            }
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.IXIA_PACKET_LOSS_CHECK,
            check_id=check_id,
            check_params=Params(json_params=json.dumps(json_params)),
            priority=priority,
        )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.IXIA_PACKET_LOSS_CHECK,
        check_id=check_id,
        input_json=thrift_to_json(
            hc_types.IxiaPacketLossHealthCheckIn(
                thresholds=thresholds or [],
                clear_traffic_stats=clear_traffic_stats,
                sleep_time=sleep_time,
            )
        ),
        priority=priority,
        check_params=(
            Params(json_params=json.dumps({"skip_traffic_items": skip_traffic_items}))
            if skip_traffic_items is not None
            else None
        ),
    )


def create_core_dumps_snapshot_check(
    core_dumps_to_ignore: t.Optional[t.List[str]] = None,
    core_dump_processes_to_ignore: t.Optional[t.List[str]] = None,
    pre_snapshot_checkpoint_id: t.Optional[str] = None,
    post_snapshot_checkpoint_id: t.Optional[str] = None,
) -> SnapshotHealthCheck:
    """Create a snapshot check that no new core dumps appeared during the playbook.

    Captures the set of core dump files at the pre-snapshot checkpoint and
    fails if any new dumps appear at the post-snapshot checkpoint. Used as a
    blanket guard around disruptive stages (warmboot, BGP restart, service
    churn) to catch unexpected daemon crashes.

    Args:
        core_dumps_to_ignore: Exact filenames (or EOS process names) to ignore.
        core_dump_processes_to_ignore: Opt-in process names matched against
            FBOSS packaged core/metadata paths. Other new cores remain blocking.
        pre_snapshot_checkpoint_id: Checkpoint for the pre-snapshot (default:
            playbook start).
        post_snapshot_checkpoint_id: Checkpoint for the post-snapshot (default:
            playbook end).
    """
    params = {}
    if core_dumps_to_ignore is not None:
        params["core_dumps_to_ignore"] = core_dumps_to_ignore
    if core_dump_processes_to_ignore is not None:
        params["core_dump_processes_to_ignore"] = core_dump_processes_to_ignore
    return SnapshotHealthCheck(
        name=hc_types.CheckName.CORE_DUMPS_CHECK,
        check_params=Params(json_params=json.dumps(params)) if params else None,
        pre_snapshot_checkpoint_id=pre_snapshot_checkpoint_id,
        post_snapshot_checkpoint_id=post_snapshot_checkpoint_id,
    )


def _build_threshold_check(
    check_name: hc_types.CheckName,
    threshold: t.Optional[t.Union[int, float]] = None,
    threshold_by_service: t.Optional[t.Dict[str, t.Union[int, float]]] = None,
    start_time_jq_var: t.Optional[str] = None,
    delta: t.Optional[float] = None,
    check_scope: t.Optional["hc_types.Scope"] = None,
    vmhwm_threshold: t.Optional[t.Union[int, float]] = None,
    sleep_timer: t.Optional[int] = None,
) -> PointInTimeHealthCheck:
    """Internal helper: build a CPU/memory-style threshold-based PointInTimeHealthCheck.

    Used by ``create_cpu_utilization_check`` + ``create_memory_utilization_check``
    which differ only in the CheckName enum value.
    """
    json_payload: t.Dict[str, t.Any] = {}
    if threshold is not None:
        json_payload["threshold"] = threshold
    if threshold_by_service is not None:
        json_payload["threshold_by_service"] = threshold_by_service
    if delta is not None:
        json_payload["delta"] = delta
    if vmhwm_threshold is not None:
        json_payload["vmhwm_threshold"] = vmhwm_threshold
    if sleep_timer is not None:
        json_payload["sleep_timer"] = sleep_timer
    jq_params = {"start_time": f".{start_time_jq_var}"} if start_time_jq_var else None
    if not json_payload and not jq_params:
        return PointInTimeHealthCheck(name=check_name, check_scope=check_scope)
    return PointInTimeHealthCheck(
        name=check_name,
        check_params=Params(
            json_params=json.dumps(json_payload),
            jq_params=jq_params,
        ),
        check_scope=check_scope,
    )


def create_cpu_utilization_check(
    threshold: t.Optional[float] = None,
    threshold_by_service: t.Optional[t.Dict[str, float]] = None,
    start_time_jq_var: t.Optional[str] = None,
    check_scope: t.Optional["hc_types.Scope"] = None,
    sleep_timer: t.Optional[int] = None,
) -> PointInTimeHealthCheck:
    """CPU_UTILIZATION_CHECK — verifies CPU utilization stays below thresholds.

    Args:
        threshold: Default CPU% ceiling for any process. When None, no
            threshold key is emitted (bare check).
        threshold_by_service: Per-process overrides (e.g. ``{"bgpd": 100.0}``).
        start_time_jq_var: When set, evaluates the lookback window from this
            jq variable name (typically ``"test_case_start_time"``).
        check_scope: Optional scope override (e.g. ``Scope.DEFAULT`` to run on
            the DUT only).
        sleep_timer: Sampling window in seconds. When omitted, the runtime
            default is used.
    """
    return _build_threshold_check(
        hc_types.CheckName.CPU_UTILIZATION_CHECK,
        threshold,
        threshold_by_service,
        start_time_jq_var,
        check_scope=check_scope,
        sleep_timer=sleep_timer,
    )


def create_memory_utilization_check(
    threshold: t.Optional[t.Union[int, float]] = None,
    threshold_by_service: t.Optional[t.Dict[str, t.Union[int, float]]] = None,
    start_time_jq_var: t.Optional[str] = None,
    delta: t.Optional[t.Union[int, float]] = None,
    check_scope: t.Optional["hc_types.Scope"] = None,
    vmhwm_threshold: t.Optional[t.Union[int, float]] = None,
    sleep_timer: t.Optional[int] = None,
) -> PointInTimeHealthCheck:
    """MEMORY_UTILIZATION_CHECK — verifies memory usage stays below thresholds.

    Args:
        threshold: Default per-process memory ceiling (bytes) (FBOSS/ODS path).
        threshold_by_service: Per-process overrides (bytes).
        start_time_jq_var: When set, evaluates the lookback window from this
            jq variable name (typically ``"test_case_start_time"``).
        delta: Max allowed memory-counter delta between samples on Arista
            devices. When omitted, the Arista path is skipped.
        check_scope: Optional scope override (e.g. ``Scope.DEFAULT`` to run on
            the DUT only).
        vmhwm_threshold: Absolute VmHWM (peak resident memory) ceiling in bytes
            for the BGP++ (``bgpcpp``) process on Arista/EOS DUTs. The standard
            Arista path only samples RSS deltas and bgpcpp exports no VmHWM
            counter, so this reads ``/proc/<pid>/status`` VmHWM directly and
            asserts it stays below the ceiling. Use for the UG spec's
            "VmHWM below 10 GB" pass criterion. Only honored on the Arista path.
        sleep_timer: Sampling window in seconds. When omitted, the runtime
            default is used.
    """
    return _build_threshold_check(
        hc_types.CheckName.MEMORY_UTILIZATION_CHECK,
        threshold,
        threshold_by_service,
        start_time_jq_var,
        check_scope=check_scope,
        vmhwm_threshold=vmhwm_threshold,
        sleep_timer=sleep_timer,
    )


def create_port_speed_check(
    json_params: t.Dict[str, t.Any],
) -> PointInTimeHealthCheck:
    """PORT_SPEED_CHECK — opaque pass-through with caller-supplied json_params.

    The PORT_SPEED_CHECK schema varies considerably across testconfigs; rather
    than re-create every shape as a kwarg, this factory takes the dict the
    caller would have built anyway and performs only the wrapping.
    """
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.PORT_SPEED_CHECK,
        check_params=Params(json_params=json.dumps(json_params)),
    )


def create_ecmp_group_and_member_count_check(
    ecmp_member_count: t.Optional[int] = None,
    ecmp_group_count: t.Optional[int] = None,
    allow_parent_child_mismatch: bool = False,
) -> PointInTimeHealthCheck:
    """ECMP_GROUP_AND_MEMBER_COUNT_CHECK — verifies ECMP group + member counts.

    Both counts are upper bounds: fewer groups/members than the threshold
    passes. Zero, however, always fails -- churn can reduce the counts but
    never empty the table, so zero means nothing is programmed (or the dump
    returned no data).

    Args:
        ecmp_member_count: Maximum allowed ECMP member count.
        ecmp_group_count: Maximum allowed ECMP group count.
        allow_parent_child_mismatch: Skip the parent/child group-id set
            equality assertion. Set this only where the table is expected to
            be mid-flight -- e.g. under prefix flapping, where a parent group
            legitimately exists before its members are programmed. The count
            ceilings remain enforced either way.
    """
    json_payload: t.Dict[str, t.Any] = {}
    if ecmp_member_count is not None:
        json_payload["ecmp_member_count"] = ecmp_member_count
    if ecmp_group_count is not None:
        json_payload["ecmp_group_count"] = ecmp_group_count
    if allow_parent_child_mismatch:
        json_payload["allow_parent_child_mismatch"] = True
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.ECMP_GROUP_AND_MEMBER_COUNT_CHECK,
        check_params=Params(json_params=json.dumps(json_payload)),
    )


def create_log_parsing_check(
    json_params: t.Optional[t.Dict[str, t.Any]] = None,
    start_time_jq_var: t.Optional[str] = None,
    end_time_jq_var: t.Optional[str] = None,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """LOG_PARSING_CHECK — read any file on the DUT and PASS/FAIL on a regex.

    Despite the name, this check is a generic per-line regex matcher against any
    on-device file path — not specifically /var/facebook/logs/. Common uses
    include log greps (with optional start/end time filtering for FBOSS log
    timestamps) and config-file flag verification.

    `json_params` accepts (all keys optional except `log_file_path`):
      - `log_file_path` (required): absolute path on the DUT
      - `include_regex` XOR `exclude_regex`: pass exactly one. include → PASS
        when at least one line matches; exclude → PASS when no line matches.
        Pattern is passed to Python `re.search` per-line (not anchored).
      - `start_time` / `end_time`: optional Unix-ts window used to construct an
        FBOSS-log timestamp prefilter (`grep "Mon DD HH:MM"`) before regex
        matching. Omit for non-log files (e.g. config under /etc/).

    Bare by default (no kwargs). When `json_params` and/or jq vars are provided,
    builds the corresponding `Params` object.

    Example — assert TunManager flag is enabled on the FBOSS coop config (JSON):

        create_log_parsing_check(
            json_params={
                "log_file_path": "/etc/coop/agent/current",
                "include_regex": r'"cleanup_probed_kernel_data":\\s*"true"',
            },
        )
    """
    if json_params is None and not start_time_jq_var and not end_time_jq_var:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.LOG_PARSING_CHECK,
            check_id=check_id,
        )
    jq: t.Dict[str, str] = {}
    if start_time_jq_var:
        jq["start_time"] = f".{start_time_jq_var}"
    if end_time_jq_var:
        jq["end_time"] = f".{end_time_jq_var}"
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.LOG_PARSING_CHECK,
        check_params=Params(
            jq_params=jq if jq else None,
            json_params=json.dumps(json_params) if json_params else None,
        ),
        check_id=check_id,
    )


def create_resource_accountant_activation_check(
    start_time_jq_var: str = "test_case_start_time",
    retry_count: int = 4,
    retry_delay_seconds: float = 10.0,
    retry_delay_multiplier: float = 1.0,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """Require a canonical ResourceAccountant rejection in a bounded window."""
    return create_log_parsing_check(
        json_params={
            "log_file_path": "/var/facebook/logs/fboss/wedge_agent.log",
            "resource_accountant_activation": True,
            "retry_count": retry_count,
            "retry_delay_seconds": retry_delay_seconds,
            "retry_delay_multiplier": retry_delay_multiplier,
        },
        start_time_jq_var=start_time_jq_var,
        check_id=check_id,
    )


def create_tm_reconciliation_firing_check(
    expected_to_fire: bool = False,
    require_both_signals: bool = False,
    log_file_path: str = "/var/facebook/logs/fboss/wedge_agent.log",
    firing_pattern: str = "Starting to delete all probed data from kernel",
    ods_key: str = "fboss.agent.probed_state_cleanup_status",
    start_time_jq_var: str = "test_case_start_time",
) -> PointInTimeHealthCheck:
    """TM_RECONCILIATION_FIRING_CHECK — composite L2-firing postcheck.

    Detects whether the `cleanup_probed_kernel_data` (TunManager L2 reconciliation)
    path executed during a test case window by reading TWO independent signals:

    1. **Log grep:** searches wedge_agent.log for ``firing_pattern`` (default is
       the canonical L2-firing log line ``TunManager.cpp:972] Starting to delete
       all probed data from kernel``), filtered to lines in
       ``[test_case_start_time, now]``.
    2. **ODS counter:** queries ``ods_key`` (default
       ``fboss.agent.probed_state_cleanup_status`` — a per-process boolean that
       transitions 0→1 when the cleanup path runs) on the device entity for
       value=1 samples in the same time window.

    The check then applies the Phase 4-1 verdict matrix (see
    `project_p41_taac_hc_design.md` §1):

    +----------------+-----------+-----------+----------------------------------+
    | expected_to_fire | log_fired | ods_fired | verdict                          |
    +================+===========+===========+==================================+
    | True           | True      | True      | PASS                             |
    | True           | True      | False     | WARN (log says fired, ODS no)    |
    | True           | False     | True      | WARN (ODS says fired, log no)    |
    | True           | False     | False     | FAIL (expected firing, none seen)|
    | False          | False     | False     | PASS                             |
    | False          | True      | True      | FAIL (unexpected firing)         |
    | False          | True      | False     | WARN                             |
    | False          | False     | True      | WARN (likely sticky ODS carryover)|
    +----------------+-----------+-----------+----------------------------------+

    When ``require_both_signals=True``, every WARN is escalated to FAIL.

    Args:
        expected_to_fire: True for cp-swap TCs (TC13, TC18, TC21) and Minipack
            pure-restart TCs (placeholder-baseline over-firing). False for RSW
            pure-restart TCs that should stay quiescent.
        require_both_signals: If True, treat any cross-signal disagreement as
            FAIL instead of WARN. Default False (tolerant of ingest lag).
        log_file_path: wedge_agent.log path on the DUT.
        firing_pattern: Regex matched per line of the log.
        ods_key: ODS counter key on the device entity (entity is the device fqdn
            minus ``.tfbnw.net``).
        start_time_jq_var: jq variable name carrying the TC start time. Defaults
            to TAAC's built-in `test_case_start_time`.
    """
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.TM_RECONCILIATION_FIRING_CHECK,
        check_params=Params(
            json_params=json.dumps(
                {
                    "expected_to_fire": expected_to_fire,
                    "require_both_signals": require_both_signals,
                    "log_file_path": log_file_path,
                    "firing_pattern": firing_pattern,
                    "ods_key": ods_key,
                }
            ),
            jq_params={"start_time": f".{start_time_jq_var}"},
        ),
    )


def create_kernel_state_snapshot_check(
    expect_kernel_changes: bool = False,
    bgp_route_tolerance_pct: int = 5,
    proto80_strict: bool = True,
    ignore_ip_rule_priority: bool = True,
    pre_snapshot_checkpoint_id: t.Optional[str] = None,
    post_snapshot_checkpoint_id: t.Optional[str] = None,
) -> SnapshotHealthCheck:
    """KERNEL_STATE_SNAPSHOT_CHECK — composite kernel-state preservation HC.

    Captures kernel-side state on a FBOSS device pre and post a wedge_agent
    restart (or other potentially-disruptive action) and verifies the L2
    reconciliation path did not orphan or lose any TUN interfaces, IP
    rules/addresses, FBOSS-installed routes (proto 80), or trigger interface
    flaps. See `project_p41_taac_hc_design.md` §2 for the full verdict matrix.

    Args:
        expect_kernel_changes: False for pure-restart TCs (TC2/3, TC16/17, etc.) —
            TUN/IP rules/proto-80 must be identical. True for cp-swap / port-delete
            TCs (TC13, TC18, TC21) — TUN and proto-80 drift is reported but does
            not fail the check.
        bgp_route_tolerance_pct: Per-proto-count tolerance for non-proto-80 routes
            (absorbs normal BGP control-plane churn). Default ±5%.
        proto80_strict: When `expect_kernel_changes=False`, FAIL on any proto-80
            drift (FBOSS routes must be preserved). Set False to downgrade to WARN.
        ignore_ip_rule_priority: Strip the leading `<priority>:` prefix when
            comparing IP rules. Default True because wedge_agent re-installs the
            same rule set on restart but the kernel-auto-assigned priorities can
            shift by a small offset (e.g. 32689→32678) without changing the
            functional ordering of the rules. Set False for strict byte-equality.
    """
    return SnapshotHealthCheck(
        name=hc_types.CheckName.KERNEL_STATE_SNAPSHOT_CHECK,
        check_params=Params(
            json_params=json.dumps(
                {
                    "expect_kernel_changes": expect_kernel_changes,
                    "bgp_route_tolerance_pct": bgp_route_tolerance_pct,
                    "proto80_strict": proto80_strict,
                    "ignore_ip_rule_priority": ignore_ip_rule_priority,
                }
            ),
        ),
        pre_snapshot_checkpoint_id=pre_snapshot_checkpoint_id,
        post_snapshot_checkpoint_id=post_snapshot_checkpoint_id,
    )


def create_bgp_graceful_restart_check(
    peer_group_name: str,
    expected_graceful_restart_enabled: bool,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """Create a point-in-time check of the BGP graceful-restart (GR) config on a peer group.

    Asserts the running BGP config for `peer_group_name` has GR enabled (or
    disabled) as expected. Used as a startup precheck or post-config-patch
    verification in EBB hardening tests where GR enable/disable is a key
    test variable.

    Args:
        peer_group_name: BGP peer-group name to inspect (e.g.
            ``"peergroup_ibgp_v4"``).
        expected_graceful_restart_enabled: Required GR-enabled state for the
            peer group.
        check_id: Optional unique identifier for the check.

    Returns:
        A `PointInTimeHealthCheck` with `name=BGP_GRACEFUL_RESTART_CHECK`.
    """
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.BGP_GRACEFUL_RESTART_CHECK,
        check_params=Params(
            json_params=json.dumps(
                {
                    "peer_group_name": peer_group_name,
                    "expected_graceful_restart_enabled": expected_graceful_restart_enabled,
                }
            )
        ),
        check_id=check_id,
    )


def create_bgp_update_group_check(
    peer_group_substrings: t.Optional[t.List[str]] = None,
    expected_member_counts: t.Optional[t.Dict[str, int]] = None,
    expected_policy_names: t.Optional[t.Dict[str, t.List[str]]] = None,
    expected_group_count: t.Optional[int] = None,
    expect_enabled: bool = True,
    expect_empty_peer_groups: t.Optional[t.List[str]] = None,
    expected_afi_by_substring: t.Optional[t.Dict[str, str]] = None,
    expected_out_delay_seconds_by_substring: t.Optional[t.Dict[str, int]] = None,
    check_id: t.Optional[str] = None,
    expected_group_states: t.Optional[t.List[str]] = None,
) -> PointInTimeHealthCheck:
    """Create a point-in-time BGP++ Update Group check.

    Backed by the ``getUpdateGroupInfo`` thrift API (the data shown by
    ``show bgpcpp update-group``). Reusable across Update Group test cases.
    Verifies the things we care about: number of update groups, number of
    members, and the egress policy name groups are keyed on.

    A peer-group may map to one OR MORE update groups (the update group is keyed
    on ``TUpdateGroupKey``, of which ``peer_group_name`` is only one field), so
    member/policy assertions are made over the whole set of groups a peer-group
    forms -- the check never fails merely because a peer-group spans multiple
    update groups.

    Args:
        peer_group_substrings: Peer-group substrings (e.g.
            ``["EB-EB-V6", "EB-FA-V6", "BGP-MON"]``) matched against each update
            group's ``group_key.peer_group_name`` or its Established peers'
            descriptions. Each must match at least one update group with
            Established peers (else FAIL).
        expected_member_counts: Optional substring -> expected TOTAL number of
            ESTABLISHED members across all update groups the peer-group forms
            (cross-referenced with getBgpSessions, since getUpdateGroupInfo's
            per-peer session_state is unreliable).
        expected_policy_names: Optional substring -> the exact SET (list) of
            egress policy names (``group_key.egress_policy_name``) the
            peer-group's update groups must be keyed on. A peer-group forms one
            update group per distinct egress policy, so pass a list, e.g.
            ``{"EB-EB-V6": ["IBGP-V6-EGRESS"]}`` or ``{"EB-FA-V6": ["A", "B"]}``.
        expected_group_count: When set, assert the total update-group count.
        expect_enabled: Assert ``enable_update_group`` is True (default True).
        expect_empty_peer_groups: Optional list of peer-group substrings asserted
            to be EMPTY -- each must map to NO update group with Established
            members (the group emptied / was cleaned up, cross-referenced with
            getBgpSessions). The inverse of ``peer_group_substrings``; use it to
            verify an "empty group" edge case (e.g. UG spec 2.9.7) where the last
            peer left the group. FAILs if any matching update group still has an
            Established member.
        expected_afi_by_substring: Optional substring -> ``"ipv4"`` | ``"ipv6"``;
            assert every update group the peer-group maps to negotiates ONLY that
            address family (from ``TUpdateGroupKey.afi_ipv4_negotiated`` /
            ``afi_ipv6_negotiated``). Directly verifies dual-stack isolation (UG
            spec 2.9.4): IPv4 and IPv6 peers must be in separate, AFI-pure update
            groups, e.g. ``{"EB-EB-V4": "ipv4", "EB-EB-V6": "ipv6"}``. A group
            negotiating BOTH AFIs (or the wrong one) is a leak and FAILs.
        expected_out_delay_seconds_by_substring: Optional substring -> exact
            expected ``TUpdateGroupKey.out_delay_seconds``. Every selector must
            resolve to exactly one authoritative peer-group name and every
            update group for that name must match. Pass zero to assert IAR
            (Immediate Advertisement of Routes).
        check_id: Optional unique identifier for the check.
        expected_group_states: Optional operational states allowed for every
            update group on the device. This assertion is global rather than
            peer-group scoped; pass ``["IDLE"]`` for a converged steady-state
            gate.

    Returns:
        A `PointInTimeHealthCheck` with `name=BGP_UPDATE_GROUP_CHECK`.
    """
    known_group_states = {"UNINITIALIZED", "IDLE", "READY", "WAITING"}
    normalized_group_states: t.List[str] | None = None
    if expected_group_states is not None:
        if not isinstance(expected_group_states, list) or not expected_group_states:
            raise ValueError("expected_group_states must be a non-empty list")
        normalized_group_states = [
            str(getattr(state, "name", state) or "").rsplit(".", 1)[-1].upper()
            for state in expected_group_states
        ]
        unknown_group_states = set(normalized_group_states) - known_group_states
        if unknown_group_states:
            raise ValueError(
                "expected_group_states contains unknown states "
                f"{sorted(unknown_group_states)}"
            )
    params: t.Dict[str, t.Any] = {
        "peer_group_substrings": peer_group_substrings or [],
        "expected_member_counts": expected_member_counts or {},
        "expected_policy_names": expected_policy_names or {},
        "expect_enabled": expect_enabled,
    }
    if expected_group_count is not None:
        params["expected_group_count"] = expected_group_count
    # Included only when set so the default-call factory snapshot stays stable.
    if expect_empty_peer_groups:
        params["expect_empty_peer_groups"] = expect_empty_peer_groups
    if expected_afi_by_substring:
        params["expected_afi_by_substring"] = expected_afi_by_substring
    if expected_out_delay_seconds_by_substring:
        params["expected_out_delay_seconds_by_substring"] = (
            expected_out_delay_seconds_by_substring
        )
    if normalized_group_states is not None:
        params["expected_group_states"] = normalized_group_states
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.BGP_UPDATE_GROUP_CHECK,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id,
    )


def create_bgp_peer_route_set_equality_check(
    baseline_peer_addr: str,
    tested_peer_addrs: t.List[str],
    anchor_route_count: t.Optional[int] = None,
    count_tolerance: int = 0,
    allow_extra_in_tested: bool = False,
    address_family: str = "ipv6",
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """Create a check that tested peers receive the same postfilter route SET
    as a baseline peer.

    Backed by BGP++ thrift ``getPostfilterAdvertisedNetworks`` (one call
    per peer -- DUT-side mirror of what each peer should be receiving after
    egress policy) with EOS CLI fallback (``show bgp ipv6 unicast neighbors
    <peer> advertised-routes | json``); the arista path delegates back to
    thrift on "BGP inactive". Used as the spec gate for BGP++ UG 2.4.1
    (resilience under mid-sync UG-member churn) and 2.4.2 (mid-sync
    withdrawal). See the HC module docstring for the BGP++ UG limitation
    (T271301144) and the counter-based workaround used in the bag012
    testconfig stacked diff.

    Args:
        baseline_peer_addr: IP of the ground-truth peer.
        tested_peer_addrs: IPs of peers whose received-route sets must equal
            the baseline's.
        anchor_route_count: If set, additionally asserts each peer's received
            count equals this value (catches "all peers wrong with the same
            count" failure mode).
        count_tolerance: Permitted deviation when ``anchor_route_count`` is
            set.
        allow_extra_in_tested: When True, tested peers may have a strict
            superset of baseline's prefixes (no missing, extra allowed).
            Default False = strict equality.
        address_family: "ipv4" or "ipv6" (arista CLI path only).
        check_id: Optional unique identifier.

    Returns:
        A ``PointInTimeHealthCheck`` named ``BGP_PEER_ROUTE_SET_EQUALITY_CHECK``.
    """
    params: t.Dict[str, t.Any] = {
        "baseline_peer_addr": baseline_peer_addr,
        "tested_peer_addrs": tested_peer_addrs,
        "count_tolerance": count_tolerance,
        "allow_extra_in_tested": allow_extra_in_tested,
        "address_family": address_family,
    }
    if anchor_route_count is not None:
        params["anchor_route_count"] = anchor_route_count
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.BGP_PEER_ROUTE_SET_EQUALITY_CHECK,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id,
    )


def create_bgp_received_route_community_check(
    baseline_peer_addr: t.Optional[str] = None,
    tested_peer_addrs: t.Optional[t.List[str]] = None,
    anchor_community: t.Optional[str] = None,
    forbidden_communities: t.Optional[t.List[str]] = None,
    address_family: str = "ipv6",
    check_id: t.Optional[str] = None,
    sender_peer_addr: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """Create a check on per-prefix community state. Operates in one of two
    modes:

    1. **adj-RIB-OUT mode** (default; UG-validation): pass
       ``baseline_peer_addr`` + ``tested_peer_addrs``. Backed by BGP++ thrift
       ``getPostfilterAdvertisedNetworks`` — each TBgpPath carries
       ``community_list``, the DUT-side mirror of what each receiver peer
       should be getting after egress policy. Spec gate for BGP++ UG 2.4.3.
       KNOWN LIMITATION: the underlying thrift may return 0 prefixes under
       BGP++ UG (T271301144), making this check vacuous-OK on some devices.
    2. **adj-RIB-IN mode** (trigger-verification, wrapper-isolation): pass
       only ``sender_peer_addr``. Backed by
       ``getPrefilterReceivedNetworks`` — what DUT received on the wire
       from THAT one peer, before any ingress policy. Use this to isolate
       "did my IXIA-side mutation actually land on the wire?" from any
       downstream UG-replication / adj-RIB-out delay.

    Args:
        baseline_peer_addr: (adj-RIB-OUT) IP of the ground-truth peer.
        tested_peer_addrs: (adj-RIB-OUT) IPs of peers whose per-prefix
            communities must match baseline.
        anchor_community: If set (e.g. ``"0:665"``), asserted present on
            every route on every checked peer.
        forbidden_communities: If set, asserted absent on every route on
            every checked peer (catches stale community survival).
        address_family: "ipv4" or "ipv6" (arista CLI path only).
        check_id: Optional unique identifier.
        sender_peer_addr: When set, switch to adj-RIB-IN mode and probe
            this single peer's prefilter-received-networks. Mutually
            exclusive with ``baseline_peer_addr`` + ``tested_peer_addrs``.

    Returns:
        A ``PointInTimeHealthCheck`` named ``BGP_RECEIVED_ROUTE_COMMUNITY_CHECK``.
    """
    if sender_peer_addr is not None and (
        baseline_peer_addr is not None or tested_peer_addrs
    ):
        raise ValueError(
            "create_bgp_received_route_community_check: pass sender_peer_addr "
            "(adj-RIB-IN mode) OR baseline_peer_addr + tested_peer_addrs "
            "(adj-RIB-OUT mode), not both — they probe different RIBs"
        )
    # adj-RIB-OUT mode requires BOTH baseline_peer_addr AND tested_peer_addrs;
    # supplying only one side is a caller bug that must be caught at factory-
    # construction time (else ``tested_peer_addrs`` silently drops or the
    # runtime HC fails with a generic "missing baseline" message that hides
    # the actual mis-call shape).
    if (baseline_peer_addr is None) != (not tested_peer_addrs):
        raise ValueError(
            "create_bgp_received_route_community_check: adj-RIB-OUT mode "
            "requires BOTH baseline_peer_addr AND tested_peer_addrs; got "
            f"baseline_peer_addr={baseline_peer_addr!r}, "
            f"tested_peer_addrs={tested_peer_addrs!r}"
        )
    params: t.Dict[str, t.Any] = {
        "address_family": address_family,
    }
    if sender_peer_addr is not None:
        params["sender_peer_addr"] = sender_peer_addr
    elif baseline_peer_addr is not None:
        params["baseline_peer_addr"] = baseline_peer_addr
        params["tested_peer_addrs"] = tested_peer_addrs
    # Else: no addr params at all -- the factory-contract test path (invokes
    # every factory with all defaults) still succeeds; runtime HC will FAIL
    # with a clear "missing required param" message.
    if anchor_community is not None:
        params["anchor_community"] = anchor_community
    if forbidden_communities:
        params["forbidden_communities"] = forbidden_communities
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.BGP_RECEIVED_ROUTE_COMMUNITY_CHECK,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id,
    )


def create_hardware_capacity_check(
    fec_threshold: t.Optional[t.Any] = None,
    ecmp_threshold: t.Optional[t.Any] = None,
    fec_high_watermark_threshold: t.Optional[t.Any] = None,
    ecmp_high_watermark_threshold: t.Optional[t.Any] = None,
    max_ecmp_level1: t.Optional[t.Any] = None,
    max_ecmp_level2: t.Optional[t.Any] = None,
    max_ecmp_level3: t.Optional[t.Any] = None,
    watermark_delta_threshold: t.Optional[t.Any] = None,
    check_watermarks: t.Optional[bool] = None,
    check_instantaneous_usage: t.Optional[bool] = None,
    check_ecmp_levels: t.Optional[bool] = None,
    check_id: t.Optional[str] = None,
    retry_count: t.Optional[int] = None,
    retry_delay_seconds: t.Optional[float] = None,
    retry_delay_multiplier: t.Optional[float] = None,
) -> PointInTimeHealthCheck:
    """Create a point-in-time check of hardware capacity (FEC + ECMP) utilization.

    Reads ASIC capacity counters from the DUT and asserts each utilization is
    below the supplied threshold. Used as a precheck/postcheck around scale
    tests (large prefix injection, ECMP-width sweeps) to catch HW exhaustion
    before it manifests as packet loss.

    Args:
        fec_threshold: Maximum allowed FEC (next-hop FEC entry) utilization.
        ecmp_threshold: Maximum allowed ECMP-group utilization.
        fec_high_watermark_threshold: Maximum allowed absolute FEC high watermark.
        ecmp_high_watermark_threshold: Maximum allowed absolute ECMP high watermark.
        max_ecmp_level1: Maximum allowed level-1 (primary) ECMP-member count.
        max_ecmp_level2: Maximum allowed level-2 (hierarchical) ECMP-member count.
        max_ecmp_level3: Maximum allowed level-3 (deep hierarchical) ECMP-member count.
        watermark_delta_threshold: Maximum allowed delta between current and
            high-water-mark utilization.
        check_watermarks: If True, also asserts watermark values stayed within
            tolerance.
        check_instantaneous_usage: If False, skips the current FEC, ECMP, and
            ECMP-level thresholds. Explicit absolute watermark thresholds are
            still enforced.
        check_ecmp_levels: If False, skips per-tier EcmpLevel1/2/3 caps while
            still enforcing aggregate FEC and ECMP thresholds.
        check_id: Optional unique identifier for the check.
        retry_count: Retries after the initial attempt when the check FAILs.
            0 (default) = single-shot.
        retry_delay_seconds: Base delay before the first retry (default 5.0).
        retry_delay_multiplier: Backoff multiplier per retry (default 1.5).

    Returns:
        A `PointInTimeHealthCheck` with `name=HARDWARE_CAPACITY_CHECK`.
    """
    payload = {
        "fec_threshold": fec_threshold,
        "ecmp_threshold": ecmp_threshold,
        "max_ecmp_level1": max_ecmp_level1,
        "max_ecmp_level2": max_ecmp_level2,
        "max_ecmp_level3": max_ecmp_level3,
        "watermark_delta_threshold": watermark_delta_threshold,
        "check_watermarks": check_watermarks,
    }
    if fec_high_watermark_threshold is not None:
        payload["fec_high_watermark_threshold"] = fec_high_watermark_threshold
    if ecmp_high_watermark_threshold is not None:
        payload["ecmp_high_watermark_threshold"] = ecmp_high_watermark_threshold
    if check_instantaneous_usage is not None:
        payload["check_instantaneous_usage"] = check_instantaneous_usage
    if check_ecmp_levels is not None:
        payload["check_ecmp_levels"] = check_ecmp_levels
    if retry_count is not None:
        payload["retry_count"] = retry_count
    if retry_delay_seconds is not None:
        payload["retry_delay_seconds"] = retry_delay_seconds
    if retry_delay_multiplier is not None:
        payload["retry_delay_multiplier"] = retry_delay_multiplier
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.HARDWARE_CAPACITY_CHECK,
        check_params=Params(json_params=json.dumps(payload)),
        check_id=check_id,
    )


def create_ibgp_pnh_metric_check(
    expected_openr_metric: int,
    expected_openr_ad: int,
    check_id: t.Optional[str] = None,
    start_ipv4s: t.Optional[t.Sequence[str]] = None,
    start_ipv6s: t.Optional[t.Sequence[str]] = None,
    count: t.Optional[int] = None,
    step: t.Optional[int] = None,
) -> PointInTimeHealthCheck:
    """Create a point-in-time check of iBGP protocol-next-hop (PNH) metric/AD vs Open/R.

    Asserts that the iBGP PNH route's IGP metric and administrative distance
    match the values learned from Open/R for the same destination. Used in
    EBB hardening tests to catch route-source mis-attribution after BGP/Open/R
    interaction events.

    Args:
        expected_openr_metric: Required Open/R IGP metric for the PNH route.
        expected_openr_ad: Required Open/R administrative-distance value.
        check_id: Optional unique identifier for the check.
        start_ipv4s: Optional IPv4 route-range starts from the bound topology.
        start_ipv6s: Optional IPv6 route-range starts from the bound topology.
        count: Optional synthetic nodes per range, from the resolved Open/R
            injection plan. The runtime check defaults to 63 nodes at stride
            2 when these are omitted, which happens to equal the FY26 scale,
            so FY26 validated the right population only by coincidence of two
            independent defaults. Passing the resolved values removes that
            coincidence and is what makes any non-FY26 scale validate the
            population its setup actually injected.
        step: Optional address stride within a range, from the same plan.

    Returns:
        A `PointInTimeHealthCheck` with `name=IBGP_PNH_METRIC_CHECK`.
    """
    payload: t.Dict[str, t.Any] = {
        "expected_openr_metric": expected_openr_metric,
        "expected_openr_ad": expected_openr_ad,
    }
    if start_ipv4s is not None:
        payload["start_ipv4s"] = list(start_ipv4s)
    if start_ipv6s is not None:
        payload["start_ipv6s"] = list(start_ipv6s)
    # Omitted rather than defaulted: a caller that does not resolve a plan
    # serializes exactly the payload it did before these fields existed.
    if count is not None:
        payload["count"] = count
    if step is not None:
        payload["step"] = step

    return PointInTimeHealthCheck(
        name=hc_types.CheckName.IBGP_PNH_METRIC_CHECK,
        check_params=Params(json_params=json.dumps(payload)),
        check_id=check_id,
    )


def create_file_exists_check(
    file_path: str,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """Create a point-in-time check that a given file path exists on the DUT.

    Used to verify side-effects of stages that produce on-device artifacts
    (e.g., warmboot state files, generated config files, capture files) or
    to assert preconditions before consumer steps run.

    Args:
        file_path: Absolute path on the DUT to check for existence.
        check_id: Optional unique identifier for the check.

    Returns:
        A `PointInTimeHealthCheck` with `name=FILE_EXISTS_HEALTH_CHECK`.
    """
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FILE_EXISTS_HEALTH_CHECK,
        check_params=Params(json_params=json.dumps({"file_path": file_path})),
        check_id=check_id,
    )


def create_bgp_stale_route_check() -> PointInTimeHealthCheck:
    """Create a point-in-time check that no BGP stale (graceful-restart-marked) routes remain.

    After a BGP graceful restart, peer-installed routes are marked "stale"
    until refreshed; this check asserts the stale flag has cleared on every
    route. Used as a postcheck in BGP restart / graceful-restart playbooks
    to verify EOR (End-Of-RIB) processing completed.

    Returns:
        A bare `PointInTimeHealthCheck` with `name=BGP_STALE_ROUTE_CHECK`.
    """
    return PointInTimeHealthCheck(name=hc_types.CheckName.BGP_STALE_ROUTE_CHECK)


def create_system_cpu_load_average_check(
    baseline: float,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """Create a point-in-time check of system CPU load-average against a baseline.

    Reads the kernel's load-average (analogous to ``uptime``) and asserts the
    current value stays below `baseline`. Used as a precheck/postcheck in
    longevity tests to detect runaway CPU consumption that escapes per-process
    `CPU_UTILIZATION_CHECK` thresholds.

    Args:
        baseline: Maximum allowed load-average value (e.g. ``5.0``).
        check_id: Optional unique identifier for the check.

    Returns:
        A `PointInTimeHealthCheck` with `name=SYSTEM_CPU_LOAD_AVERAGE_CHECK`.
    """
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.SYSTEM_CPU_LOAD_AVERAGE_CHECK,
        check_params=Params(json_params=json.dumps({"baseline": baseline})),
        check_id=check_id,
    )


# ---------------------------------------------------------------------------
# Bulk bare/no-arg factories (added in Phase 6-B45 for playbook_definitions.py)
# ---------------------------------------------------------------------------


def create_bgp_peer_route_check() -> PointInTimeHealthCheck:
    """Create a bare point-in-time check of BGP per-peer route counts.

    Inspects the BGP RIB and asserts each established peer is advertising/receiving
    a sane number of prefixes per its peer-group expectation. Bare variant used
    in playbook postchecks where the per-peer expectations are baked into the
    check implementation rather than the factory call.

    Returns:
        A bare `PointInTimeHealthCheck` with `name=BGP_PEER_ROUTE_CHECK`.
    """
    return PointInTimeHealthCheck(name=hc_types.CheckName.BGP_PEER_ROUTE_CHECK)


def create_dlb_resource_stickiness_check(
    json_params: t.Optional[t.Dict[str, t.Any]] = None,
) -> PointInTimeHealthCheck:
    """Create a point-in-time check that DLB (Dynamic Load Balancing) resource assignment is stable.

    Counts unique ECMP groups per prefix-pattern bucket and asserts the totals
    match the expected map in `json_params`. Used in DLB Gold/Rouge tests
    to verify stickiness is maintained (or correctly broken) across traffic
    runs and policy toggles.

    Args:
        json_params: Opaque dict carrying check expectations (e.g.
            ``{"prefix_patterns": ["5000:dd::", "5000:ee::"],
            "expected_counts": {"5000:dd prefixes": {"total": 110}, ...}}``).
            Bare (no params) when omitted.

    Returns:
        A `PointInTimeHealthCheck` with `name=DLB_RESOURCE_STICKINESS_CHECK`.
    """
    if json_params is None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.DLB_RESOURCE_STICKINESS_CHECK
        )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.DLB_RESOURCE_STICKINESS_CHECK,
        check_params=Params(json_params=json.dumps(json_params)),
    )


def create_dsf_fabric_reachability_check() -> PointInTimeHealthCheck:
    """Create a bare point-in-time DSF fabric-endpoint reachability check.

    DSF-specific: queries every fabric endpoint on the DUT and asserts each
    has live reachability through the DSF fabric (no isolated/quarantined
    endpoints). Used in DSF playbooks as a precheck/postcheck around fabric
    drain, agent restart, and link-flap stages.

    Returns:
        A bare `PointInTimeHealthCheck` with `name=DSF_FABRIC_REACHABILITY_CHECK`.
    """
    return PointInTimeHealthCheck(name=hc_types.CheckName.DSF_FABRIC_REACHABILITY_CHECK)


def create_dsf_fsdb_session_check(
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """Create the topology-wide DSF FSDB-session health check."""
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.DSF_FSDB_SESSION_CHECK,
        check_id=check_id,
    )


def create_dsf_traffic_rebalance_check(
    deviation_threshold_pct: int = 20,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """Verify fabric-port traffic remains within the allowed deviation."""
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.DSF_TRAFFIC_REBALANCE_CHECK,
        input_json=thrift_to_json(
            hc_types.DsfTrafficRebalanceHealthCheckIn(
                deviation_threshold_pct=deviation_threshold_pct
            )
        ),
        check_id=check_id,
    )


def create_dsf_pfc_check(
    json_params: t.Optional[t.Dict[str, t.Any]] = None,
    thresholds: t.Optional[t.List["hc_types.DsfPfcThreshold"]] = None,
    check_scope: t.Optional["hc_types.Scope"] = None,
    mode: t.Optional[str] = None,
    executor_device: t.Optional[str] = None,
    replace_snapshot: bool = False,
    snapshot_retry_out_pfc_on_zero: bool = False,
) -> PointInTimeHealthCheck:
    """DSF_PFC_CHECK — verifies DSF PFC counters.

    Variants:
    - `json_params`: pass-through Params.json_params dict.
    - `thresholds`: typed thrift `DsfPfcHealthCheckIn(thresholds=...)` via input_json.
    Mutually exclusive.

    `mode` selects the counter-sampling strategy on FBOSS devices:
    - unset / "windowed_60" (default): read `.sum.60` (legacy). Races with
      hw_agent aggregation → can return 0 mid-cycle.
    - "snapshot": read monotonic `.sum`, store as pretest baseline, always PASS.
    - "check": read monotonic `.sum`, compare (current - snapshot) against
      thresholds. Requires a matching mode="snapshot" precheck to have run first.

    `executor_device` selects the single DUT context that performs any remote
    endpoint reads. When omitted, each DUT reads only its own endpoints.
    `replace_snapshot` discards an earlier baseline for an intentional new
    measurement window. `snapshot_retry_out_pfc_on_zero` retries only the
    out-PFC counter when that baseline is expected to be non-zero.
    """
    if json_params is not None and thresholds is not None:
        raise ValueError("json_params and thresholds are mutually exclusive")
    if thresholds is None and (
        executor_device is not None
        or (json_params is not None and "executor_device" in json_params)
    ):
        raise ValueError(
            "executor_device requires typed thresholds so the executor can be validated"
        )
    if executor_device is not None and thresholds is not None:
        threshold_devices = [
            endpoint.split(":", 1)[0]
            for threshold in thresholds
            for endpoint in threshold.interfaces
            if ":" in endpoint
        ]
        if not any(
            _is_same_device_name(executor_device, device)
            for device in threshold_devices
        ):
            raise ValueError(
                f"executor_device {executor_device!r} must match a configured "
                "DSF PFC endpoint device"
            )
    static_params = {}
    if mode:
        static_params["mode"] = ParamValue(string_value=mode)
    if executor_device:
        static_params["executor_device"] = ParamValue(string_value=executor_device)
    if replace_snapshot:
        static_params["replace_snapshot"] = ParamValue(int_value=1)
    if snapshot_retry_out_pfc_on_zero:
        static_params["snapshot_retry_out_pfc_on_zero"] = ParamValue(int_value=1)
    effective_mode = mode if mode is not None else (json_params or {}).get("mode")
    jq_params = (
        {"snapshot_id": ".test_case_start_time"}
        if effective_mode in ("snapshot", "check")
        else None
    )
    check_params = (
        Params(static_params=static_params or None, jq_params=jq_params)
        if static_params or jq_params
        else None
    )
    if thresholds is not None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.DSF_PFC_CHECK,
            input_json=thrift_to_json(
                hc_types.DsfPfcHealthCheckIn(thresholds=thresholds)
            ),
            check_scope=check_scope,
            check_params=check_params,
        )
    if json_params is None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.DSF_PFC_CHECK,
            check_scope=check_scope,
            check_params=check_params,
        )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.DSF_PFC_CHECK,
        check_params=Params(
            json_params=json.dumps(json_params),
            static_params=static_params or None,
            jq_params=jq_params,
        ),
        check_scope=check_scope,
    )


def create_fsdb_subscriber_timestamp_check(
    json_params: t.Optional[t.Dict[str, t.Any]] = None,
    start_time_jq_var: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """Create a point-in-time check that FSDB subscribers are receiving fresh updates.

    Inspects the FSDB last-update timestamps for the named subscribers and
    fails if any timestamp is too stale (per the check's internal threshold).
    Used after `wedge_agent`/FSDB-affecting restart stages to verify the
    streaming-state subscribers re-converged.

    Args:
        json_params: Opaque dict with check scope (e.g.
            ``{"target_device": "...", "subscriber_names": [...],
            "is_validate_fsdb_session_after_agent_restart": True}``).
        start_time_jq_var: When set, anchors the freshness window via
            ``jq_params["start_time"] = f".{start_time_jq_var}"``.

    Returns:
        A `PointInTimeHealthCheck` with `name=FSDB_SUBSCRIBER_TIMESTAMP_CHECK`.
    """
    jq_params = {"start_time": f".{start_time_jq_var}"} if start_time_jq_var else None
    if json_params is None and not jq_params:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.FSDB_SUBSCRIBER_TIMESTAMP_CHECK
        )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FSDB_SUBSCRIBER_TIMESTAMP_CHECK,
        check_params=Params(
            json_params=json.dumps(json_params) if json_params is not None else None,
            jq_params=jq_params,
        ),
    )


def create_ixia_port_stats_check(
    json_params: t.Optional[t.Dict[str, t.Any]] = None,
    snapshot_baseline: bool = False,
) -> PointInTimeHealthCheck:
    """Create a point-in-time check of IXIA port-level statistics thresholds.

    Polls IXIA port fault counters (CRC errors, local/remote faults) plus the
    current link / link-fault state, and fails on any increase since the
    baseline, reporting which direction of the link lost RX.

    The counters are cumulative since port ownership, so the check compares
    against a baseline snapshotted on its first invocation in a test run —
    faults from setup-time link training don't fail later invocations.

    Args:
        json_params: Extra check_params merged verbatim (e.g. retry knobs).
            The fault-counter threshold itself is fixed at 0 new faults;
            per-port threshold maps are NOT supported.
        snapshot_baseline: Force this invocation to (re)take the baseline.
            The point-in-time link/link-fault state is still asserted. Use on
            the precheck of a pre/post pair when an earlier check may already
            have taken one, or after deliberately flapping links during setup.

    Returns:
        A `PointInTimeHealthCheck` with `name=IXIA_PORT_STATS_CHECK`.
    """
    params = dict(json_params or {})
    if snapshot_baseline:
        params["snapshot_baseline"] = True
    if not params:
        return PointInTimeHealthCheck(name=hc_types.CheckName.IXIA_PORT_STATS_CHECK)
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.IXIA_PORT_STATS_CHECK,
        check_params=Params(json_params=json.dumps(params)),
    )


def create_ixia_traffic_rate_check(
    json_params: t.Optional[t.Dict[str, t.Any]] = None,
    thresholds: t.Optional[t.List["hc_types.TrafficRateThreshold"]] = None,
    base_bandwidth_gbps: t.Optional[int] = None,
    rate_tolerance_percent: t.Optional[int] = None,
) -> PointInTimeHealthCheck:
    """IXIA_TRAFFIC_RATE_CHECK — verifies IXIA traffic-rate thresholds.

    Two variants:
    - `json_params`: pass-through Params.json_params dict.
    - `thresholds`: typed thrift `IxiaTrafficRateHealthCheckIn(thresholds=...)`
      via input_json. Mutually exclusive with json_params.

    ``base_bandwidth_gbps`` overrides the reference bandwidth used by
    ``IxiaTrafficRateHealthCheck`` when a threshold specifies
    ``ThresholdType.PERCENT``. Defaults to the check's built-in 400 Gbps
    when omitted. Set this to the physical port speed (200, 400, 800)
    when the traffic items are running against non-400G ports.

    When ``rate_tolerance_percent`` is set, each threshold becomes an expected
    rate and the selected rates must stay within that percentage above or below it.
    Omitting it preserves the historical lower-bound-only behavior.

    Runtime ``check_params.json_params`` may explicitly select
    ``rate_metrics=["rx_rate"]`` or ``["tx_rate"]``. Omitting this option
    preserves verification of both directions. Missing selected rate data or
    missing named traffic items fail the check.
    """
    if json_params is not None and thresholds is not None:
        raise ValueError("json_params and thresholds are mutually exclusive")
    if rate_tolerance_percent is not None and not 0 <= rate_tolerance_percent <= 100:
        raise ValueError("rate_tolerance_percent must be between 0 and 100")
    static_params = {}
    if base_bandwidth_gbps is not None:
        static_params["base_bandwidth_gbps"] = _PV(int_value=int(base_bandwidth_gbps))
    if rate_tolerance_percent is not None:
        static_params["rate_tolerance_percent"] = _PV(
            int_value=int(rate_tolerance_percent)
        )
    check_params = Params(static_params=static_params) if static_params else None
    if thresholds is not None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.IXIA_TRAFFIC_RATE_CHECK,
            input_json=thrift_to_json(
                hc_types.IxiaTrafficRateHealthCheckIn(thresholds=thresholds)
            ),
            check_params=check_params,
        )
    if json_params is None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.IXIA_TRAFFIC_RATE_CHECK,
            check_params=check_params,
        )
    # json_params variant: merge base_bandwidth_gbps into check_params if provided
    if check_params is not None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.IXIA_TRAFFIC_RATE_CHECK,
            check_params=Params(
                static_params=check_params.static_params,
                json_params=json.dumps(json_params),
            ),
        )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.IXIA_TRAFFIC_RATE_CHECK,
        check_params=Params(json_params=json.dumps(json_params)),
    )


def create_pfc_wd_check(
    json_params: t.Optional[t.Dict[str, t.Any]] = None,
    thresholds: t.Optional[t.List["hc_types.PfcWdThreshold"]] = None,
    check_scope: t.Optional["hc_types.Scope"] = None,
    mode: t.Optional[str] = None,
    max_detection_recovery_difference: t.Optional[int] = None,
    snapshot_retry_on_zero: bool = False,
    replace_snapshot: bool = False,
    executor_device: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """PFC_WD_CHECK — PFC watchdog verification.

    NOTE: Underlying CheckName is misspelled as PFC_WD_CHCEK (typo) — preserved
    here for byte-equivalence with existing call sites.

    Variants:
    - `json_params`: pass-through Params.json_params dict.
    - `thresholds`: typed thrift `PfcWdHealthCheckIn(thresholds=...)` via input_json.
    Mutually exclusive.

    `mode="snapshot"` records monotonic detection/recovery counters and
    `mode="check"` validates deltas from that baseline. Snapshot state is
    isolated by `.test_case_start_time`; `max_detection_recovery_difference`
    bounds the absolute detection/recovery delta imbalance. Set
    `snapshot_retry_on_zero` when a monotonic baseline may race FB303 refresh.
    Set `replace_snapshot` to overwrite a same-run baseline on a retried
    snapshot step. `executor_device` selects the single DUT context that reads
    all configured endpoints, including remote ones.
    """
    if json_params is not None and thresholds is not None:
        raise ValueError("json_params and thresholds are mutually exclusive")
    if thresholds is None and (
        executor_device is not None
        or (json_params is not None and "executor_device" in json_params)
    ):
        raise ValueError(
            "executor_device requires typed thresholds so the executor can be validated"
        )
    if executor_device is not None and thresholds is not None:
        threshold_devices = [
            endpoint.split(":", 1)[0]
            for threshold in thresholds
            for endpoint in threshold.interfaces
            if ":" in endpoint
        ]
        if not any(
            _is_same_device_name(executor_device, device)
            for device in threshold_devices
        ):
            raise ValueError(
                f"executor_device {executor_device!r} must match a configured "
                "PFC watchdog endpoint device"
            )
    params_payload = dict(json_params or {})
    if mode is not None:
        params_payload["mode"] = mode
    if max_detection_recovery_difference is not None:
        params_payload["max_detection_recovery_difference"] = (
            max_detection_recovery_difference
        )
    if snapshot_retry_on_zero:
        params_payload["snapshot_retry_on_zero"] = True
    if replace_snapshot:
        params_payload["replace_snapshot"] = True
    if executor_device is not None:
        params_payload["executor_device"] = executor_device
    effective_mode = params_payload.get("mode")
    jq_params = (
        {"snapshot_id": ".test_case_start_time"}
        if effective_mode in ("snapshot", "check")
        else None
    )
    check_params = (
        Params(
            json_params=json.dumps(params_payload),
            jq_params=jq_params,
        )
        if params_payload or json_params is not None or jq_params
        else None
    )
    if thresholds is not None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.PFC_WD_CHCEK,
            input_json=thrift_to_json(
                hc_types.PfcWdHealthCheckIn(thresholds=thresholds)
            ),
            check_scope=check_scope,
            check_params=check_params,
        )
    if json_params is None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.PFC_WD_CHCEK,
            check_scope=check_scope,
            check_params=check_params,
        )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.PFC_WD_CHCEK,
        check_params=check_params,
        check_scope=check_scope,
    )


def create_port_channel_expected_state_check(
    json_params: t.Optional[t.Dict[str, t.Any]] = None,
    check_scope: t.Optional[hc_types.Scope] = None,
) -> PointInTimeHealthCheck:
    """Create a point-in-time check that port-channels (LAGs) are in their expected state.

    Asserts each port-channel's operational state (UP/DOWN) and member-link
    aggregation matches the expected map. Used in port-channel tests around
    member flap, min-link-patcher, and warmboot stages to verify LAG
    re-convergence.

    Args:
        json_params: Opaque dict mapping port-channel name → expected state
            attributes (e.g. ``oper_state``, ``min_links``, ``active_members``).
            Bare check when omitted.
        check_scope: Devices on which the health check runs.

    Returns:
        A `PointInTimeHealthCheck` with `name=PORT_CHANNEL_EXPECTED_STATE_CHECK`.
    """
    if json_params is None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.PORT_CHANNEL_EXPECTED_STATE_CHECK,
            check_scope=check_scope,
        )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.PORT_CHANNEL_EXPECTED_STATE_CHECK,
        check_params=Params(json_params=json.dumps(json_params)),
        check_scope=check_scope,
    )


def create_port_counters_check(
    json_params: t.Optional[t.Dict[str, t.Any]] = None,
    thresholds: t.Optional[t.List["hc_types.PortCountersThreshold"]] = None,
) -> PointInTimeHealthCheck:
    """PORT_COUNTERS_CHECK — verifies port counters.

    Args:
        json_params: Opaque dict variant.
        thresholds: Typed PortCountersThreshold list (input_json variant).
    """
    if thresholds is not None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.PORT_COUNTERS_CHECK,
            input_json=thrift_to_json(
                hc_types.PortCountersHealthCheckIn(thresholds=thresholds)
            ),
        )
    if json_params is None:
        return PointInTimeHealthCheck(name=hc_types.CheckName.PORT_COUNTERS_CHECK)
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.PORT_COUNTERS_CHECK,
        check_params=Params(json_params=json.dumps(json_params)),
    )


def create_port_queue_rate_check(
    json_params: t.Optional[t.Dict[str, t.Any]] = None,
    thresholds: t.Optional[t.List["hc_types.PortQueueRateThreshold"]] = None,
) -> PointInTimeHealthCheck:
    """PORT_QUEUE_RATE_CHECK — verifies port queue rate thresholds.

    Args:
        json_params: Opaque dict variant.
        thresholds: Typed `PortQueueRateThreshold` list (input_json variant).
    """
    if thresholds is not None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.PORT_QUEUE_RATE_CHECK,
            input_json=thrift_to_json(
                hc_types.PortQueueRateHealthCheckIn(thresholds=thresholds)
            ),
        )
    if json_params is None:
        return PointInTimeHealthCheck(name=hc_types.CheckName.PORT_QUEUE_RATE_CHECK)
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.PORT_QUEUE_RATE_CHECK,
        check_params=Params(json_params=json.dumps(json_params)),
    )


def create_port_transceiver_check(
    json_params: t.Optional[t.Dict[str, t.Any]] = None,
) -> PointInTimeHealthCheck:
    """Create a point-in-time check of optical transceiver presence and state.

    Inspects qsfp_service for each port's transceiver and asserts presence /
    detected state matches expectations. Used in transceiver-removal /
    insertion tests and as a precheck around firmware upgrade stages.

    Args:
        json_params: Opaque dict mapping port → expected transceiver
            attributes (presence, type, vendor). Bare check when omitted.

    Returns:
        A `PointInTimeHealthCheck` with `name=PORT_TRANSCEIVER_CHECK`.
    """
    if json_params is None:
        return PointInTimeHealthCheck(name=hc_types.CheckName.PORT_TRANSCEIVER_CHECK)
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.PORT_TRANSCEIVER_CHECK,
        check_params=Params(json_params=json.dumps(json_params)),
    )


def create_port_tx_rx_check(
    json_params: t.Optional[t.Dict[str, t.Any]] = None,
) -> PointInTimeHealthCheck:
    """Create a point-in-time check of port TX/RX byte/packet counters.

    Reads switch-port TX/RX counters and asserts each port's traffic deltas
    satisfy the supplied expectations (non-zero on active ports, zero on
    quiet ports). Used as a postcheck around traffic stages to verify that
    expected paths actually carried traffic.

    Args:
        json_params: Opaque dict carrying per-port TX/RX expectations
            (min/max packet counts, byte counts). Bare check when omitted.

    Returns:
        A `PointInTimeHealthCheck` with `name=PORT_TX_RX_CHECK`.
    """
    if json_params is None:
        return PointInTimeHealthCheck(name=hc_types.CheckName.PORT_TX_RX_CHECK)
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.PORT_TX_RX_CHECK,
        check_params=Params(json_params=json.dumps(json_params)),
    )


def create_lldp_check(
    disabled_interfaces_jq_var: t.Optional[str] = None,
    disabled_interfaces_jq: t.Optional[str] = None,
    disabled_interfaces_transforms: t.Optional[t.List[TransformFunction]] = None,
    retry_count: t.Optional[int] = None,
    retry_delay_seconds: t.Optional[float] = None,
    retry_delay_multiplier: t.Optional[float] = None,
) -> PointInTimeHealthCheck:
    """LLDP_CHECK — LLDP neighbor verification.

    Args:
        disabled_interfaces_jq_var: jq path expression that resolves to a list of
            interface names to skip (e.g. ``"cached.odd_interfaces"``).
        disabled_interfaces_jq: a full jq expression (NOT prefixed) that resolves
            the candidate interface list directly from the topology (e.g.
            ``'."host".interfaces'``); evaluated cache-free against the live
            topology. Use with ``disabled_interfaces_transforms`` to derive the
            expected-down set deterministically (no prior cache step needed).
        disabled_interfaces_transforms: transforms applied to the jq result to
            select the expected-down set (e.g. ``SELECT_SNAKE_CIRCUIT_A_ENDS``).
        retry_count: Number of retries after an initial failed LLDP check.
        retry_delay_seconds: Delay before the first retry.
        retry_delay_multiplier: Multiplier applied to each successive delay.
    """
    payload: t.Dict[str, t.Any] = {}
    if retry_count is not None:
        payload["retry_count"] = retry_count
    if retry_delay_seconds is not None:
        payload["retry_delay_seconds"] = retry_delay_seconds
    if retry_delay_multiplier is not None:
        payload["retry_delay_multiplier"] = retry_delay_multiplier
    json_params = json.dumps(payload) if payload else None

    if disabled_interfaces_jq is not None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.LLDP_CHECK,
            check_params=Params(
                json_params=json_params,
                jq_params={"disabled_interfaces": disabled_interfaces_jq},
                transform_params=(
                    {"disabled_interfaces": disabled_interfaces_transforms}
                    if disabled_interfaces_transforms
                    else None
                ),
            ),
        )
    if disabled_interfaces_jq_var is None:
        if json_params is None:
            return PointInTimeHealthCheck(name=hc_types.CheckName.LLDP_CHECK)
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.LLDP_CHECK,
            check_params=Params(json_params=json_params),
        )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.LLDP_CHECK,
        check_params=Params(
            json_params=json_params,
            jq_params={"disabled_interfaces": f".{disabled_interfaces_jq_var}"},
        ),
    )


def create_port_state_check(
    additional_interfaces: t.Optional[t.List[t.Dict[str, str]]] = None,
    disabled_interfaces: t.Optional[t.List[t.Dict[str, str]]] = None,
    disabled_interfaces_jq_var: t.Optional[str] = None,
    disabled_interfaces_jq: t.Optional[str] = None,
    disabled_interfaces_transforms: t.Optional[t.List[TransformFunction]] = None,
    retry_count: t.Optional[int] = None,
    retry_delay_seconds: t.Optional[float] = None,
    retry_delay_multiplier: t.Optional[float] = None,
) -> PointInTimeHealthCheck:
    """PORT_STATE_CHECK — port operational-state verification.

    Args:
        additional_interfaces: Extra `{switch_name, interface_name}` entries to include
            beyond the framework-discovered set (e.g., hyperport sub-interfaces).
        disabled_interfaces: `{switch_name, interface_name}` entries that are expected
            to be down (e.g., transceiver-removal tests).
        disabled_interfaces_jq_var: jq path expression resolving to the list of
            interfaces to treat as expected-down (e.g. ``"cached.odd_interfaces"``).
        disabled_interfaces_jq: a full jq expression (NOT prefixed) resolving the
            candidate interface list directly from the topology (e.g.
            ``'."host".interfaces'``); evaluated cache-free. Use with
            ``disabled_interfaces_transforms`` to derive the expected-down set
            deterministically (no prior cache step needed).
        disabled_interfaces_transforms: transforms applied to the jq result to
            select the expected-down set (e.g. ``SELECT_SNAKE_CIRCUIT_A_ENDS``).
        retry_count: Number of retries after an initial failed state check.
        retry_delay_seconds: Delay before the first retry.
        retry_delay_multiplier: Multiplier applied to each successive delay.
    """
    payload: t.Dict[str, t.Any] = {}
    if additional_interfaces is not None:
        payload["additional_interfaces"] = additional_interfaces
    if disabled_interfaces is not None:
        payload["disabled_interfaces"] = disabled_interfaces
    if retry_count is not None:
        payload["retry_count"] = retry_count
    if retry_delay_seconds is not None:
        payload["retry_delay_seconds"] = retry_delay_seconds
    if retry_delay_multiplier is not None:
        payload["retry_delay_multiplier"] = retry_delay_multiplier

    if disabled_interfaces_jq is not None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.PORT_STATE_CHECK,
            check_params=Params(
                json_params=json.dumps(payload) if payload else None,
                jq_params={"disabled_interfaces": disabled_interfaces_jq},
                transform_params=(
                    {"disabled_interfaces": disabled_interfaces_transforms}
                    if disabled_interfaces_transforms
                    else None
                ),
            ),
        )
    if (
        additional_interfaces is None
        and disabled_interfaces is None
        and disabled_interfaces_jq_var is None
        and retry_count is None
        and retry_delay_seconds is None
        and retry_delay_multiplier is None
    ):
        return PointInTimeHealthCheck(name=hc_types.CheckName.PORT_STATE_CHECK)
    jq_params = (
        {"disabled_interfaces": f".{disabled_interfaces_jq_var}"}
        if disabled_interfaces_jq_var
        else None
    )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.PORT_STATE_CHECK,
        check_params=Params(
            json_params=json.dumps(payload) if payload else None,
            jq_params=jq_params,
        ),
    )


def create_bgp_session_snapshot_check(
    parent_prefixes_to_ignore: t.Optional[t.List[str]] = None,
    skip_flap_check: t.Optional[bool] = None,
    skip_uptime_check: t.Optional[bool] = None,
    expected_peer_identity: t.Optional[t.Union[str, t.Dict[str, str]]] = None,
    pre_snapshot_checkpoint_id: t.Optional[str] = None,
    post_snapshot_checkpoint_id: t.Optional[str] = None,
    assert_reconvergence: t.Optional[bool] = None,
    max_convergence_sec: t.Optional[float] = None,
    convergence_service: t.Optional[str] = None,
    reconvergence_hosts: t.Optional[t.List[str]] = None,
    runtime_baseline: bool | None = None,
    baseline_timeout_sec: float | None = None,
    recovery_timeout_sec: float | None = None,
    stable_window_sec: float | None = None,
    poll_interval_sec: float | None = None,
) -> SnapshotHealthCheck:
    """BGP_SESSION_CHECK — snapshot variant.

    Bare by default. Pass kwargs to add common JSON params (e.g.
    `parent_prefixes_to_ignore` to skip churn peer addresses) or checkpoint IDs.
    `skip_flap_check`/`skip_uptime_check` are tri-state — `None` omits the key,
    `True`/`False` sets it explicitly (some sites encode `False` to preserve
    historical byte-equivalence).

    `runtime_baseline=True` requires a stable PRE snapshot with at least one
    established peer. Capture deadlines default to 60s PRE and 180s POST,
    polling every 2s. For `stable_window_sec` (default 10s), POST requires the
    same local/peer identities and all PRE-established peers to be established.
    Other configured peers may change state, and uptime resets are allowed.

    Reconvergence-timing assertion (for process-disruption tests — bgp/fsdb/
    wedge_agent restart, kill, GR-within/beyond, warm/coldboot, reboot):
        assert_reconvergence: opt in. For every peer Established in the PRE
            snapshot (before the playbook), assert it re-established within
            `max_convergence_sec` of the disrupted service's restart. ALL such
            peers must pass (not a median). The deleted-session check already
            fails if a pre-Established peer never came back. Pair with
            `skip_flap_check=True, skip_uptime_check=True` — a restart test
            legitimately resets sessions, so those steady-state signals do not
            apply.
        max_convergence_sec: per-peer SLA (default 60s in the check). Set larger
            (e.g. 180s) for coldboot/reboot.
        convergence_service: systemd unit whose ActiveEnterTimestamp anchors the
            measurement — must match the disrupted service (bgpd/fsdb/
            wedge_agent). Defaults to "bgpd" in the check.
        reconvergence_hosts: scope the assertion to the disrupted device(s) only;
            the check returns PASS (skipped) on any other device so observer/STSW
            sessions whose service never restarted do not pollute the signal.
    """
    json_payload: t.Dict[str, t.Any] = {}
    if parent_prefixes_to_ignore is not None:
        json_payload["parent_prefixes_to_ignore"] = parent_prefixes_to_ignore
    if skip_flap_check is not None:
        json_payload["skip_flap_check"] = skip_flap_check
    if skip_uptime_check is not None:
        json_payload["skip_uptime_check"] = skip_uptime_check
    if expected_peer_identity is not None:
        json_payload["expected_peer_identity"] = expected_peer_identity
    if assert_reconvergence is not None:
        json_payload["assert_reconvergence"] = assert_reconvergence
    if max_convergence_sec is not None:
        json_payload["max_convergence_sec"] = max_convergence_sec
    if convergence_service is not None:
        json_payload["convergence_service"] = convergence_service
    if reconvergence_hosts is not None:
        json_payload["reconvergence_hosts"] = reconvergence_hosts
    for key, value in (
        ("runtime_baseline", runtime_baseline),
        ("baseline_timeout_sec", baseline_timeout_sec),
        ("recovery_timeout_sec", recovery_timeout_sec),
        ("stable_window_sec", stable_window_sec),
        ("poll_interval_sec", poll_interval_sec),
    ):
        if value is not None:
            json_payload[key] = value
    return SnapshotHealthCheck(
        name=hc_types.CheckName.BGP_SESSION_CHECK,
        check_params=(
            Params(json_params=json.dumps(json_payload)) if json_payload else None
        ),
        pre_snapshot_checkpoint_id=pre_snapshot_checkpoint_id,
        post_snapshot_checkpoint_id=post_snapshot_checkpoint_id,
    )


def create_buffer_utilization_snapshot_check(
    thresholds: t.List["hc_types.BufferUtilizationThreshold"],
    pre_snapshot_checkpoint_id: t.Optional[str] = None,
    post_snapshot_checkpoint_id: t.Optional[str] = None,
) -> SnapshotHealthCheck:
    """BUFFER_UTILIZATION_CHECK — snapshot variant.

    Caller supplies fully-built `BufferUtilizationThreshold` values (each
    binds a hostname + interface set + active/other queue byte ceilings).
    """
    return SnapshotHealthCheck(
        name=hc_types.CheckName.BUFFER_UTILIZATION_CHECK,
        input_json=thrift_to_json(
            hc_types.BufferUtilizationHealthCheckIn(thresholds=thresholds)
        ),
        pre_snapshot_checkpoint_id=pre_snapshot_checkpoint_id,
        post_snapshot_checkpoint_id=post_snapshot_checkpoint_id,
    )


def create_qos_dscp_tx_queue_snapshot_check(
    tx_queue_info_list: t.List["hc_types.TxQueueInfo"],
    pre_snapshot_checkpoint_id: t.Optional[str] = None,
    post_snapshot_checkpoint_id: t.Optional[str] = None,
) -> SnapshotHealthCheck:
    """Create a snapshot check that QoS DSCP-marked traffic landed on the right tx queues.

    Captures per-queue tx counters at pre/post checkpoints and asserts the
    delta on each queue matches the expected (queue, DSCP, traffic-item)
    tuple in `tx_queue_info_list`. Used in QoS / DSCP-classification tests
    to verify class-of-service mapping survives stages.

    Args:
        tx_queue_info_list: Typed `TxQueueInfo` entries binding port +
            queue-id + expected DSCP + traffic-item-name. Required.
        pre_snapshot_checkpoint_id: Optional named checkpoint marker for the
            pre-snapshot capture (defaults to playbook prechecks).
        post_snapshot_checkpoint_id: Optional named checkpoint marker for
            the post-snapshot capture (defaults to playbook postchecks).

    Returns:
        A `SnapshotHealthCheck` with `name=QOS_DSCP_TX_QUEUE_CHECK` carrying
        a `QoSDscpTxQueueHealthCheckIn` input_json payload.
    """
    return SnapshotHealthCheck(
        name=hc_types.CheckName.QOS_DSCP_TX_QUEUE_CHECK,
        input_json=thrift_to_json(
            hc_types.QoSDscpTxQueueHealthCheckIn(tx_queue_info_list=tx_queue_info_list)
        ),
        pre_snapshot_checkpoint_id=pre_snapshot_checkpoint_id,
        post_snapshot_checkpoint_id=post_snapshot_checkpoint_id,
    )


def create_port_channel_state_snapshot_check() -> SnapshotHealthCheck:
    """Create a bare snapshot check that port-channel (LAG) state is unchanged across the playbook.

    Captures port-channel oper state and member-link aggregation at pre/post
    checkpoints and asserts no drift. Used to detect transient LAG flaps
    that recovered before any point-in-time check would catch them.

    Returns:
        A bare `SnapshotHealthCheck` with `name=PORT_CHANNEL_STATE_CHECK`.
    """
    return SnapshotHealthCheck(name=hc_types.CheckName.PORT_CHANNEL_STATE_CHECK)


def create_next_hop_count_snapshot_check() -> SnapshotHealthCheck:
    """Create a bare snapshot check that BGP next-hop counts are unchanged across the playbook.

    Captures the per-prefix next-hop counts at pre/post checkpoints and
    asserts no prefix lost or gained next-hops. Used to detect ECMP-width
    drift after stages that should not affect routing (e.g. pure traffic
    runs, non-disruptive config patches).

    Returns:
        A bare `SnapshotHealthCheck` with `name=NEXT_HOP_COUNT_CHECK`.
    """
    return SnapshotHealthCheck(name=hc_types.CheckName.NEXT_HOP_COUNT_CHECK)


def create_bgp_peer_route_snapshot_check(
    parent_peers_to_ignore: t.Optional[t.List[str]] = None,
    parent_prefixes_to_ignore: t.Optional[t.List[str]] = None,
    fail_on_collection_error: bool = False,
) -> SnapshotHealthCheck:
    """Create a snapshot check that no BGP peer or per-peer route count is lost across the playbook.

    Captures advertised/received route counts per Established peer at pre/post
    checkpoints. POST fails when a peer Established in PRE is gone or a count
    dropped; peers and paths that arrive after PRE pass. Used as a blanket
    guard around stages that should not affect peer-route exchange.

    Bare by default. Both ignore lists are CIDR prefixes matched by subnet
    containment, and they filter at different levels:
        parent_peers_to_ignore: drop matching PEERS from the snapshot entirely,
            e.g. a churn peer that may be down at POST.
        parent_prefixes_to_ignore: keep every peer, but strip matching PREFIXES
            out of each peer's counts. Needed when churned routes propagate to
            otherwise-steady peers. NOTE this switches the check off the cheap
            session counters onto per-peer post-filter RIB dumps.

        fail_on_collection_error: When True, propagate filtered-RIB collection
            failures instead of retaining the legacy zero-count fallback.

    Returns:
        A `SnapshotHealthCheck` with `name=BGP_PEER_ROUTE_CHECK`, carrying
        `check_params` when an ignore list or strict collection is supplied.
    """
    json_payload: t.Dict[str, t.Any] = {}
    if parent_peers_to_ignore is not None:
        json_payload["parent_peers_to_ignore"] = parent_peers_to_ignore
    if parent_prefixes_to_ignore is not None:
        json_payload["parent_prefixes_to_ignore"] = parent_prefixes_to_ignore
    if fail_on_collection_error:
        json_payload["fail_on_collection_error"] = True
    return SnapshotHealthCheck(
        name=hc_types.CheckName.BGP_PEER_ROUTE_CHECK,
        check_params=(
            Params(json_params=json.dumps(json_payload)) if json_payload else None
        ),
    )


def create_cpu_queue_snapshot_check(
    active_queues: t.Optional[t.List[int]] = None,
    no_discard_queues: t.Optional[t.List[int]] = None,
    active_discard_queues: t.Optional[t.List[int]] = None,
    active_min_out_pps_per_queue: t.Optional[t.Dict[int, int]] = None,
    inactive_queues: t.Optional[t.List[int]] = None,
    inactive_max_pps_per_queue: t.Optional[t.Dict[int, int]] = None,
    pre_snapshot_checkpoint_id: t.Optional[str] = None,
    post_snapshot_checkpoint_id: t.Optional[str] = None,
) -> SnapshotHealthCheck:
    """Create a snapshot check that CPU-punted traffic landed on the right CPU queues.

    Captures CPU-queue tx/discard counters at pre/post checkpoints and asserts
    each named queue saw activity (or did not) per the supplied expectations.
    Heavily used in COPP / CPU-prioritization tests (BGP CP, ICMP, DHCP punt
    paths) to verify class-of-service mapping for traffic punted to the CPU.

    Args:
        active_queues: Queue IDs that MUST see non-zero tx packets in the window.
        no_discard_queues: Queue IDs that MUST NOT see any discards (e.g. high-
            priority BGP_CP queue).
        active_discard_queues: Queue IDs that MUST see discard-counter growth.
        active_min_out_pps_per_queue: Per-queue minimum out-pps requirements
            (e.g. ``{low_queue: 10}``).
        inactive_queues: Queue IDs that MUST stay below a noise threshold (A2
            leakage check — catches misclassification where traffic ends up on
            the wrong queue). Background control traffic (BGP keepalives, LLDP,
            NDP) ticks queues constantly, so each inactive queue is given a
            per-queue noise tolerance via `inactive_max_pps_per_queue` (merged
            into `active_min_out_pps_per_queue` under the hood — the underlying
            HC compares `out_pps > threshold` for inactive queues).
        inactive_max_pps_per_queue: Per-queue noise tolerance for inactive
            queues (e.g. ``{high_queue: 100}``). Queues in `inactive_queues`
            not listed here fall back to the per-queue value from
            `active_min_out_pps_per_queue` if present, else 0.
        pre_snapshot_checkpoint_id: Optional named checkpoint marker for the
            pre-snapshot capture.
        post_snapshot_checkpoint_id: Optional named checkpoint marker for the
            post-snapshot capture.

    Returns:
        A `SnapshotHealthCheck` with `name=CPU_QUEUE_CHECK` carrying a
        `CpuQueueHealthCheckIn` input_json payload.
    """
    if inactive_queues and inactive_max_pps_per_queue:
        merged_pps = dict(active_min_out_pps_per_queue or {})
        for queue, max_pps in inactive_max_pps_per_queue.items():
            merged_pps[queue] = max_pps
        active_min_out_pps_per_queue = merged_pps

    kwargs: t.Dict[str, t.Any] = {}
    if active_queues is not None:
        kwargs["active_queues"] = active_queues
    if inactive_queues is not None:
        kwargs["inactive_queues"] = inactive_queues
    if no_discard_queues is not None:
        kwargs["no_discard_queues"] = no_discard_queues
    if active_discard_queues is not None:
        kwargs["active_discard_queues"] = active_discard_queues
    if active_min_out_pps_per_queue is not None:
        kwargs["active_min_out_pps_per_queue"] = active_min_out_pps_per_queue
    return SnapshotHealthCheck(
        name=hc_types.CheckName.CPU_QUEUE_CHECK,
        input_json=thrift_to_json(hc_types.CpuQueueHealthCheckIn(**kwargs)),
        pre_snapshot_checkpoint_id=pre_snapshot_checkpoint_id,
        post_snapshot_checkpoint_id=post_snapshot_checkpoint_id,
    )


def create_service_restart_check(
    services: t.Optional[t.List[str]] = None,
    services_to_skip: t.Optional[t.List[str]] = None,
    daemons: t.Optional[t.List[str]] = None,
    expected_restarted_services: t.Optional[t.List[str]] = None,
    start_time_jq_var: t.Optional[str] = "test_case_start_time",
    restart_start_time_jq_var: t.Optional[str] = None,
    extra_json_params: t.Optional[t.Dict[str, t.Any]] = None,
    check_scope: t.Optional["hc_types.Scope"] = None,
) -> PointInTimeHealthCheck:
    """SERVICE_RESTART_CHECK — verifies expected services restarted in the lookback window.

    Args:
        services: Services to monitor (e.g. ARISTA_CRITICAL_SAND_AGENTS list).
        services_to_skip: Services to drop from the monitored set, for platforms
            that do not deploy them at all (e.g. Open/R on FX).
        daemons: Daemon names variant of services (some checks use this key).
        expected_restarted_services: Services that MUST have restarted.
        start_time_jq_var: jq variable name carrying the lookback start time.
        restart_start_time_jq_var: When set, adds a `restart_start_time` jq_param
            scoped to the post-intentional-restart window.
        extra_json_params: Caller-supplied extra json_params keys merged in.
    """
    json_payload: t.Dict[str, t.Any] = {}
    if services is not None:
        json_payload["services"] = services
    if services_to_skip is not None:
        json_payload["services_to_skip"] = services_to_skip
    if daemons is not None:
        json_payload["daemons"] = daemons
    if expected_restarted_services is not None:
        json_payload["expected_restarted_services"] = expected_restarted_services
    if extra_json_params:
        json_payload.update(extra_json_params)
    jq_params: t.Dict[str, str] = {}
    if start_time_jq_var:
        jq_params["start_time"] = f".{start_time_jq_var}"
    if restart_start_time_jq_var:
        jq_params["restart_start_time"] = f".{restart_start_time_jq_var}"
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.SERVICE_RESTART_CHECK,
        check_params=Params(
            json_params=json.dumps(json_payload),
            jq_params=jq_params or None,
        ),
        check_scope=check_scope,
    )


def create_cpu_percentile_observe_check(
    # Defaulted only so this factory stays introspectable by the
    # factory-coverage and snapshot tests, which exercise every factory that
    # takes no required argument. The base name is NOT what a real bracket
    # writes: every caller passes the span-qualified name from
    # characterization_summary_jq_var().
    summary_jq_var: str = CPU_SUMMARY_JQ_VAR,
    gate_percentile: float = 95.0,
    gate_threshold_pct: t.Optional[float] = None,
    gate_thresholds_pct: t.Optional[t.Mapping[int | float, float]] = None,
    check_scope: t.Optional["hc_types.Scope"] = None,
) -> PointInTimeHealthCheck:
    """CPU_PERCENTILE_CHECK — report bgpcpp CPU percentiles into the results table.

    Reads the percentile summary stashed as a jq var by the START/STOP collector
    (``summary_jq_var``) and reports it. ``gate_threshold_pct`` gates one raw
    ``gate_percentile`` for compatibility; ``gate_thresholds_pct`` gates every
    configured raw percentile with AND semantics. Leave both unset to report
    the values without gating them.

    "Observe-only" applies to the LEVEL comparison only, and the check is not
    inert without a threshold. It FAILs unconditionally when the collector
    stashed nothing usable, meaning no summary, zero samples, or non-finite
    percentiles, because a signal that cannot be measured must not read as a
    silent pass. See device_health_checks/cpu_percentile_health_check.py.

    Args:
        summary_jq_var: jq var holding the percentile summary dict from STOP.
        gate_percentile: raw percentile to gate on when a threshold is set.
        gate_threshold_pct: level gate threshold. None leaves the CPU level
            ungated; it does not make the check unable to fail.
        gate_thresholds_pct: raw percentile-to-threshold mapping. Every entry
            must pass. A non-empty mapping cannot be combined with
            ``gate_threshold_pct``.
    """
    if gate_threshold_pct is not None and gate_thresholds_pct:
        raise ValueError(
            "CPU percentile check cannot combine gate_threshold_pct with "
            "gate_thresholds_pct"
        )
    json_payload: t.Dict[str, t.Any] = {"gate_percentile": gate_percentile}
    if gate_threshold_pct is not None:
        json_payload["gate_threshold_pct"] = gate_threshold_pct
    if gate_thresholds_pct:
        normalized_thresholds: t.Dict[str, float] = {}
        for percentile, threshold in sorted(gate_thresholds_pct.items()):
            if not float(percentile).is_integer():
                raise ValueError(
                    f"CPU gate percentile must be an integer: {percentile}"
                )
            normalized_thresholds[str(int(percentile))] = threshold
        json_payload["gate_thresholds_pct"] = normalized_thresholds
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.CPU_PERCENTILE_CHECK,
        check_params=Params(
            json_params=json.dumps(json_payload),
            jq_params={"summary": f".{summary_jq_var}"},
        ),
        check_scope=check_scope,
    )


def create_rss_delta_observe_check(
    # Defaulted for factory introspection only; see
    # create_cpu_percentile_observe_check above.
    summary_jq_var: str = RSS_SUMMARY_JQ_VAR,
    max_growth_pct: t.Optional[float] = None,
    check_scope: t.Optional["hc_types.Scope"] = None,
    daemon_name: t.Optional[str] = None,
    restart_expected: bool = False,
) -> PointInTimeHealthCheck:
    """RSS_DELTA_CHECK — report the bgpcpp RSS delta bracket into the results table.

    Reads the {baseline, current, peak, growth%} summary stashed as a jq var by
    the START/STOP bracket (``summary_jq_var``) and reports it.
    ``max_growth_pct`` gates steady-state growth over the in-run baseline; leave
    it None to report the growth without gating it.

    "Observe-only" applies to the GROWTH comparison only, and the check is not
    inert without a threshold. Two paths FAIL unconditionally, both evaluated
    before ``max_growth_pct`` is consulted: a missing summary, and a bgpcpp
    restart mid-span, which invalidates the steady-state comparison rather than
    being reported as the negative growth a restart would otherwise produce.
    See device_health_checks/rss_delta_health_check.py.

    Args:
        summary_jq_var: jq var holding the RSS summary dict from STOP.
        max_growth_pct: growth gate threshold. None leaves growth ungated; it
            does not make the check unable to fail.
        daemon_name: daemon named in the messages (default "bgpcpp").
        restart_expected: compare a summary that spans a planned restart
            instead of failing it.
    """
    json_payload: t.Dict[str, t.Any] = {}
    if max_growth_pct is not None:
        json_payload["max_growth_pct"] = max_growth_pct
    if daemon_name is not None:
        json_payload["daemon_name"] = daemon_name
    if restart_expected:
        json_payload["restart_expected"] = True
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.RSS_DELTA_CHECK,
        check_params=Params(
            json_params=json.dumps(json_payload) if json_payload else None,
            jq_params={"summary": f".{summary_jq_var}"},
        ),
        check_scope=check_scope,
    )


def create_systemctl_active_state_check(
    services: t.Optional[t.List["hc_types.Service"]] = None,
    services_json: t.Optional[t.List[str]] = None,
    retry_count: t.Optional[int] = None,
    retry_delay_seconds: t.Optional[float] = None,
    retry_delay_multiplier: t.Optional[float] = None,
    expected_restarted_services: t.Optional[t.List[str]] = None,
    min_active_seconds: t.Optional[int] = None,
) -> PointInTimeHealthCheck:
    """SYSTEMCTL_ACTIVE_STATE_CHECK — systemctl active-state verification.

    Bare by default. Two variants for scoping to specific services:
    - `services`: thrift `SystemctlActiveStateHealthCheckIn` input_json variant
      (typed Service enum list).
    - `services_json`: check_params.json_params variant (string list).
    Mutually exclusive — pass at most one.

    `expected_restarted_services` (OSS collector path): services allowed to go
    inactive during the window — for them only end-of-window recovery is
    verified, not full-window activity. Use for playbooks that intentionally
    restart a service. check_params variant only (incompatible with
    `services`). Passing it WITHOUT `services_json` is valid: the check's
    consumer falls back to DEFAULT_SERVICE_NAMES when no `services` key is
    present in check_params — the allowlist still applies to that set.

    `min_active_seconds` (internal path): each unit must also have been active
    for at least this long, so a crash-looping unit that is briefly active
    between restarts FAILs.
    """
    if services is not None and services_json is not None:
        raise ValueError(
            "services and services_json are mutually exclusive — pass at most one."
        )
    if services is not None and expected_restarted_services is not None:
        raise ValueError(
            "expected_restarted_services requires the check_params variant — "
            "pass services_json (or neither), not services."
        )
    retry_params: t.Dict[str, t.Any] = {}
    if retry_count is not None:
        retry_params["retry_count"] = retry_count
    if retry_delay_seconds is not None:
        retry_params["retry_delay_seconds"] = retry_delay_seconds
    if retry_delay_multiplier is not None:
        retry_params["retry_delay_multiplier"] = retry_delay_multiplier
    if min_active_seconds is not None:
        retry_params["min_active_seconds"] = min_active_seconds
    if (
        services is None
        and services_json is None
        and expected_restarted_services is None
    ):
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.SYSTEMCTL_ACTIVE_STATE_CHECK,
            check_params=(
                Params(json_params=json.dumps(retry_params)) if retry_params else None
            ),
        )
    if services is not None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.SYSTEMCTL_ACTIVE_STATE_CHECK,
            input_json=thrift_to_json(
                hc_types.SystemctlActiveStateHealthCheckIn(services=services)
            ),
            check_params=(
                Params(json_params=json.dumps(retry_params)) if retry_params else None
            ),
        )
    params: t.Dict[str, t.Any] = dict(retry_params)
    if services_json is not None:
        params["services"] = services_json
    if expected_restarted_services is not None:
        params["expected_restarted_services"] = expected_restarted_services
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.SYSTEMCTL_ACTIVE_STATE_CHECK,
        check_params=Params(json_params=json.dumps(params)),
    )


def create_wedge_agent_configured_check() -> PointInTimeHealthCheck:
    """Create a bare point-in-time check that wedge_agent has applied its configuration.

    FBOSS-only: queries wedge_agent state and asserts it is in the
    "configured" lifecycle phase (config applied, hardware programmed). Used
    as a precheck after agent restart / warmboot to ensure the test does not
    proceed before the data plane is programmed.

    Returns:
        A bare `PointInTimeHealthCheck` with `name=WEDGE_AGENT_CONFIGURED_CHECK`.
    """
    return PointInTimeHealthCheck(name=hc_types.CheckName.WEDGE_AGENT_CONFIGURED_CHECK)


def create_dsf_drain_state_check(
    is_drained: t.Optional[bool] = None,
    check_scope: t.Optional["hc_types.Scope"] = None,
) -> PointInTimeHealthCheck:
    """DSF_DRAIN_STATE_CHECK — DSF drain-state verification.

    Args:
        is_drained: When set, enforces the expected drained state via the
            typed `DsfDrainStateCheckIn` input_json variant.
        check_scope: Optional scope override (e.g. ``Scope.DEFAULT`` to run on
            the DUT only).
    """
    if is_drained is None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.DSF_DRAIN_STATE_CHECK,
            check_scope=check_scope,
        )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.DSF_DRAIN_STATE_CHECK,
        input_json=thrift_to_json(hc_types.DsfDrainStateCheckIn(is_drained=is_drained)),
        check_scope=check_scope,
    )


def create_prefix_limit_check(
    prefix_limit: t.Optional[t.Union[int, str]] = None,
) -> PointInTimeHealthCheck:
    """PREFIX_LIMIT_CHECK — verifies BGP prefix count.

    When `prefix_limit` is set, the check enforces the explicit limit. Bare
    (no kwarg) emits no check_params and lets the check use its default.
    """
    if prefix_limit is None:
        return PointInTimeHealthCheck(name=hc_types.CheckName.PREFIX_LIMIT_CHECK)
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.PREFIX_LIMIT_CHECK,
        check_params=Params(json_params=json.dumps({"prefix_limit": prefix_limit})),
    )


def create_l2_entry_threshold_check(
    ndp_entry_upper_lower_threshold: t.Optional[t.Sequence[int]] = None,
    arp_entry_upper_lower_threshold: t.Optional[t.Sequence[int]] = None,
    mac_entry_upper_lower_threshold: t.Optional[t.Sequence[int]] = None,
    ndp_entry_observe_only: bool = False,
    arp_entry_observe_only: bool = False,
    mac_entry_observe_only: bool = False,
    retry_count: int = 0,
    retry_delay_seconds: float = 5.0,
    retry_delay_multiplier: float = 1.5,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """L2_ENTRY_THRESHOLD_CHECK — verifies NDP/ARP/MAC entry counts stay within bounds.

    Each threshold is a `(upper, lower)` tuple. Pass exactly one of the three
    (the underlying check serializes whichever key is provided).
    """
    json_payload: t.Dict[str, t.Any] = {}
    if ndp_entry_upper_lower_threshold is not None:
        json_payload["ndp_entry_upper_lower_threshold"] = (
            ndp_entry_upper_lower_threshold
        )
    if arp_entry_upper_lower_threshold is not None:
        json_payload["arp_entry_upper_lower_threshold"] = (
            arp_entry_upper_lower_threshold
        )
    if mac_entry_upper_lower_threshold is not None:
        json_payload["mac_entry_upper_lower_threshold"] = (
            mac_entry_upper_lower_threshold
        )
    if ndp_entry_observe_only:
        json_payload["ndp_entry_observe_only"] = True
    if arp_entry_observe_only:
        json_payload["arp_entry_observe_only"] = True
    if mac_entry_observe_only:
        json_payload["mac_entry_observe_only"] = True
    if retry_count:
        json_payload.update(
            {
                "retry_count": retry_count,
                "retry_delay_seconds": retry_delay_seconds,
                "retry_delay_multiplier": retry_delay_multiplier,
            }
        )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.L2_ENTRY_THRESHOLD_CHECK,
        check_params=Params(json_params=json.dumps(json_payload)),
        check_id=check_id,
    )


def create_route_convergence_time_check(
    network_group_regex: str | None,
    iterations: int = 5,
    time_threshold: int = 35,
    wait_time_seconds: int = 60,
    expected_route_count: int | None = None,
    observation_timeout_seconds: int = 15,
    observation_poll_interval_seconds: float = 1,
    agent_routes: t.Mapping[str, t.Any] | None = None,
) -> PointInTimeHealthCheck:
    """ROUTE_CONVERGENCE_TIME_CHECK — DELETE/ADD-cycle BGP convergence check.

    Performs `iterations` DELETE→ADD cycles via IXIA toggles and analyzes
    wedge_agent.log to assert each operation completes within `time_threshold` s.
    With `agent_routes` ({"client_id", "network", "prefix_length", "count"}),
    the cycles add and delete those routes through the FBOSS agent instead of
    toggling the IXIA network groups matching `network_group_regex`.
    """
    check_params: t.Dict[str, t.Any] = {}
    if network_group_regex is not None:
        check_params["network_group_regex"] = network_group_regex
    check_params.update(
        {
            "iterations": iterations,
            "time_threshold": time_threshold,
            "wait_time_seconds": wait_time_seconds,
            "observation_timeout_seconds": observation_timeout_seconds,
            "observation_poll_interval_seconds": observation_poll_interval_seconds,
        }
    )
    if agent_routes is not None:
        check_params["agent_routes"] = dict(agent_routes)
    if expected_route_count is not None:
        check_params["expected_route_count"] = expected_route_count
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.ROUTE_CONVERGENCE_TIME_CHECK,
        check_params=Params(json_params=json.dumps(check_params)),
    )


def create_oomd_kill_check(
    expected_oom_kills: t.Dict[str, t.List[str]],
    start_time_jq_var: t.Optional[str] = "test_case_start_time",
    *,
    require_expected_kills: bool = False,
) -> PointInTimeHealthCheck:
    """Check expected OOMD victims; strict mode requires a recorded kill this attempt.

    Args:
        expected_oom_kills: Expected victim cgroups, grouped by parent slice.
        start_time_jq_var: jq variable name for the lookback start time.
        require_expected_kills: Require every expected victim in this attempt's
            OOMD completion records, instead of the legacy unexpected-kill check.
    """
    if require_expected_kills and not start_time_jq_var:
        raise ValueError("Strict OOMD check requires an attempt start time")
    jq_params = {"start_time": f".{start_time_jq_var}"} if start_time_jq_var else None
    check_params: t.Dict[str, t.Any] = {"expected_oom_kills": expected_oom_kills}
    if require_expected_kills:
        check_params["require_expected_kills"] = True
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.OOMD_KILL_CHECK,
        check_params=Params(
            jq_params=jq_params,
            json_params=json.dumps(check_params),
        ),
    )


def create_clear_counters_check() -> PointInTimeHealthCheck:
    """Create a bare helper check that clears device counters as a side-effect.

    Despite the "check" naming, this is a side-effect-only entry that resets
    interface / counter state on the DUT so subsequent checks have a clean
    baseline. Used as an early step in playbook prechecks (and around the
    transition from setup to traffic stages) to avoid spurious counter-delta
    failures.

    Returns:
        A bare `PointInTimeHealthCheck` with `name=CLEAR_COUNTERS_CHECK`.
    """
    return PointInTimeHealthCheck(name=hc_types.CheckName.CLEAR_COUNTERS_CHECK)


def create_drain_state_check(
    expected_drained: t.Optional[bool] = None,
    device_name: t.Optional[str] = None,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """DRAIN_STATE_CHECK — verifies the drain state of a device.

    Args:
        expected_drained: When set, asserts drained == expected_drained.
        device_name: When set, scopes the check to a specific device hostname.
    """
    json_payload: t.Dict[str, t.Any] = {}
    if expected_drained is not None:
        json_payload["expected_drained"] = expected_drained
    if device_name is not None:
        json_payload["device_name"] = device_name
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.DRAIN_STATE_CHECK,
        check_params=(
            Params(json_params=json.dumps(json_payload)) if json_payload else None
        ),
        check_id=check_id,
    )


def create_unclean_exit_check(
    start_time_jq_var: t.Optional[str] = "test_case_start_time",
    exclude_services: t.Optional[t.List[str]] = None,
    services: t.Optional[t.List[str]] = None,
    sleep_timer: t.Optional[int] = None,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """UNCLEAN_EXIT_CHECK — detects unclean process exits since the test started.

    Args:
        start_time_jq_var: jq variable name carrying the lookback start time.
            Defaults to ``"test_case_start_time"``; set to ``None`` to omit.
        exclude_services: Process names to ignore (e.g. ``["bgpd"]`` for crash tests).
        services: When set, limit validation to these process names.
        sleep_timer: Optional delay in seconds before collecting exit state.
        check_id: Stable identifier for this check instance.
    """
    if exclude_services is not None and services is not None:
        raise ValueError("exclude_services and services are mutually exclusive")
    jq_params = {"start_time": f".{start_time_jq_var}"} if start_time_jq_var else None
    json_payload: t.Dict[str, t.Any] = {}
    if exclude_services is not None:
        json_payload["exclude_services"] = exclude_services
    if services is not None:
        json_payload["services"] = services
    if sleep_timer is not None:
        json_payload["sleep_timer"] = sleep_timer
    json_params = json.dumps(json_payload) if json_payload else None
    if not jq_params and not json_params:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.UNCLEAN_EXIT_CHECK,
            check_id=check_id,
        )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.UNCLEAN_EXIT_CHECK,
        check_id=check_id,
        check_params=Params(jq_params=jq_params, json_params=json_params),
    )


def create_bgp_tcpdump_check(
    expected_message_types: t.Optional[t.List[str]] = None,
    unexpected_message_types: t.Optional[t.List[str]] = None,
    cleanup_capture_file: bool = False,
    expected_last_mod_time: t.Optional[int] = None,
) -> PointInTimeHealthCheck:
    """BGP_TCPDUMP_CHECK — verifies recent tcpdump captures contain/exclude given BGP message types.

    Args:
        expected_message_types: Message types that MUST appear (e.g. ``["UPDATE"]``).
        unexpected_message_types: Message types that MUST NOT appear.
        cleanup_capture_file: If True, the capture file is removed after the check.
        expected_last_mod_time: When set, the capture file's last-mod time must
            be within ``expected_last_mod_time`` seconds of the check time.
    """
    json_payload: t.Dict[str, t.Any] = {
        "expected_message_types": expected_message_types or [],
        "unexpected_message_types": unexpected_message_types or [],
        "cleanup_capture_file": cleanup_capture_file,
    }
    if expected_last_mod_time is not None:
        json_payload["expected_last_mod_time"] = expected_last_mod_time
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.BGP_TCPDUMP_CHECK,
        check_params=Params(json_params=json.dumps(json_payload)),
    )


def create_bgp_route_count_verification_check(
    json_params: t.Optional[t.Dict[str, t.Any]] = None,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """BGP_ROUTE_COUNT_VERIFICATION_CHECK — opaque pass-through with optional check_id.

    The check schema (descriptions_to_check / descriptions_to_ignore /
    direction / expected_count / policy_type, or absolute bgpcpp Loc-RIB
    ``rib_prefix_ranges`` / ``expected_rib_prefix_count`` /
    ``expected_rib_path_count``) varies enough across callers that an opaque
    dict is the simplest factory shape.

    When called with no arguments (``json_params=None``), produces a bare
    PointInTime check (no ``check_params``), matching the previously-separate
    ``create_bgp_route_count_verification_check_bare`` factory.
    """
    if json_params is None:
        return PointInTimeHealthCheck(
            name=hc_types.CheckName.BGP_ROUTE_COUNT_VERIFICATION_CHECK
        )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.BGP_ROUTE_COUNT_VERIFICATION_CHECK,
        check_params=Params(json_params=json.dumps(json_params)),
        check_id=check_id,
    )


def create_port_speed_snapshot_check(
    json_params: t.Dict[str, t.Any],
    pre_snapshot_checkpoint_id: t.Optional[str] = None,
    post_snapshot_checkpoint_id: t.Optional[str] = None,
) -> SnapshotHealthCheck:
    """PORT_SPEED_SNAPSHOT_CHECK — opaque pass-through with optional checkpoint IDs."""
    return SnapshotHealthCheck(
        name=hc_types.CheckName.PORT_SPEED_SNAPSHOT_CHECK,
        check_params=Params(json_params=json.dumps(json_params)),
        pre_snapshot_checkpoint_id=pre_snapshot_checkpoint_id,
        post_snapshot_checkpoint_id=post_snapshot_checkpoint_id,
    )


def create_next_hop_count_check(
    discover_baseline: bool = False,
    baseline_nexthop_count: t.Optional[int] = None,
    expected_min_baseline_width: t.Optional[int] = None,
    expected_max_baseline_width: t.Optional[int] = None,
    min_multipath_width: t.Optional[int] = None,
    required_address_families: t.Optional[t.List[str]] = None,
    use_discovered_prefixes: bool = False,
    use_discovered_width: bool = False,
    peers_stopped_delta: t.Optional[int] = None,
    prefix_subnets: t.Optional[t.List[str]] = None,
    expected_nexthop_count: t.Optional[int] = None,
    min_nexthop_count: t.Optional[int] = None,
    max_nexthop_count: t.Optional[int] = None,
    convergence_hard_timeout_seconds: t.Optional[float] = None,
    convergence_poll_interval_seconds: t.Optional[float] = None,
    convergence_stability_window_seconds: t.Optional[float] = None,
    convergence_predicate_timeout_seconds: t.Optional[float] = None,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """NEXT_HOP_COUNT_CHECK — BGP multipath next-hop count.

    Validates the number of next-hops (multipath routes) for BGP prefixes.
    Two modes:
      * Discovery: measure the modal eBGP next-hop count and store the prefix
        set at that width. Optional sanity bounds fail if the measurement is
        implausible.
      * Validation: verify discovered prefixes have the expected next-hop count.
        With ``use_discovered_width=True``, the expected count is derived as
        ``discovered_width - peers_stopped_delta`` instead of a literal.

    Args:
        discover_baseline: If True, run in discovery mode.
        baseline_nexthop_count: DEPRECATED — legacy exact-match selector kept as
            an optional sanity bound. Prefer ``expected_min/max_baseline_width``.
        expected_min_baseline_width: Optional lower bound for the measured width.
        expected_max_baseline_width: Optional upper bound for the measured width.
        min_multipath_width: Floor for the distribution scan (single-NH prefixes
            below this are excluded; default 2).
        required_address_families: Address families that must each produce a
            discovered multipath baseline.
        use_discovered_prefixes: Validate against previously-discovered prefixes.
        use_discovered_width: Derive expected_nexthop_count from the measured
            baseline width minus ``peers_stopped_delta``.
        peers_stopped_delta: Peers currently stopped (default 0 / restore phase).
        prefix_subnets: Subnets to constrain the check to.
        expected_nexthop_count: Exact number of next-hops to require.
        min_nexthop_count: Minimum acceptable next-hops.
        max_nexthop_count: Maximum acceptable next-hops.
        convergence_hard_timeout_seconds: Discovery-only. When set, discovery
            POLLS the measured width until it satisfies the sanity bounds and
            holds, instead of reading once. Detecting steady state beats
            guessing it with a fixed settle: too short captures a
            mid-convergence baseline, too long taxes every run.
        convergence_poll_interval_seconds: Upper bound on the gap between
            polls (runtime default 10s). Each poll is a full dual-AFI RIB walk,
            so keep it generous on high-scale testbeds.
        convergence_stability_window_seconds: How long the measurement must
            HOLD before it is accepted (runtime default 0 = accept the first
            good sample). This is the part a plain retry loop cannot express.
        convergence_predicate_timeout_seconds: Per-read cap, so one hung RIB
            walk cannot consume the whole budget.
        check_id: Optional unique identifier for the check.

    Raises:
        ValueError: if a convergence sub-parameter is supplied without
            ``convergence_hard_timeout_seconds``. The sub-parameters are inert
            without it, and a silently inert gate is the failure mode this
            check exists to prevent.
    """
    convergence_sub_params = {
        "convergence_poll_interval_seconds": convergence_poll_interval_seconds,
        "convergence_stability_window_seconds": convergence_stability_window_seconds,
        "convergence_predicate_timeout_seconds": convergence_predicate_timeout_seconds,
    }
    if convergence_hard_timeout_seconds is None:
        orphaned = sorted(k for k, v in convergence_sub_params.items() if v is not None)
        if orphaned:
            raise ValueError(
                f"{', '.join(orphaned)} require convergence_hard_timeout_seconds; "
                f"without it discovery does not poll and these are ignored"
            )
    elif not discover_baseline:
        raise ValueError(
            "convergence_hard_timeout_seconds only applies to discovery mode "
            "(discover_baseline=True); validation mode reads the stored baseline"
        )

    check_params: t.Dict[str, t.Any] = {}

    def _set_if_present(key: str, value: t.Any) -> None:
        if value is not None:
            check_params[key] = value

    if discover_baseline:
        check_params["discover_baseline"] = True
        _set_if_present("baseline_nexthop_count", baseline_nexthop_count)
        _set_if_present("expected_min_baseline_width", expected_min_baseline_width)
        _set_if_present("expected_max_baseline_width", expected_max_baseline_width)
        _set_if_present("min_multipath_width", min_multipath_width)
        _set_if_present("required_address_families", required_address_families)
        # Appended AFTER every pre-existing key: check_params is serialized with
        # plain json.dumps (no sort_keys) and the golden hashes that string, so
        # insertion position matters as much as presence.
        _set_if_present(
            "convergence_hard_timeout_seconds", convergence_hard_timeout_seconds
        )
        _set_if_present(
            "convergence_poll_interval_seconds", convergence_poll_interval_seconds
        )
        _set_if_present(
            "convergence_stability_window_seconds",
            convergence_stability_window_seconds,
        )
        _set_if_present(
            "convergence_predicate_timeout_seconds",
            convergence_predicate_timeout_seconds,
        )
    if use_discovered_prefixes:
        check_params["use_discovered_prefixes"] = True
    if use_discovered_width:
        check_params["use_discovered_width"] = True
        _set_if_present("peers_stopped_delta", peers_stopped_delta)
    _set_if_present("prefix_subnets", prefix_subnets)
    _set_if_present("expected_nexthop_count", expected_nexthop_count)
    _set_if_present("min_nexthop_count", min_nexthop_count)
    _set_if_present("max_nexthop_count", max_nexthop_count)
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.NEXT_HOP_COUNT_CHECK,
        check_params=(
            Params(json_params=json.dumps(check_params)) if check_params else None
        ),
        check_id=check_id,
    )


# ---------------------------------------------------------------------------
# UCMP / CTE family
# ---------------------------------------------------------------------------


def create_bgp_rib_weight_check(
    target_community: str,
    target_prefix: str,
    expected_weights: t.Dict[int, int],
    require_ucmp: bool = True,
    expected_as_weights: t.Optional[t.Dict[int, int]] = None,
    selected_paths_only: bool = False,
    expected_pruned_asns: t.Optional[t.List[int]] = None,
    expected_best_asns: t.Optional[t.List[int]] = None,
    jq_var_key: t.Optional[str] = None,
    fib_dropped_paths: int = 0,
    fib_path_asns: t.Optional[t.List[int]] = None,
) -> PointInTimeHealthCheck:
    """Create a UCMP control-plane check of the BGP RIB weight distribution for a VIP.

    Inspects BGP RIB entries matching `target_community` for `target_prefix`
    and asserts the per-next-hop weight histogram matches `expected_weights`.
    Used in UCMP / CTE tests to verify weighted-load-balancing policy is
    plumbed correctly through BGP attributes (link-bandwidth, etc.).

    Args:
        target_community: BGP community string identifying the VIP under test
            (e.g. ``CTE_UCMP_VIP_COMMUNITY``).
        target_prefix: VIP prefix (typically v6) whose RIB entry is examined.
        expected_weights: Map of weight → next-hop-count expected in the RIB
            (e.g. ``{10: 4, 5: 4, 2: 4}`` for an asymmetric 3-DC VIP).
        require_ucmp: When True (default), fails if every nexthop has weight
            0 (ECMP fallback). Some weight-0 paths next to non-zero ones still
            pass. Set False when ECMP fallback is expected.
        expected_as_weights: Optional per-AS weight map for cross-AS UCMP
            verification.
        selected_paths_only: When True, check only the selected (best and
            multipath) paths instead of every received path. Needed when
            some paths are not selected, for example zero-weight pruning.
        expected_pruned_asns: Optional DC ASNs whose paths must be in the
            RIB but not selected (e.g. ``[50003]``). Implies
            `selected_paths_only`.
        expected_best_asns: Optional ASNs; the bestpath AS path must contain
            one of them (e.g. ``[50002, 50003]``).
        jq_var_key: Optional `jq_vars` key filled at runtime (e.g. by
            `UcmpZeroBestpathDcCustomStep`). When set, `expected_weights`,
            `expected_pruned_asns` and `expected_best_asns` are read from
            ``jq_vars[jq_var_key]`` and the static values are ignored.
        fib_dropped_paths: Selected paths with weight 0 that must be missing
            from the FIB, for example the 5 multipaths that the hardware ECMP
            fit leaves out. Count them as weight 0 in `expected_weights`.
        fib_path_asns: Optional ASNs that must each keep a selected path with
            a weight above 0 (e.g. ``[50001, 50002, 50003]``), so the hardware
            ECMP fit keeps at least one nexthop for each DC.

    Returns:
        A `PointInTimeHealthCheck` with `name=UCMP_CONTROL_PLANE_CHECK`.
    """
    check_params: t.Dict[str, t.Any] = {
        "target_community": target_community,
        "target_prefix": target_prefix,
    }
    if fib_dropped_paths:
        check_params["fib_dropped_paths"] = fib_dropped_paths
    if fib_path_asns:
        check_params["fib_path_asns"] = fib_path_asns
    if not jq_var_key:
        check_params["expected_weights"] = expected_weights
    check_params["require_ucmp"] = require_ucmp
    if expected_as_weights:
        check_params["expected_as_weights"] = expected_as_weights
    if selected_paths_only or expected_pruned_asns:
        check_params["selected_paths_only"] = True
    jq_params = None
    if jq_var_key:
        jq_params = {
            field: f".{jq_var_key}.{field}"
            for field in (
                "expected_weights",
                "expected_pruned_asns",
                "expected_best_asns",
            )
        }
    else:
        if expected_pruned_asns:
            check_params["expected_pruned_asns"] = expected_pruned_asns
        if expected_best_asns:
            check_params["expected_best_asns"] = expected_best_asns
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.UCMP_CONTROL_PLANE_CHECK,
        check_scope=hc_types.Scope.DEFAULT,
        check_params=Params(json_params=json.dumps(check_params), jq_params=jq_params),
    )


def create_dynamic_bgp_rib_weight_check(
    target_community: str,
    target_prefix: str,
    jq_var_key: str = "ucmp_random_weights",
    require_ucmp: bool = True,
) -> PointInTimeHealthCheck:
    """Create a UCMP control-plane check whose expected weights are resolved at runtime via jq_vars.

    Sibling of `create_bgp_rib_weight_check` for tests that generate random
    UCMP weights at runtime (see `UcmpRandomWeightCustomStep`) and stash them
    in `parameter_evaluator.jq_vars`. The check resolves
    ``jq_vars[jq_var_key].expected_weights`` (and `.expected_as_weights`) at
    evaluation time instead of having them baked into the static config.

    Args:
        target_community: BGP community string identifying the VIP under test.
        target_prefix: VIP prefix whose RIB entry is examined.
        jq_var_key: Top-level key under `jq_vars` carrying the
            `expected_weights` / `expected_as_weights` sub-dicts (default
            ``"ucmp_random_weights"``, matching `UcmpRandomWeightCustomStep`).
        require_ucmp: When True (default), fails if every nexthop has weight
            0 (ECMP fallback).

    Returns:
        A `PointInTimeHealthCheck` with `name=UCMP_CONTROL_PLANE_CHECK` whose
        `check_params.jq_params` resolves the expected-weight maps at runtime.
    """
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.UCMP_CONTROL_PLANE_CHECK,
        check_scope=hc_types.Scope.DEFAULT,
        check_params=Params(
            json_params=json.dumps(
                {
                    "target_community": target_community,
                    "target_prefix": target_prefix,
                    "require_ucmp": require_ucmp,
                }
            ),
            jq_params={
                "expected_weights": f".{jq_var_key}.expected_weights",
                "expected_as_weights": f".{jq_var_key}.expected_as_weights",
            },
        ),
    )


def create_fib_traffic_distribution_check(
    target_prefix: str,
    expected_fib_weights: t.Dict[int, int],
    tolerance_percent: int = 10,
    expected_traffic_distribution: t.Optional[t.Dict[str, float]] = None,
    min_traffic_bps: t.Optional[int] = None,
    min_ods_query_duration: t.Optional[int] = None,
    sleep_timer: t.Optional[int] = None,
    zero_traffic_neighbors: t.Optional[t.List[str]] = None,
    max_zero_traffic_percent: float = 1.0,
    zero_traffic_interfaces: t.Optional[t.List[str]] = None,
    aggregate_by_port: bool = False,
    jq_var_key: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """Create a UCMP data-plane check of FIB-level traffic distribution for a VIP.

    Sibling of `create_bgp_rib_weight_check` (which validates the control
    plane). This factory validates the FIB-programmed weights AND, optionally,
    actual traffic distribution observed via ODS counters. Note FIB weights
    are GCD-normalized (e.g. RIB ``{10: 4, 5: 4, 2: 4}`` → FIB unchanged at
    GCD=1, RIB ``{10: 4, 5: 4}`` → FIB ``{2: 4, 1: 4}`` at GCD=5).

    Args:
        target_prefix: VIP prefix being load-balanced.
        expected_fib_weights: Map of FIB-normalized weight → next-hop-count.
        tolerance_percent: Allowed +/- % variance for traffic distribution
            (default 10%). Only relevant when `expected_traffic_distribution`
            is set.
        expected_traffic_distribution: Optional map of egress port → expected
            fraction of traffic. When set, the check polls ODS counters and
            asserts each port's share is within `tolerance_percent`.
        min_traffic_bps: Optional minimum aggregate traffic rate to accept
            the measurement (filters out low-signal samples).
        min_ods_query_duration: Optional minimum window (seconds) for the
            ODS sampling query.
        sleep_timer: Optional pre-measurement sleep (seconds) to let traffic
            stabilize before sampling.
        zero_traffic_neighbors: Optional neighbor hostnames (e.g.
            ``["ssw004.s004.f01.qzd1"]``) whose links must carry almost no
            traffic, for example a DC whose paths were pruned. The check
            finds those links by LLDP. Missing data or low total traffic
            fails the check instead of skipping it.
        max_zero_traffic_percent: Largest share of total traffic (percent)
            allowed on the `zero_traffic_neighbors` links. Default 1%.
        zero_traffic_interfaces: Optional local ports that must carry almost
            no traffic. Use instead of `zero_traffic_neighbors` when the peer
            sends no LLDP, for example IXIA.
        aggregate_by_port: Compare traffic per physical port instead of per
            nexthop, with each port's expected share summed from the FIB
            weights. Needed when several nexthops share a port, for example
            IXIA peers on one link.
        jq_var_key: Optional `jq_vars` key filled at runtime (e.g. by
            `UcmpZeroBestpathDcCustomStep`). When set, `expected_fib_weights`,
            `zero_traffic_neighbors` and `zero_traffic_interfaces` are read
            from ``jq_vars[jq_var_key]`` and the static values are ignored.

    Returns:
        A `PointInTimeHealthCheck` with `name=UCMP_TRAFFIC_DISTRIBUTION_CHECK`.
    """
    if jq_var_key:
        expected_fib_weights = {}
        zero_traffic_neighbors = zero_traffic_interfaces = None
    check_params: t.Dict[str, t.Any] = {
        "target_prefix": target_prefix,
        "expected_fib_weights": expected_fib_weights,
        "tolerance_percent": tolerance_percent,
    }
    if expected_traffic_distribution is not None:
        check_params["expected_traffic_distribution"] = expected_traffic_distribution
    if min_traffic_bps is not None:
        check_params["min_traffic_bps"] = min_traffic_bps
    if min_ods_query_duration is not None:
        check_params["min_ods_query_duration"] = min_ods_query_duration
    if sleep_timer is not None:
        check_params["sleep_timer"] = sleep_timer
    if zero_traffic_neighbors:
        check_params["zero_traffic_neighbors"] = zero_traffic_neighbors
    if zero_traffic_interfaces:
        check_params["zero_traffic_interfaces"] = zero_traffic_interfaces
    if zero_traffic_neighbors or zero_traffic_interfaces or jq_var_key:
        check_params["max_zero_traffic_percent"] = max_zero_traffic_percent
    if aggregate_by_port:
        check_params["aggregate_by_port"] = True
    jq_params = None
    if jq_var_key:
        jq_params = {
            field: f".{jq_var_key}.{field}"
            for field in (
                "expected_fib_weights",
                "zero_traffic_neighbors",
                "zero_traffic_interfaces",
            )
        }
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.UCMP_TRAFFIC_DISTRIBUTION_CHECK,
        check_scope=hc_types.Scope.DEFAULT,
        check_params=Params(json_params=json.dumps(check_params), jq_params=jq_params),
    )


def create_traffic_item_packet_loss_check(
    traffic_item_names: t.List[str],
    max_packet_loss_percent: float = 0.0,
) -> PointInTimeHealthCheck:
    """IXIA_PACKET_LOSS_CHECK — single-named-list variant for VIP/non-VIP streams.

    Distinct from `create_ixia_packet_loss_check` (caller-supplied thresholds list)
    and `create_ixia_packet_loss_check_traffic_split` (split expect/no-loss bundle).
    """
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.IXIA_PACKET_LOSS_CHECK,
        input_json=thrift_to_json(
            hc_types.IxiaPacketLossHealthCheckIn(
                thresholds=[
                    hc_types.PacketLossThreshold(
                        names=traffic_item_names,
                        str_value=str(max_packet_loss_percent),
                        metric=hc_types.PacketLossMetric.PERCENTAGE,
                    )
                ],
            )
        ),
    )


def create_packetloss_health_check() -> PointInTimeHealthCheck:
    """Create the bare IXIA_PACKET_LOSS_CHECK variant (no params, no input_json).

    The check evaluates against framework-discovered IXIA traffic items and
    applies its built-in default thresholds. Prefer
    `create_traffic_item_packet_loss_check`,
    `create_ixia_packet_loss_check_traffic_split`, or
    `create_ixia_packet_loss_check` when explicit threshold control is
    required (most modern test configs do).

    Returns:
        A bare `PointInTimeHealthCheck` with `name=IXIA_PACKET_LOSS_CHECK`.
    """
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.IXIA_PACKET_LOSS_CHECK,
    )


def create_system_health_check() -> t.List[PointInTimeHealthCheck]:
    """Bundle of system-wide checks. Currently: UNCLEAN_EXIT_CHECK with `test_case_start_time`."""
    return [
        PointInTimeHealthCheck(
            name=hc_types.CheckName.UNCLEAN_EXIT_CHECK,
            check_params=Params(jq_params={"start_time": ".test_case_start_time"}),
        ),
    ]


def create_fpf_stale_prefix_check(
    subnet_prefix: str = "5000:dd::/32",
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """FPF_STALE_PREFIX_CHECK — verify no stale test prefixes in BGP RIB."""
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FPF_STALE_PREFIX_CHECK,
        check_params=Params(json_params=json.dumps({"subnet_prefix": subnet_prefix})),
        check_id=check_id,
    )


def create_fpf_hrt_fsdb_session_check(
    hosts: t.Optional[t.List[str]] = None,
    expected_session_count: t.Optional[int] = None,
    device_ids: t.Optional[t.List[int]] = None,
    planes_per_device: t.Optional[int] = None,
    impacted_lanes_by_host_gpu: t.Optional[
        t.Dict[str, t.Dict[int, t.List[int]]]
    ] = None,
    impacted_tuples_by_host_device: t.Optional[
        t.Dict[str, t.Dict[str, t.List[int]]]
    ] = None,
    only_hosts: t.Optional[t.List[str]] = None,
    reconcile_device_id: t.Optional[int] = None,
    planes_per_gpu: t.Optional[int] = None,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """FPF_HRT_FSDB_SESSION_CHECK — verify HRT FSDB sessions are CONNECTED.

    Two signals (per host): (1) overall CONNECTED count == expected minus the
    impacted (gpu, lane) links; (2) per-device reconciliation on
    ``reconcile_device_id`` — impacted lanes DOWN, the rest CONNECTED.

    ``impacted_lanes_by_host_gpu`` maps host -> {gpu_id -> [lanes]}. Omit it (or
    pass empty) for the stable-state / enable / undrain / link-drain contract
    where every session must be CONNECTED.
    """
    params: t.Dict[str, t.Any] = {"hosts": hosts or []}
    if expected_session_count is not None:
        params["expected_session_count"] = expected_session_count
    if device_ids is not None:
        params["device_ids"] = device_ids
    if planes_per_device is not None:
        params["planes_per_device"] = planes_per_device
    if impacted_lanes_by_host_gpu is not None:
        params["impacted_lanes_by_host_gpu"] = impacted_lanes_by_host_gpu
    if impacted_tuples_by_host_device is not None:
        params["impacted_tuples_by_host_device"] = impacted_tuples_by_host_device
    if only_hosts:
        params["only_hosts"] = only_hosts
    if reconcile_device_id is not None:
        params["reconcile_device_id"] = reconcile_device_id
    if planes_per_gpu is not None:
        params["planes_per_gpu"] = planes_per_gpu
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FPF_HRT_FSDB_SESSION_CHECK,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id,
    )


def create_fpf_fsdb_ribmap_convergence_check(
    lane_map: t.Optional[t.Dict[str, str]] = None,
    expected_matched: int = 20000,
    trigger_delay_sec: int = 120,
    use_live_collectors: bool = False,
    settle_sec: t.Optional[float] = None,
    window_start: t.Optional[float] = None,
    window_end: t.Optional[float] = None,
    signal1_e2e_max_sec: t.Optional[float] = None,
    signal2_local_max_sec: t.Optional[float] = None,
    signal3_stability_duration_sec: t.Optional[float] = None,
    mode: t.Optional[str] = None,
    reconverge_sla_sec: t.Optional[float] = None,
    use_restart_time: bool = False,
    use_mutation_time: bool = False,
    require_final_exact: bool = False,
    stability_mode: str = "strict",
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """FPF_FSDB_RIBMAP_CONVERGENCE_CHECK — FSDB ribMap convergence per lane.

    mode="restart": tolerate null/unresponsive polls during an FSDB restart and
    assert each device's ribMap returns to expected_matched within
    ``reconverge_sla_sec`` of the recorded restart moment. Set
    ``use_restart_time=True`` when the test also needs to retain an earlier
    disruption timestamp for another observation window.

    ``stability_mode`` selects the Signal-3 (post-convergence stability) blip
    contract: "strict" (default, every sample held at expected — byte-identical
    to the legacy behaviour), "last_sample" (MODE A — only the last sample must
    equal expected, mid-window drops ignored), or "skip_null_strict" (MODE B —
    tolerate null/missing samples but every non-null sample, and the last, must
    equal expected).
    """
    params: t.Dict[str, t.Any] = {
        "lane_map": lane_map or {},
        "expected_matched": expected_matched,
        "trigger_delay_sec": trigger_delay_sec,
        "use_live_collectors": use_live_collectors,
    }
    if settle_sec is not None:
        params["settle_sec"] = settle_sec
    if window_start is not None:
        params["window_start"] = window_start
    if window_end is not None:
        params["window_end"] = window_end
    if signal1_e2e_max_sec is not None:
        params["signal1_e2e_max_sec"] = signal1_e2e_max_sec
    if signal2_local_max_sec is not None:
        params["signal2_local_max_sec"] = signal2_local_max_sec
    if signal3_stability_duration_sec is not None:
        params["signal3_stability_duration_sec"] = signal3_stability_duration_sec
    if mode is not None:
        params["mode"] = mode
    if reconverge_sla_sec is not None:
        params["reconverge_sla_sec"] = reconverge_sla_sec
    if use_restart_time:
        params["use_restart_time"] = True
    if use_mutation_time:
        params["use_mutation_time"] = True
    if require_final_exact:
        params["require_final_exact"] = True
    if stability_mode != "strict":
        params["stability_mode"] = stability_mode
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FPF_FSDB_RIBMAP_CONVERGENCE_CHECK,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id,
    )


def create_fpf_bgp_rib_convergence_check(
    lane_map: t.Optional[t.Dict[str, str]] = None,
    expected_matched: int = 20000,
    trigger_delay_sec: int = 120,
    use_live_collectors: bool = False,
    settle_sec: t.Optional[float] = None,
    window_start: t.Optional[float] = None,
    window_end: t.Optional[float] = None,
    signal1_e2e_max_sec: t.Optional[float] = None,
    signal2_local_max_sec: t.Optional[float] = None,
    signal3_stability_duration_sec: t.Optional[float] = None,
    mode: t.Optional[str] = None,
    reconverge_sla_sec: t.Optional[float] = None,
    use_mutation_time: bool = False,
    require_final_exact: bool = False,
    stability_mode: str = "strict",
    informational: bool = False,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """FPF_BGP_RIB_CONVERGENCE_CHECK — BGP RIB convergence per lane.

    mode="restart": tolerate null/unresponsive polls during a bgpd (or
    wedge_agent warmboot) restart and assert each device's BGP RIB returns to
    expected_matched within ``reconverge_sla_sec`` of the recorded restart moment.

    ``stability_mode`` selects the Signal-3 (post-convergence stability) blip
    contract: "strict" (default, byte-identical to legacy), "last_sample"
    (MODE A — only the last sample must equal expected), or "skip_null_strict"
    (MODE B — tolerate null samples; every non-null sample, and the last, must
    equal expected).

    ``informational`` preserves the complete collector evaluation and artifact,
    but reports a failed evaluation as non-gating. Use only for a deliberate
    disruption window; recovered/stable-state checks must remain strict.
    """
    params: t.Dict[str, t.Any] = {
        "lane_map": lane_map or {},
        "expected_matched": expected_matched,
        "trigger_delay_sec": trigger_delay_sec,
        "use_live_collectors": use_live_collectors,
    }
    if settle_sec is not None:
        params["settle_sec"] = settle_sec
    if window_start is not None:
        params["window_start"] = window_start
    if window_end is not None:
        params["window_end"] = window_end
    if signal1_e2e_max_sec is not None:
        params["signal1_e2e_max_sec"] = signal1_e2e_max_sec
    if signal2_local_max_sec is not None:
        params["signal2_local_max_sec"] = signal2_local_max_sec
    if signal3_stability_duration_sec is not None:
        params["signal3_stability_duration_sec"] = signal3_stability_duration_sec
    if mode is not None:
        params["mode"] = mode
    if reconverge_sla_sec is not None:
        params["reconverge_sla_sec"] = reconverge_sla_sec
    if use_mutation_time:
        params["use_mutation_time"] = True
    if require_final_exact:
        params["require_final_exact"] = True
    if stability_mode != "strict":
        params["stability_mode"] = stability_mode
    if informational:
        params["informational"] = True
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FPF_BGP_RIB_CONVERGENCE_CHECK,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id,
    )


def create_fpf_hrt_bulk_convergence_check(
    lanes: t.Optional[t.List[int]] = None,
    device_ids: t.Optional[t.List[int]] = None,
    expected_per_lane: t.Optional[t.Dict[str, int]] = None,
    trigger_delay_sec: int = 120,
    use_live_collectors: bool = False,
    impacted_lanes: t.Optional[t.List[int]] = None,
    impacted_tuple_lanes_by_host_device: t.Optional[
        t.Dict[str, t.Dict[str, t.List[int]]]
    ] = None,
    withdrawn_max_count: t.Optional[int] = None,
    lane_labels: t.Optional[t.Dict[str, str]] = None,
    only_hosts: t.Optional[t.List[str]] = None,
    settle_sec: t.Optional[float] = None,
    window_start: t.Optional[float] = None,
    window_end: t.Optional[float] = None,
    signal1_e2e_max_sec: t.Optional[float] = None,
    signal2_local_max_sec: t.Optional[float] = None,
    signal3_stability_duration_sec: t.Optional[float] = None,
    stability_mode: str = "strict",
    restart_tolerant_hosts: t.Optional[t.List[str]] = None,
    use_mutation_time: bool = False,
    require_final_exact: bool = False,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """FPF_HRT_BULK_CONVERGENCE_CHECK — HRT bulk convergence per lane.

    ``impacted_lanes`` flips those lanes to the withdrawn contract (their last
    in-window sample must be <= ``withdrawn_max_count``, default 0) for
    link-event tests; the remaining ``lanes`` keep the full 3-signal
    convergence evaluation. ``lane_labels`` maps each lane (str key) to a human
    mapping note (e.g. "→ beth0 on rtptest1544") surfaced in check messages.
    ``only_hosts`` restricts evaluation to those GPU host(s) — for a link event
    only the impacted host's lane withdraws, so the unimpacted remote host must
    be excluded or it is a false FAIL.
    ``device_ids`` expands each lane assertion across independent HRT devices.
    ``impacted_tuple_lanes_by_host_device`` scopes withdrawal to exact
    host/device/local-plane tuples on multi-device hosts.

    ``stability_mode`` selects the Signal-3 (post-convergence stability) blip
    contract for the unimpacted injected lanes: "strict" (default, byte-identical
    to legacy), "last_sample" (MODE A — only the last sample must equal expected),
    or "skip_null_strict" (MODE B — tolerate null samples; every non-null sample,
    and the last, must equal expected).
    ``restart_tolerant_hosts`` applies null/error tolerance only to hosts whose
    HRT process is intentionally restarted; all valid counts and all other hosts
    remain strict, and a post-outage recovery sample is required.
    """
    params: t.Dict[str, t.Any] = {
        "lanes": lanes or [],
        "expected_per_lane": expected_per_lane or {},
        "trigger_delay_sec": trigger_delay_sec,
        "use_live_collectors": use_live_collectors,
    }
    if impacted_lanes is not None:
        params["impacted_lanes"] = impacted_lanes
    if impacted_tuple_lanes_by_host_device:
        params["impacted_tuple_lanes_by_host_device"] = (
            impacted_tuple_lanes_by_host_device
        )
    if device_ids and device_ids != [0]:
        params["device_ids"] = device_ids
    if lane_labels:
        params["lane_labels"] = lane_labels
    if only_hosts:
        params["only_hosts"] = only_hosts
    if settle_sec is not None:
        params["settle_sec"] = settle_sec
    if withdrawn_max_count is not None:
        params["withdrawn_max_count"] = withdrawn_max_count
    if window_start is not None:
        params["window_start"] = window_start
    if window_end is not None:
        params["window_end"] = window_end
    if signal1_e2e_max_sec is not None:
        params["signal1_e2e_max_sec"] = signal1_e2e_max_sec
    if signal2_local_max_sec is not None:
        params["signal2_local_max_sec"] = signal2_local_max_sec
    if signal3_stability_duration_sec is not None:
        params["signal3_stability_duration_sec"] = signal3_stability_duration_sec
    if stability_mode != "strict":
        params["stability_mode"] = stability_mode
    if restart_tolerant_hosts:
        params["restart_tolerant_hosts"] = restart_tolerant_hosts
    if use_mutation_time:
        params["use_mutation_time"] = True
    if require_final_exact:
        params["require_final_exact"] = True
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FPF_HRT_BULK_CONVERGENCE_CHECK,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id,
    )


def create_fpf_hrt_remote_failure_convergence_check(
    lanes: t.Optional[t.List[int]] = None,
    device_ids: t.Optional[t.List[int]] = None,
    expected_per_lane: t.Optional[t.Dict[str, int]] = None,
    direction: str = "drain",
    max_convergence_sec: int = 120,
    recovery_stability_sec: t.Optional[float] = None,
    poll_grace_sec: t.Optional[float] = None,
    poll_interval_sec: t.Optional[float] = None,
    poll_duration_budget_sec: t.Optional[float] = None,
    trigger_delay_sec: int = 120,
    use_live_collectors: bool = False,
    lane_labels: t.Optional[t.Dict[str, str]] = None,
    only_hosts: t.Optional[t.List[str]] = None,
    window_start: t.Optional[float] = None,
    window_end: t.Optional[float] = None,
    collector_name: t.Optional[str] = None,
    tuple_lanes_by_host_device: t.Optional[
        t.Dict[str, t.Dict[str, t.List[int]]]
    ] = None,
    excluded_tuple_lanes_by_host_device: t.Optional[
        t.Dict[str, t.Dict[str, t.List[int]]]
    ] = None,
    restart_tolerant_hosts: t.Optional[t.List[str]] = None,
    use_mutation_time: bool = False,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """FPF_HRT_REMOTE_FAILURE_CONVERGENCE_CHECK — HRT negative-route convergence per lane.

    ``lane_labels`` maps each lane (str key) to a human mapping note (e.g.
    "→ beth0 on rtptest1544") surfaced in check messages for debuggability.
    ``only_hosts`` restricts evaluation to those GPU host(s) — for a link event
    only the impacted host's lane changes, so the unimpacted remote host must be
    excluded or it is a false FAIL.
    ``collector_name`` selects which registered HRT remote-failure collector to
    read (default "hrt_remote_failure"). For the 8-STSW split-per-VF injection,
    pass the per-group collector ("hrt_remote_failure_vf1" / "_vf2") so the stable
    assertion evaluates only that group's prefixes. ``expected_per_lane`` may be
    set for transition checks; healthy per-VF stable checks default to zero.
    Tuple include/exclude maps preserve exact host/device/local-plane scope for
    multi-device link events.
    ``restart_tolerant_hosts`` applies null/error tolerance only to intentionally
    restarted HRT hosts; every valid count, final state, and unaffected host
    remains strict, and a post-outage recovery sample is required.
    For scale recovery, an explicit ``poll_grace_sec`` takes precedence. Live
    evaluation otherwise derives grace from the collector's declared cadence;
    offline evaluation requires ``poll_interval_sec`` (it never infers cadence
    from observed gaps). ``poll_duration_budget_sec`` extends only the evidence
    horizon for a bounded in-flight RPC; it does not relax recovery or stability.
    """
    params: t.Dict[str, t.Any] = {
        "lanes": lanes or [0, 1, 2, 3],
        "expected_per_lane": expected_per_lane or {},
        "direction": direction,
        "max_convergence_sec": max_convergence_sec,
        "trigger_delay_sec": trigger_delay_sec,
        "use_live_collectors": use_live_collectors,
    }
    if recovery_stability_sec is not None:
        params["recovery_stability_sec"] = recovery_stability_sec
    if poll_grace_sec is not None:
        params["poll_grace_sec"] = poll_grace_sec
    if poll_interval_sec is not None:
        params["poll_interval_sec"] = poll_interval_sec
    if poll_duration_budget_sec is not None:
        params["poll_duration_budget_sec"] = poll_duration_budget_sec
    if collector_name:
        params["collector_name"] = collector_name
    if tuple_lanes_by_host_device:
        params["tuple_lanes_by_host_device"] = tuple_lanes_by_host_device
    if excluded_tuple_lanes_by_host_device:
        params["excluded_tuple_lanes_by_host_device"] = (
            excluded_tuple_lanes_by_host_device
        )
    if device_ids and device_ids != [0]:
        params["device_ids"] = device_ids
    if lane_labels:
        params["lane_labels"] = lane_labels
    if only_hosts:
        params["only_hosts"] = only_hosts
    if window_start is not None:
        params["window_start"] = window_start
    if window_end is not None:
        params["window_end"] = window_end
    if restart_tolerant_hosts:
        params["restart_tolerant_hosts"] = restart_tolerant_hosts
    if use_mutation_time:
        params["use_mutation_time"] = True
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FPF_HRT_REMOTE_FAILURE_CONVERGENCE_CHECK,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id,
    )


def create_fpf_prod_hrt_prefix_stability_check(
    expected_reachable: t.Optional[t.List[int]] = None,
    expected_drained: t.Optional[t.List[int]] = None,
    expected_unreachable: t.Optional[t.List[int]] = None,
    expected_plane_up: t.Optional[t.List[int]] = None,
    prefixes: t.Optional[t.List[str]] = None,
    prefixes_by_host: t.Optional[t.Dict[str, t.List[str]]] = None,
    mode: t.Optional[str] = None,
    impacted_planes_by_host: t.Optional[t.Dict[str, t.List[int]]] = None,
    max_transition_sec: t.Optional[float] = None,
    local_prefixes: t.Optional[t.List[str]] = None,
    affected_prefixes_by_host: t.Optional[t.Dict[str, t.List[str]]] = None,
    max_drain_sec: t.Optional[float] = None,
    disruption_ts: t.Optional[float] = None,
    lookback_sec: int = 900,
    use_test_case_start_time: bool = True,
    settle_sec: t.Optional[float] = None,
    window_start: t.Optional[float] = None,
    window_end: t.Optional[float] = None,
    stability_mode: str = "strict",
    recovery_last_n: t.Optional[int] = None,
    max_recovery_sec: t.Optional[float] = None,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """FPF_PROD_HRT_PREFIX_STABILITY_CHECK — production HRT prefix reachability.

    Postcheck over the prod_hrt_prefix collector. For every data point between
    the test-case start and end time, asserts each monitored prefix is strictly
    compliant (Signal 1) and that no data point is null/timed-out (Signal 2).

    Expected plane sets default to the validated MWG2 FPF lab steady state
    (reachable [0,1,2,3], drained [], unreachable [4,5,6,7], plane_up [0..7])
    and are overridable for a different topology. Only the params that are
    explicitly provided are emitted; the rest fall back to the health check's
    own defaults.

    ``settle_sec`` skips the first N seconds of the window before evaluating
    stability — use it on the RESTORE/recovery phase so the per-prefix baseline
    is taken after the link recovers (plane comes back), instead of capturing the
    still-degraded state at window start and flagging the recovery as a
    regression. Ignored in transition mode.

    ``mode="restart_recovery"`` uses the last complete pre-restart sample as
    each prefix's baseline, tolerates empty/incomplete outage rows, and requires
    full recovery within ``max_recovery_sec`` of the first complete sample after
    restart completion or the final observed outage row. The final complete
    sample must remain at baseline.

    ``prefixes_by_host`` scopes each host to its configured prefix set and makes
    every listed host required. ``affected_prefixes_by_host`` identifies which
    of those routes must transition in local_drain/local_undrain mode; legacy
    callers may continue using the global ``prefixes``/``local_prefixes`` lists.
    """
    params: t.Dict[str, t.Any] = {"lookback_sec": lookback_sec}
    if not use_test_case_start_time:
        params["use_test_case_start_time"] = False
    if mode is not None:
        params["mode"] = mode
    if settle_sec is not None:
        params["settle_sec"] = settle_sec
    if impacted_planes_by_host is not None:
        params["impacted_planes_by_host"] = impacted_planes_by_host
    if max_transition_sec is not None:
        params["max_transition_sec"] = max_transition_sec
    if local_prefixes is not None:
        params["local_prefixes"] = local_prefixes
    if affected_prefixes_by_host is not None:
        params["affected_prefixes_by_host"] = affected_prefixes_by_host
    if max_drain_sec is not None:
        params["max_drain_sec"] = max_drain_sec
    if disruption_ts is not None:
        params["disruption_ts"] = disruption_ts
    if expected_reachable is not None:
        params["expected_reachable"] = expected_reachable
    if expected_drained is not None:
        params["expected_drained"] = expected_drained
    if expected_unreachable is not None:
        params["expected_unreachable"] = expected_unreachable
    if expected_plane_up is not None:
        params["expected_plane_up"] = expected_plane_up
    if prefixes is not None:
        params["prefixes"] = prefixes
    if prefixes_by_host is not None:
        params["prefixes_by_host"] = prefixes_by_host
    if window_start is not None:
        params["window_start"] = window_start
    if window_end is not None:
        params["window_end"] = window_end
    if stability_mode != "strict":
        params["stability_mode"] = stability_mode
    if recovery_last_n is not None:
        params["recovery_last_n"] = recovery_last_n
    if max_recovery_sec is not None:
        params["max_recovery_sec"] = max_recovery_sec
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FPF_PROD_HRT_PREFIX_STABILITY_CHECK,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id,
    )


def create_fpf_hrt_plane_status_check(
    mode: str = "all_up",
    device_ids: t.Optional[t.List[int]] = None,
    impacted_planes: t.Optional[t.List[int]] = None,
    impacted_tuples_by_host_device: t.Optional[
        t.Dict[str, t.Dict[str, t.List[int]]]
    ] = None,
    expected_planes: t.Optional[t.List[int]] = None,
    lookback_sec: int = 900,
    settle_sec: t.Optional[float] = None,
    stability_mode: str = "strict",
    window_start: t.Optional[float] = None,
    window_end: t.Optional[float] = None,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """FPF_HRT_PLANE_STATUS_CHECK — per-device HRT plane state (hrtctl show plane-status).

    Postcheck over the hrt_plane_status collector.

    mode="all_up" (default): every plane must be UP across the window. Use for
    non-drained scenarios (baseline/precheck, interface enable, link/device
    undrain). ``settle_sec`` advances the window start past a restore-phase
    recovery transient.

    mode="drain": the ``impacted_planes`` must be DRAINED by window end while
    every other plane stays UP. Use for link drain / device drain. The window
    auto-anchors at the recorded disruption time; SKIPs if the disruption was
    verified ineffective.

    ``stability_mode`` selects the all_up blip contract: "strict" (default,
    unchanged), "last_sample" (MODE A — disruptive coldboot/kill/reboot: only the
    last sample must be UP; a mid-window transient that recovers is tolerated), or
    "skip_null_strict" (MODE B — graceful: every non-null sample UP, nulls
    tolerated). Ignored by mode="drain".
    """
    params: t.Dict[str, t.Any] = {"mode": mode, "lookback_sec": lookback_sec}
    if device_ids is not None and device_ids != [0]:
        params["device_ids"] = device_ids
    if impacted_planes is not None:
        params["impacted_planes"] = impacted_planes
    if impacted_tuples_by_host_device is not None:
        params["impacted_tuples_by_host_device"] = impacted_tuples_by_host_device
    if expected_planes is not None:
        params["expected_planes"] = expected_planes
    if settle_sec is not None:
        params["settle_sec"] = settle_sec
    if stability_mode != "strict":
        params["stability_mode"] = stability_mode
    if window_start is not None:
        params["window_start"] = window_start
    if window_end is not None:
        params["window_end"] = window_end
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FPF_HRT_PLANE_STATUS_CHECK,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id,
    )


def create_fpf_gar_vf_capacity_check(
    *,
    pairs: t.Optional[t.List[t.Dict[str, t.Any]]] = None,
    prefixes: t.Optional[t.List[str]] = None,
    timeout_sec: float = 120,
    poll_interval_sec: float = 5,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """Validate production VF prefixes and GAR capacity on both rack sides."""
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FPF_GAR_VF_CAPACITY_CHECK,
        check_params=Params(
            json_params=json.dumps(
                {
                    "pairs": pairs or [],
                    "prefixes": prefixes or [],
                    "timeout_sec": timeout_sec,
                    "poll_interval_sec": poll_interval_sec,
                }
            )
        ),
        check_id=check_id,
    )


def create_fpf_gar_scale_capacity_check(
    *,
    pairs: t.Optional[t.List[t.Dict[str, t.Any]]] = None,
    prefix_base: str = "",
    prefix_count: int = 0,
    increment_step: str = "0:0:1::",
    timeout_sec: float = 120,
    poll_interval_sec: float = 5,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """Validate every injected scale prefix and GAR capacity on both rack sides."""
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FPF_GAR_SCALE_CAPACITY_CHECK,
        check_params=Params(
            json_params=json.dumps(
                {
                    "pairs": pairs or [],
                    "prefix_base": prefix_base,
                    "prefix_count": prefix_count,
                    "increment_step": increment_step,
                    "timeout_sec": timeout_sec,
                    "poll_interval_sec": poll_interval_sec,
                }
            )
        ),
        check_id=check_id,
    )


def create_fpf_hrt_session_stat_check(
    mode: str = "disruption",
    expected_connected: int = 32,
    expected_connected_during: int = 28,
    impacted_lanes: t.Optional[t.List[int]] = None,
    impacted_tuples_by_host_device: t.Optional[
        t.Dict[str, t.Dict[str, t.List[int]]]
    ] = None,
    only_hosts: t.Optional[t.List[str]] = None,
    recovery_min_sec: float = 60.0,
    lookback_sec: int = 900,
    window_start: t.Optional[float] = None,
    window_end: t.Optional[float] = None,
    window_from_disruption_time: bool = False,
    window_duration_sec: t.Optional[float] = None,
    window_offset_sec: t.Optional[float] = None,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """FPF_HRT_SESSION_STAT_CHECK — HRT CONNECTED FSDB-session census statistics.

    Postcheck over the ``hrt_fsdb_session`` collector (per-host CONNECTED census,
    polled every 3s with a per-lane breakdown).

    mode="disruption" (default): two signals over the test window. Signal 1 — the
    CONNECTED count drops to ``expected_connected_during`` (e.g. 28 when lane 0 of
    all 4 GPUs is impacted: 32 - 4) and the ``impacted_lanes`` show churn.
    Signal 2 — after the disruption stops the count recovers to
    ``expected_connected`` (32) and holds for >= ``recovery_min_sec``. SKIPs if
    the disruption was verified ineffective.

    mode="stable": the CONNECTED count stays at ``expected_connected`` across the
    whole window with no churn.

    ``only_hosts`` scopes a disruption contract to the affected host while the
    shared collector can still retain unaffected hosts for subsequent recovery
    gates and stable checks. ``None`` preserves host auto-discovery; an explicit
    nonempty scope fails closed if any requested host has no in-window samples.
    """
    params: t.Dict[str, t.Any] = {
        "mode": mode,
        "expected_connected": expected_connected,
        "expected_connected_during": expected_connected_during,
        "recovery_min_sec": recovery_min_sec,
        "lookback_sec": lookback_sec,
    }
    if impacted_lanes is not None:
        params["impacted_lanes"] = impacted_lanes
    if impacted_tuples_by_host_device is not None:
        params["impacted_tuples_by_host_device"] = impacted_tuples_by_host_device
    if only_hosts:
        params["only_hosts"] = only_hosts
    if window_start is not None:
        params["window_start"] = window_start
    if window_end is not None:
        params["window_end"] = window_end
    if window_from_disruption_time:
        params["window_from_disruption_time"] = True
    if window_duration_sec is not None:
        params["window_duration_sec"] = window_duration_sec
    if window_offset_sec is not None:
        params["window_offset_sec"] = window_offset_sec
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FPF_HRT_SESSION_STAT_CHECK,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id,
    )


def create_fpf_hrt_system_memory_check(
    hosts: t.Optional[t.List[str]] = None,
    entity_desc: t.Optional[str] = None,
    key_desc: t.Optional[str] = None,
    threshold_gib: float = 8.0,
    threshold_bytes: t.Optional[int] = None,
    transform_desc: t.Optional[str] = None,
    lookback_sec: int = 900,
    use_test_case_start_time: bool = True,
    window_start: t.Optional[float] = None,
    window_end: t.Optional[float] = None,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """FPF_HRT_SYSTEM_MEMORY_CHECK — HRT service system memory on RTP hosts.

    Postcheck: queries ODS for
    cgroup.slice.system.metalos.wds.hostreachtracker.memory.current
    (transform max()) across ``hosts`` for the test window and FAILs if any
    host's max exceeds ``threshold_gib`` (default 8 GiB). Each host is judged
    independently. Only explicitly provided params are emitted; the rest fall
    back to the health check's own defaults.
    """
    params: t.Dict[str, t.Any] = {
        "threshold_gib": threshold_gib,
        "lookback_sec": lookback_sec,
    }
    if not use_test_case_start_time:
        params["use_test_case_start_time"] = False
    if hosts is not None:
        params["hosts"] = hosts
    if entity_desc is not None:
        params["entity_desc"] = entity_desc
    if key_desc is not None:
        params["key_desc"] = key_desc
    if threshold_bytes is not None:
        params["threshold_bytes"] = threshold_bytes
    if transform_desc is not None:
        params["transform_desc"] = transform_desc
    if window_start is not None:
        params["window_start"] = window_start
    if window_end is not None:
        params["window_end"] = window_end
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FPF_HRT_SYSTEM_MEMORY_CHECK,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id,
    )


def create_fpf_hrt_driver_disconnect_check(
    hosts: t.Optional[t.List[str]] = None,
    entity_desc: t.Optional[str] = None,
    key_desc: t.Optional[str] = None,
    transform_desc: t.Optional[str] = None,
    expected_value: t.Optional[float] = None,
    lookback_sec: int = 900,
    use_test_case_start_time: bool = True,
    window_start: t.Optional[float] = None,
    window_end: t.Optional[float] = None,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """FPF_HRT_DRIVER_DISCONNECT_CHECK — HRT driver stays connected on RTP hosts.

    Postcheck: queries ODS for ``hrt.driver.created`` (transform min()) across
    ``hosts`` for the test window and FAILs if any host's gauge ever drops below
    ``expected_value`` (default 1.0), i.e. the HRT driver disconnected at least
    once. Each host is judged independently and every disconnect timestamp is
    surfaced. Only explicitly provided params are emitted; the rest fall back to
    the health check's own defaults.
    """
    params: t.Dict[str, t.Any] = {
        "lookback_sec": lookback_sec,
    }
    if not use_test_case_start_time:
        params["use_test_case_start_time"] = False
    if hosts is not None:
        params["hosts"] = hosts
    if entity_desc is not None:
        params["entity_desc"] = entity_desc
    if key_desc is not None:
        params["key_desc"] = key_desc
    if transform_desc is not None:
        params["transform_desc"] = transform_desc
    if expected_value is not None:
        params["expected_value"] = expected_value
    if window_start is not None:
        params["window_start"] = window_start
    if window_end is not None:
        params["window_end"] = window_end
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FPF_HRT_DRIVER_DISCONNECT_CHECK,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id,
    )


def create_fpf_host_spray_check(
    hosts: t.Optional[t.List[str]] = None,
    entity_desc: t.Optional[str] = None,
    key_desc: t.Optional[str] = None,
    transform_desc: t.Optional[str] = None,
    min_egress_gbps: t.Optional[float] = None,
    max_spread_gbps: t.Optional[float] = None,
    impacted_lanes_by_host: t.Optional[t.Dict[str, t.List[str]]] = None,
    impacted_max_gbps: t.Optional[float] = None,
    excluded_lanes_by_host: t.Optional[t.Dict[str, t.List[str]]] = None,
    all_samples: bool = False,
    lookback_sec: int = 900,
    window_start: t.Optional[float] = None,
    window_end: t.Optional[float] = None,
    label: t.Optional[str] = None,
    window_from_disruption_time: bool = False,
    window_duration_sec: t.Optional[float] = None,
    window_offset_sec: t.Optional[float] = None,
    check_id: t.Optional[str] = None,
) -> PointInTimeHealthCheck:
    """FPF_HOST_SPRAY_CHECK — per-lane RDMA egress floor + spray fairness.

    Postcheck: queries ODS per-lane NIC tx rate
    (regex(system.beth[0123].tx-bytes-phy.rate), transform formula->Gbps,avg)
    across ``hosts`` for the test window, builds a host -> {lane -> avg Gbps}
    map, and asserts two signals:
      Signal 1: every lane exceeds ``min_egress_gbps`` (default from
        fpf_thresholds.ACTIVE: 75 Gbps temporary / 90 Gbps expected).
      Signal 2: per-host lane spread (max-min) stays within ``max_spread_gbps``
        (default 2 Gbps) — the spraying-fairness bound.
    Only explicitly provided params are emitted; the rest fall back to the
    health check's own defaults (which read fpf_thresholds.ACTIVE).

    Args:
        all_samples: When False (default) the check evaluates only each lane's
            LATEST sample in the window (transform ``...,latest`` — a single
            point-in-time snapshot of egress fairness). When True the
            ``latest`` reducer is dropped from the transform so EVERY sample
            across the window is returned for ALL beth lanes (beth0-3) of every
            host, and the check asserts the per-lane floor (Signal 1) + spread
            (Signal 2) hold on EACH sample independently — failing if ANY single
            sample on ANY lane/host dips below the floor or breaks the spread.
            Use for sustained-fairness validation over a longevity window.
    """
    params: t.Dict[str, t.Any] = {
        "lookback_sec": lookback_sec,
    }
    if all_samples:
        params["all_samples"] = True
    if window_from_disruption_time:
        params["window_from_disruption_time"] = True
    # Emit each optional param only when explicitly provided (not None).
    optional_params: t.Dict[str, t.Any] = {
        "hosts": hosts,
        "entity_desc": entity_desc,
        "key_desc": key_desc,
        "transform_desc": transform_desc,
        "min_egress_gbps": min_egress_gbps,
        "max_spread_gbps": max_spread_gbps,
        "impacted_lanes_by_host": impacted_lanes_by_host,
        "impacted_max_gbps": impacted_max_gbps,
        "excluded_lanes_by_host": excluded_lanes_by_host,
        "window_start": window_start,
        "window_end": window_end,
        "label": label,
        "window_duration_sec": window_duration_sec,
        "window_offset_sec": window_offset_sec,
    }
    params.update({k: v for k, v in optional_params.items() if v is not None})
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.FPF_HOST_SPRAY_CHECK,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id,
    )


def create_fpf_ods_counter_check(
    entity_desc: str,
    key_desc: str,
    validation_expr: str = "<= 10000",
    reduce_desc: str = "",
    transform_desc: str = "table(daily)",
    counter_name: str = "ODS counter",
    shorten_pass_url: bool = False,
    aggregate: t.Optional[str] = None,
    require: str = "all",
    informational: bool = False,
    baseline_excess_max: t.Optional[float] = None,
    transient_excess_informational: bool = False,
    baseline_lookback_sec: int = 420,
    min_baseline_buckets: int = 5,
    final_bucket_count: int = 2,
    check_id: t.Optional[str] = None,
    use_test_case_start_time: bool = True,
    min_ods_query_duration: int = 0,
) -> PointInTimeHealthCheck:
    """FPF ODS counter check — validates ODS counters across custom device list.

    Queries ODS for the specified key across all entities in entity_desc,
    applies reduce + transform, then validates each entity's result against
    the threshold. Uses test_case_start_time from the collector registry
    as the query window start.

    ``aggregate="max"`` + ``require`` change the semantics from "every sample on
    every entity must satisfy ``validation_expr``" to "each entity's PEAK over
    the window is judged, and the check passes if any (``require="any"``) or all
    (``require="all"``) entity peaks satisfy it". Use ``aggregate="max",
    require="any"`` for "assert a transient event happened on the impacted path"
    checks — e.g. in_discard loss during a disable/drain, where the counter is 0
    at most samples and only spikes on the impacted device.

    ``baseline_excess_max`` enables FPF's ``.sum.60`` discard policy: compare
    each entity's complete test buckets with its complete pre-test bucket
    ceiling, excluding the boundary-straddling bucket. The value is the allowed
    additional events/minute. ``transient_excess_informational`` permits an
    in-window spike but never permits the final complete bucket(s) to remain
    above the baseline-adjusted limit.
    """
    params: t.Dict[str, t.Any] = {
        "entity_desc": entity_desc,
        "key_desc": key_desc,
        "validation_expr": validation_expr,
        "reduce_desc": reduce_desc,
        "transform_desc": transform_desc,
        "counter_name": counter_name,
        "shorten_pass_url": shorten_pass_url,
        "use_test_case_start_time": use_test_case_start_time,
        "sleep_timer": 0,
        "min_ods_query_duration": min_ods_query_duration,
        # When True, a threshold breach is reported as an informational PASS
        # (logged + ODS link kept) instead of a hard FAIL. Used for expected
        # transient discards during a disruptive restart/coldboot.
        "informational": informational,
    }
    if baseline_excess_max is not None:
        params.update(
            {
                "baseline_excess_max": baseline_excess_max,
                "transient_excess_informational": transient_excess_informational,
                "baseline_lookback_sec": baseline_lookback_sec,
                "min_baseline_buckets": min_baseline_buckets,
                "final_bucket_count": final_bucket_count,
            }
        )
    if aggregate is not None:
        params["aggregate"] = aggregate
        params["require"] = require
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.GENERIC_ODS_CHECK,
        check_scope=hc_types.Scope.DEFAULT,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id,
    )


def create_in_congestion_discard_check(
    priority_groups: t.Optional[t.List[int]] = None,
) -> PointInTimeHealthCheck:
    """IN_CONGESTION_DISCARD_CHECK — assert no ASIC in-congestion discards.

    Reads the FBOSS port-level ``in_congestion_discards`` fb303 counter and
    fails if it incremented. Used by the backend (DSF/RTSW) QoS suite, where
    traffic is deliberately driven into congestion and the ingress path must
    stay clean.

    This is an *ingress* ASIC counter exported per port and (optionally) per
    ingress priority group. It has no per-egress-queue form; use
    QOS_DSCP_TX_QUEUE_CHECK or BUFFER_UTILIZATION_CHECK for per-queue egress
    behaviour.

    Args:
        priority_groups: Ingress priority groups to check in addition to the
            port total. Omit to check only the port counter.
    """
    check_params = (
        Params(json_params=json.dumps({"priority_groups": priority_groups}))
        if priority_groups is not None
        else None
    )
    return PointInTimeHealthCheck(
        name=hc_types.CheckName.IN_CONGESTION_DISCARD_CHECK,
        check_params=check_params,
    )


def create_fpf_prod_switch_prefix_check(
    protocol: str,
    expected_by_gtsw: dict[str, dict[str, bool]] | None = None,
    mode: str = "stability",
    trigger: str = "disruption",
    lookback_sec: float = 300,
    use_test_case_start_time: bool = True,
    max_convergence_sec: float = 10,
    max_sample_age_sec: float = 60,
    check_id: str | None = None,
) -> PointInTimeHealthCheck:
    """Exact native/remote production routes, with NULL and timing evidence.

    Expected maps explicitly select each switch/prefix state for withdrawal or
    restoration. Omit the map to require every monitored route to have a best
    path. Convergence windows must be anchored to the verified trigger through
    the normal registry observation window.
    """
    if protocol not in {"bgp", "fsdb"} or mode not in {"stability", "convergence"}:
        raise ValueError("Unsupported production route check protocol or mode")
    params: dict[str, t.Any] = {
        "production_prefixes": True,
        "production_mode": mode,
        "trigger": trigger,
        "lookback_sec": lookback_sec,
        "use_test_case_start_time": use_test_case_start_time,
        "max_convergence_sec": max_convergence_sec,
        "max_sample_age_sec": max_sample_age_sec,
    }
    if expected_by_gtsw is not None:
        params["expected_by_gtsw"] = expected_by_gtsw
    name = (
        hc_types.CheckName.FPF_BGP_RIB_CONVERGENCE_CHECK
        if protocol == "bgp"
        else hc_types.CheckName.FPF_FSDB_RIBMAP_CONVERGENCE_CHECK
    )
    return PointInTimeHealthCheck(
        name=name,
        check_params=Params(json_params=json.dumps(params)),
        check_id=check_id or f"fpf_prod_{protocol}_prefix",
    )
