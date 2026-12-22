# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

"""FY27 EBB-14 full-pool ORIGIN transaction and exact restoration oracle."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from contextlib import ExitStack
from dataclasses import dataclass
from typing import Any

from taac.constants import TestCaseFailure
from taac.ixia.churn.attribute_targets import route_property
from taac.ixia.route_geometry import (
    IxiaOverlayVector,
    IxiaPatternSnapshot,
)
from taac.test_as_a_config import types as taac_types


_POOL_SCOPE = r".*IBGP.*PLANE_.*"
_POOL_IDENTITY = re.compile(r"PREFIX_POOL_IBGP_IPV([46])_PLANE_([1-4])_REMOTE_EB")


@dataclass(frozen=True)
class Ebb14OriginTarget:
    pool_name: str
    device_group_name: str
    afi: str
    plane: int
    peer_count: int
    prefixes_per_peer: int

    @property
    def rows(self) -> int:
        return self.peer_count * self.prefixes_per_peer


def compile_ebb14_origin_targets(
    setup_tasks: Sequence[taac_types.Task],
) -> tuple[Ebb14OriginTarget, ...]:
    """Lower the compiler's actual IXIA route declarations, not a guessed range."""
    declarations = []
    for task in setup_tasks:
        if task.task_name != "invoke_ixia_api" or task.params is None:
            continue
        params = json.loads(task.params.json_params or "{}")
        if params.get("api_name") == "configure_formulaic_bgp_routes":
            declarations.extend(json.loads(params["args_json"])["mutations"])
    targets = []
    for declaration in declarations:
        pool_name = declaration["prefix_pool_name"]
        if not re.search(_POOL_SCOPE, pool_name):
            continue
        identity = _POOL_IDENTITY.fullmatch(pool_name)
        if identity is None:
            raise ValueError(f"Undeclared FY27 EBB-14 pool identity: {pool_name}")
        afi = f"v{identity[1]}"
        if (
            declaration["afi"] != afi
            or declaration["flat_prefix_geometry"] is not True
            or declaration["peer_count"] != 100
            or declaration["prefixes_per_peer"] != 1_000
            or declaration["prefix"]["distribution"] != "disjoint"
            or declaration.get("inactive_peer_prefix_blocks")
        ):
            raise ValueError(f"Invalid compiled FY27 EBB-14 geometry: {pool_name}")
        targets.append(
            Ebb14OriginTarget(
                pool_name,
                declaration["device_group_name"],
                afi,
                int(identity[2]),
                declaration["peer_count"],
                declaration["prefixes_per_peer"],
            )
        )
    _require_complete_scope(targets)
    return tuple(sorted(targets, key=lambda target: (target.plane, target.afi)))


def _require_complete_scope(targets: Sequence[Ebb14OriginTarget]) -> None:
    expected = {(f"v{version}", plane) for version in (4, 6) for plane in range(1, 5)}
    if (
        len(targets) != 8
        or {(target.afi, target.plane) for target in targets} != expected
        or len({target.device_group_name for target in targets}) != 8
        or len({target.pool_name for target in targets}) != 8
        or any(
            (target.peer_count, target.prefixes_per_peer) != (100, 1_000)
            for target in targets
        )
    ):
        raise ValueError(
            "FY27 EBB-14 requires all 800,000 ORIGIN slots in eight unique pools"
        )


@dataclass(frozen=True)
class Ebb14OriginReadback:
    pool_href: str
    route_href: str
    origin_href: str
    pattern_type: str
    pattern: IxiaPatternSnapshot
    values: tuple[str, ...]


def read_ebb14_origins(
    ixia: Any,
    targets: Sequence[Ebb14OriginTarget],
    *,
    expected_value: str,
    timeout_seconds: float,
) -> dict[str, Ebb14OriginReadback]:
    """Fresh-read every row under the canonical session transaction and deadline."""
    _require_complete_scope(targets)
    if expected_value not in {"igp", "incomplete"}:
        raise ValueError("Unknown EBB-14 phase ORIGIN")
    with (
        ixia.mutation_transaction(),
        ixia.request_deadline(timeout_seconds, "EBB-14 ORIGIN readback"),
    ):
        states = _resolve_origins(ixia, targets, expected_value)
        return {name: snapshot for name, (snapshot, _) in states.items()}


def _resolve_origins(
    ixia: Any, targets: Sequence[Ebb14OriginTarget], expected_value: str
) -> dict[str, tuple[Ebb14OriginReadback, Any]]:
    pools = ixia.get_prefix_pools(_POOL_SCOPE)
    by_name = {pool.Name: pool for pool in pools}
    names = {target.pool_name for target in targets}
    if len(pools) != 8 or set(by_name) != names:
        raise TestCaseFailure(
            "Fresh EBB-14 ORIGIN pool set does not match compiled scope"
        )
    result = {
        target.pool_name: _read_pool(by_name[target.pool_name], target, expected_value)
        for target in targets
    }
    if (
        len({item.pool_href for item, _ in result.values()}) != 8
        or len({item.route_href for item, _ in result.values()}) != 8
        or len({handle._href for _, handle in result.values()}) != 8
    ):
        raise TestCaseFailure(
            "Fresh EBB-14 pool, route, or ORIGIN identities are not unique"
        )
    return result


def transition_ebb14_origins(
    ixia: Any,
    targets: Sequence[Ebb14OriginTarget],
    *,
    phase: str,
    baseline: dict[str, Ebb14OriginReadback] | None,
    on_post: Callable[[], None],
    prepare_timeout: float = 180.0,
    apply_timeout: float = 360.0,
    readback_timeout: float = 180.0,
) -> dict[str, Ebb14OriginReadback]:
    """Apply each dual-stack plane under one writer and a shared Apply budget."""
    _require_complete_scope(targets)
    if phase not in {"drain", "undrain"} or (phase == "undrain") != (
        baseline is not None
    ):
        raise TestCaseFailure("EBB-14 undrain requires the exact pre-drain baseline")
    previous_value, next_value = (
        ("igp", "incomplete") if phase == "drain" else ("incomplete", "igp")
    )
    with ExitStack() as worker:
        dirty = phase == "undrain"
        try:
            with ixia.request_deadline(prepare_timeout, "EBB-14 ORIGIN preparation"):
                worker.enter_context(ixia.guarded_mutation_worker())
                current = _resolve_origins(ixia, targets, previous_value)
                captured = {name: snapshot for name, (snapshot, _) in current.items()}
                if baseline is not None:
                    _require_same_targets(baseline, captured)
                else:
                    baseline = captured
            dirty = True
            with ixia.request_deadline(apply_timeout, "EBB-14 ORIGIN batches"):
                for plane in range(1, 5):
                    names = [t.pool_name for t in targets if t.plane == plane]
                    ixia.logger.info("EBB-14 %s plane %d: %s", phase, plane, names)
                    with ixia.unreplayed_mutation(
                        prepare_timeout, f"EBB-14 plane {plane} ORIGIN staging"
                    ):
                        for name in names:
                            handle = current[name][1]
                            if phase == "drain":
                                handle.Single(next_value)
                            else:
                                baseline[name].pattern.restore(handle)
                    ixia.apply_changes_once(
                        apply_timeout, on_post=on_post if plane == 1 else None
                    )
            observed = read_ebb14_origins(
                ixia,
                targets,
                expected_value=next_value,
                timeout_seconds=readback_timeout,
            )
            _require_same_targets(baseline, observed)
            if phase == "undrain":
                assert_ebb14_origins_restored(baseline, observed)
            return baseline
        except BaseException:
            if dirty:
                ixia.retain_lifecycle(
                    f"EBB-14 {phase} ORIGIN transaction could not be verified"
                )
            raise


def _require_same_targets(
    expected: dict[str, Ebb14OriginReadback], observed: dict[str, Ebb14OriginReadback]
) -> None:
    def identities(
        readback: dict[str, Ebb14OriginReadback],
    ) -> dict[str, tuple[str, str, str]]:
        return {
            name: (s.pool_href, s.route_href, s.origin_href)
            for name, s in readback.items()
        }

    if identities(expected) != identities(observed):
        raise TestCaseFailure("EBB-14 ORIGIN target identity changed")


def _read_pool(
    pool: Any, target: Ebb14OriginTarget, expected: str
) -> tuple[Ebb14OriginReadback, Any]:
    network_group = pool.parent
    device_group = network_group.parent
    if (
        device_group.Name != target.device_group_name
        or int(device_group.Multiplier) != target.peer_count
        or int(network_group.Multiplier) != target.prefixes_per_peer
        or int(pool.NumberOfAddresses) != 1
        or int(pool.Count) != target.rows
    ):
        raise TestCaseFailure(f"Fresh EBB-14 pool geometry differs: {target.pool_name}")
    route = route_property(pool, f"ip{target.afi}")
    handle = route.Origin
    vector = IxiaOverlayVector.capture(handle, target.rows, target.pool_name)
    pattern = IxiaPatternSnapshot.capture(handle, target.pool_name)
    values = tuple(handle.Values)
    if (
        type(vector.baseline_value_raw) is not str
        or vector.baseline_value_raw != expected
        or pattern.pattern != "singleValue"
        or type(pattern.payload["value"]) is not str
        or pattern.payload["value"] != expected
        or len(values) != target.rows
        or any(type(value) is not str or value != expected for value in values)
    ):
        raise TestCaseFailure(
            f"Exact EBB-14 ORIGIN readback mismatch: {target.pool_name}"
        )
    return Ebb14OriginReadback(
        pool.href, route.href, handle._href, handle.PatternType, pattern, values
    ), handle


def assert_ebb14_origins_restored(
    baseline: dict[str, Ebb14OriginReadback],
    observed: dict[str, Ebb14OriginReadback],
) -> None:
    """Compare fresh reverse readback, including identity and writable pattern."""
    if len(baseline) != 8 or baseline != observed:
        raise TestCaseFailure(
            "EBB-14 reverse ORIGIN readback differs from its baseline"
        )
