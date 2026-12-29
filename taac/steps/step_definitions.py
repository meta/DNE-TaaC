# Copyright (c) Meta Platforms, Inc. and affiliates.
"""
Consolidated step definitions for TAAC test configurations.

This module provides reusable helper functions for creating Step objects
used in TAAC test playbooks.
"""

import asyncio
import csv
import io
import ipaddress
import itertools
import json
import math
import os
import re
import shlex
import time
import typing as t
import uuid
from collections import defaultdict
from dataclasses import dataclass

import paramiko
from taac.abstractions.churn.attribute import AttributeChurn
from taac.abstractions.churn.session import SessionChurn
from taac.abstractions.churn.workloads import (
    IgpMetricChurn,
    IgpUnresolvableChurn,
    LongevityCommunityChurn,
    MultipathChurn,
)
from taac.abstractions.eos_bgpcpp_setup_tasks import (
    build_bgpcpp_policy_overlay_cmd,
    POLICY_EVALUATION_SOURCE_CONFIG_PATH,
)

TAAC_OSS = os.environ.get("TAAC_OSS", "").lower() in ("1", "true", "yes")

from taac.abstractions.churn.route import (  # oss-rewrite (force ShipIt re-export to taac.* root)
    RouteChurn,
    RouteStorm,
)

if not TAAC_OSS:
    from libfb.py.asyncio.await_utils import convert_to_async
else:
    import functools as _functools

    async def convert_to_async(fn, *args, **kwargs):  # type: ignore
        """OSS replacement - run a sync callable in the default executor."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None,
            _functools.partial(fn, *args, **kwargs),
        )


from neteng.fboss.ctrl.thrift_types import DsfSessionState
from neteng.fboss.switch_config.thrift_mutable_types import PortSpeed
from neteng.fboss.switch_config.thrift_types import SwitchDrainState

if not TAAC_OSS:
    from neteng.netcastle.exceptions import TestbedError
else:

    class TestbedError(Exception):  # type: ignore
        """OSS stub - netcastle TestbedError isn't shipped."""

        pass


if not TAAC_OSS:
    from neteng.netcastle.utils.health_check_utils import async_get_fboss_versions
else:

    async def async_get_fboss_versions(hostname):  # type: ignore
        """OSS stub - netcastle health-check helper isn't shipped."""
        raise NotImplementedError(
            "async_get_fboss_versions requires Meta-internal netcastle; not available in OSS mode."
        )


if not TAAC_OSS:
    from neteng.netcastle.utils.reachability_utils import wait_for_ping_reachable
else:
    from taac.utils.oss_driver_utils import (
        wait_for_ping_reachable,
    )


from taac.constants import (
    FAILED_HC_STATUSES,
    FBOSS_COLD_BOOT_ONCE_FILE,
    OpenRRouteAction,
    TAAC_HEALTH_CHECK_SCUBA_TABLE,
    TestCaseFailure,
)
from taac.driver.driver_constants import (
    AristaCriticalAgents,
    FbossSystemctlServiceName,
    OtherSystemctlServiceName,
    Service as DriverService,
    SystemctlServiceStatus,
)
from taac.driver.fboss_switch import FbossSwitch
from taac.health_checks.abstract_health_check import (
    AbstractDeviceHealthCheck,
    AbstractIxiaHealthCheck,
    AbstractTopologyHealthCheck,
)
from taac.health_checks.all_health_checks import (
    HEALTH_CHECK_NAME_TO_INPUT,
    NAME_TO_POINT_IN_TIME_HEALTH_CHECK,
)
from taac.health_checks.device_health_checks.bgp_session_health_check import (
    BgpSessionEstablishedHealthCheck,
)
from taac.health_checks.healthcheck_definitions import (
    create_next_hop_count_check,
)

if not TAAC_OSS:
    from taac.internal.coop_utils import async_unregister_patcher
else:

    async def async_unregister_patcher(*args, **kwargs):  # type: ignore
        """OSS stub - taac.internal.coop_utils isn't shipped."""
        raise NotImplementedError(
            "async_unregister_patcher requires Meta-internal taac.internal.coop_utils."
        )


if not TAAC_OSS:
    from taac.internal.drainer_utils import async_nds_drain
else:

    async def async_nds_drain(*args, **kwargs):  # type: ignore
        """OSS stub - taac.internal.drainer_utils isn't shipped."""
        raise NotImplementedError(
            "async_nds_drain requires Meta-internal taac.internal.drainer_utils."
        )


if t.TYPE_CHECKING or not TAAC_OSS:
    from taac.internal.utils.openr_route_utils import (
        OpenRRouteManager,
    )
else:

    class OpenRRouteManager:  # type: ignore
        """OSS stub - taac.internal.utils.openr_route_utils isn't shipped."""

        def __init__(self, *args, **kwargs):
            raise NotImplementedError(
                "OpenRRouteManager requires Meta-internal taac.internal.utils.openr_route_utils."
            )


from taac.steps.step import (  # oss-rewrite (force ShipIt re-export to taac.* root)
    Step as StepBase,
)
from taac.tasks.utils import run_task
from taac.utils.common import (
    async_everpaste_str,
    async_get_fburl,
    async_write_test_result,
    run_in_thread,
)
from taac.utils.driver_factory import async_get_device_driver
from taac.utils.file_verification_utils import (
    verify_file_modification_time,
)
from taac.utils.flap_timing_utils import (
    apply_flap_timing,
    pick_flap_timing,
)
from taac.utils.health_check_utils import (
    generate_prefix_nh_list_map,
)
from taac.utils.json_thrift_utils import (
    json_to_thrift,
    thrift_to_json,
    try_json_loads,
    try_json_to_thrift,
)
from taac.utils.oss_taac_lib_utils import (
    async_retryable,
    none_throws,
    oss_agent_restart_paths_enabled,
    oss_config_patcher_enabled,
)
from taac.utils.system_stress_utils import (
    async_get_memory_current_pct,
    async_get_memory_current_pct_summed,
)
from taac.utils.taac_log_formatter import log_results_table

if t.TYPE_CHECKING or not TAAC_OSS:
    from rfe.scubadata.scubadata_py3 import Sample, ScubaData
else:

    class Sample:  # type: ignore
        """OSS stub - rfe.scubadata.scubadata_py3.Sample isn't shipped."""

        def __init__(self, *args, **kwargs):
            raise NotImplementedError(
                "rfe.scubadata.scubadata_py3.Sample is Meta-internal; not shipped under OSS."
            )

    class ScubaData:  # type: ignore
        """OSS stub - rfe.scubadata.scubadata_py3.ScubaData isn't shipped."""

        TIME_COLUMN = "time"  # constant used by callers; harmless under OSS

        def __init__(self, *args, **kwargs):
            raise NotImplementedError(
                "rfe.scubadata.scubadata_py3.ScubaData is Meta-internal; not shipped under OSS."
            )


if not TAAC_OSS:
    from taac.internal.driver.lab_ssh_transport import (
        async_exec as lab_ssh_async_exec,
        lab_ssh_transport_enabled,
    )
    from service_automation.fboss.remediations.utils.bmc_helper import (
        run_bmc_cmd_hwcontrol,
    )
else:

    def lab_ssh_transport_enabled() -> bool:  # type: ignore
        """OSS has no lab-ssh daemon; BMC commands use run_bmc_cmd_hwcontrol."""
        return False

    async def lab_ssh_async_exec(*args, **kwargs):  # type: ignore
        raise NotImplementedError("The lab-ssh transport is Meta-internal")

    def run_bmc_cmd_hwcontrol(
        hostname: str,
        cmd: str,
        log_function: t.Callable[[str], None] | None = None,
    ) -> str:  # type: ignore
        """OSS replacement - run a BMC command on the device's BMC via SSH.

        BMC hostname is resolved in order:
          1. TAAC_BMC_HOST env var (explicit override, e.g. "10.0.0.5")
          2. {shortname}{TAAC_BMC_SUFFIX}.{domain} where TAAC_BMC_SUFFIX
             defaults to "-oob" (e.g. "crow231" -> "crow231-oob")
        """
        from taac.utils.oss_driver_utils import ParamikoClient

        bmc_hostname = os.environ.get("TAAC_BMC_HOST")
        if not bmc_hostname:
            suffix = os.environ.get("TAAC_BMC_SUFFIX", "-oob")
            parts = hostname.split(".", maxsplit=1)
            short = parts[0]
            if not short.endswith(suffix):
                short += suffix
            bmc_hostname = f"{short}.{parts[1]}" if len(parts) > 1 else short

        bmc_user = os.environ.get("TAAC_BMC_USER", "root")
        bmc_password = os.environ.get("TAAC_BMC_PASSWORD", "0penBmc")

        with ParamikoClient(
            bmc_hostname, username=bmc_user, password=bmc_password
        ) as client:
            result = client.run(cmd)
        if result.returncode != 0:
            message = (
                f"BMC command failed on {bmc_hostname}: {cmd!r} "
                f"(rc={result.returncode}, stderr={result.stderr})"
            )
            if log_function is not None:
                log_function(message)
            raise RuntimeError(message)
        return result.stdout


from taac.health_check.health_check import types as hc_types
from taac.test_as_a_config import types as taac_types
from taac.test_as_a_config.types import (
    Params,
    RunTaskInput,
    Step,
    StepName,
    ValidationInput,
)


# Re-export the centralized HC factory for backward compat with callers that
# imported it from this module pre-Phase-6-v2.
__all_hc_reexports__ = ["create_next_hop_count_check"]


# =============================================================================
# STEP BUILDERS - Create steps for test playbooks
# =============================================================================


def create_dummy_step(description: t.Optional[str] = None) -> Step:
    """Create a no-op step for stable-state validation playbooks."""
    return Step(
        name=StepName.DUMMY_STEP,
        description=description,
    )


def create_custom_step(
    params_dict: t.Dict[str, t.Any],
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a custom step with arbitrary parameters.

    Args:
        params_dict: Parameters to pass to the custom step (must include "custom_step_name")
        description: Custom description for the step

    Returns:
        Step object for the custom step
    """
    return Step(
        name=StepName.CUSTOM_STEP,
        step_params=Params(json_params=json.dumps(params_dict)),
        description=description,
    )


def create_cbag_acacia_transceiver_reset_step(
    reset_device: str = "cbag001.qzp1",
    traffic_items: t.Optional[t.List[str]] = None,
    measured_interfaces_by_device: t.Optional[t.Dict[str, t.List[str]]] = None,
    expected_bgp_sessions_by_device: t.Optional[t.Dict[str, int]] = None,
    bgp_sessions_blocking: bool = False,
    removal_hold_seconds: int = 120,
    recovery_timeout_seconds: int = 600,
    recovery_poll_interval_seconds: int = 10,
    stability_window_seconds: int = 30,
    traffic_observation_seconds: int = 240,
    loss_settle_seconds: int = 60,
    iteration_count: int = 50,
    description: t.Optional[str] = None,
) -> Step:
    """Create a fail-fast CBAG Acacia reset and traffic-measurement loop."""
    traffic_items = traffic_items or [
        "RDMA_CBAG001_TO_BAG001",
        "RDMA_CBAG001_TO_BAG002",
    ]
    measured_interfaces_by_device = measured_interfaces_by_device or {
        hostname: [
            "Ethernet4/32/1",
            "Ethernet4/32/5",
            "Ethernet4/36/1",
            "Ethernet4/36/5",
        ]
        for hostname in ("cbag001.qzp1", "bag001.qzq1", "bag002.qzq1")
    }
    expected_bgp_sessions_by_device = expected_bgp_sessions_by_device or {
        "cbag001.qzp1": 404,
        "bag001.qzq1": 204,
        "bag002.qzq1": 204,
    }
    if not reset_device:
        raise ValueError("reset_device must be non-empty")
    if not traffic_items or any(not item for item in traffic_items):
        raise ValueError("traffic_items must contain at least one non-empty name")
    if not measured_interfaces_by_device or any(
        not hostname or not interfaces or any(not interface for interface in interfaces)
        for hostname, interfaces in measured_interfaces_by_device.items()
    ):
        raise ValueError("measured_interfaces_by_device must be non-empty")
    if not expected_bgp_sessions_by_device or any(
        not hostname
        or isinstance(expected, bool)
        or not isinstance(expected, int)
        or expected < 0
        for hostname, expected in expected_bgp_sessions_by_device.items()
    ):
        raise ValueError("expected_bgp_sessions_by_device must be non-negative")
    if (
        isinstance(iteration_count, bool)
        or not isinstance(iteration_count, int)
        or not 1 <= iteration_count <= 50
    ):
        raise ValueError("iteration_count must be an integer in [1, 50]")
    positive_values = {
        "recovery_timeout_seconds": recovery_timeout_seconds,
        "recovery_poll_interval_seconds": recovery_poll_interval_seconds,
        "traffic_observation_seconds": traffic_observation_seconds,
    }
    nonnegative_values = {
        "removal_hold_seconds": removal_hold_seconds,
        "stability_window_seconds": stability_window_seconds,
        "loss_settle_seconds": loss_settle_seconds,
    }
    if any(
        isinstance(value, bool) or not isinstance(value, int) or value <= 0
        for value in positive_values.values()
    ):
        raise ValueError(f"Timing values must be positive integers: {positive_values}")
    if any(
        isinstance(value, bool) or not isinstance(value, int) or value < 0
        for value in nonnegative_values.values()
    ):
        raise ValueError(
            f"Timing values must be non-negative integers: {nonnegative_values}"
        )
    return create_custom_step(
        {
            "custom_step_name": "cbag_acacia_transceiver_reset",
            "hostname": reset_device,
            "reset_device": reset_device,
            "traffic_items": traffic_items,
            "measured_interfaces_by_device": measured_interfaces_by_device,
            "expected_bgp_sessions_by_device": expected_bgp_sessions_by_device,
            "bgp_sessions_blocking": bgp_sessions_blocking,
            "removal_hold_seconds": removal_hold_seconds,
            "recovery_timeout_seconds": recovery_timeout_seconds,
            "recovery_poll_interval_seconds": recovery_poll_interval_seconds,
            "stability_window_seconds": stability_window_seconds,
            "traffic_observation_seconds": traffic_observation_seconds,
            "loss_settle_seconds": loss_settle_seconds,
            "iteration_count": iteration_count,
        },
        description=description or "Reset all Acacia optics and validate PCS/IXIA loss",
    )


def create_bgp_agent_log_artifact_step(
    device_name: str,
    action: str,
    state_key: str,
    *,
    case_id: str,
) -> Step:
    """Capture or publish durable EOS ``Bgp-<pid>`` evidence for one Playbook."""
    if action not in {"capture", "publish"}:
        raise ValueError(
            f"BGP agent-log artifact action must be capture or publish, got {action!r}"
        )
    if not device_name or not state_key or not case_id:
        raise ValueError(
            "BGP agent-log artifact requires device_name, state_key, and case_id"
        )
    return create_custom_step(
        params_dict={
            "custom_step_name": "bgp_agent_log_artifact",
            "hostname": device_name,
            "action": action,
            "state_key": state_key,
        },
        description=(f"{case_id} {action} time-bounded DUT Bgp-<pid> log evidence"),
    )


def _validate_persisted_step_key(name: str, value: str) -> None:
    """Reject non-UUID keys before a persisted custom step reaches runtime."""
    try:
        uuid.UUID(value)
    except (AttributeError, TypeError, ValueError) as error:
        raise ValueError(f"{name} must be a UUID string, got {value!r}") from error


def _require_custom_action_params(
    component: str,
    action: str,
    params: t.Mapping[str, t.Any],
    required: t.Collection[str],
) -> None:
    missing = sorted(name for name in required if name not in params)
    if missing:
        raise ValueError(f"{component} action {action!r} requires {missing}")


def _require_positive_custom_action_param(
    component: str,
    action: str,
    params: t.Mapping[str, t.Any],
    name: str,
) -> None:
    if name not in params:
        return
    value = params[name]
    try:
        numeric_value = float(value)
    except (TypeError, ValueError):
        numeric_value = float("nan")
    if (
        isinstance(value, bool)
        or not math.isfinite(numeric_value)
        or numeric_value <= 0
    ):
        raise ValueError(
            f"{component} action {action!r} requires {name} to be positive"
        )


def _require_nonnegative_custom_action_param(
    component: str,
    action: str,
    params: t.Mapping[str, t.Any],
    name: str,
) -> None:
    if name not in params:
        return
    value = params[name]
    try:
        numeric_value = float(value)
    except (TypeError, ValueError):
        numeric_value = float("nan")
    if isinstance(value, bool) or not math.isfinite(numeric_value) or numeric_value < 0:
        raise ValueError(
            f"{component} action {action!r} requires {name} to be non-negative"
        )


def create_bgp_update_group_state_step(
    device_name: str,
    action: str,
    state_key: str,
    *,
    action_params: t.Optional[t.Mapping[str, t.Any]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Create a persisted semantic Update Group state step.

    Supported actions are ``capture``, ``compare``, ``monitor``,
    ``wait_monitor_armed``, ``formation_monitor``,
    ``wait_formation_monitor_armed``, ``verify_zero``, and ``clear``.
    ``monitor`` requires ``case`` and ``duration_seconds`` in ``action_params``.
    Monitor-wait and formation actions accept positive ``timeout_seconds``;
    monitor and formation actions accept positive ``poll_interval_seconds``.
    ``verify_zero`` takes one sample when ``timeout_seconds`` is omitted or zero;
    a positive timeout enables polling at ``poll_interval_seconds``, while a
    negative timeout is invalid. Its expected configured-session count must be
    a positive integer when supplied.
    Comparison actions may select ``none``, ``group_id``, or
    ``group_id_and_generation`` operational continuity.
    """
    actions = {
        "capture",
        "clear",
        "compare",
        "formation_monitor",
        "monitor",
        "verify_zero",
        "wait_monitor_armed",
        "wait_formation_monitor_armed",
    }
    if action not in actions:
        raise ValueError(
            f"Unsupported BGP Update Group state action {action!r}; "
            f"expected one of {sorted(actions)}"
        )
    _validate_persisted_step_key("state_key", state_key)
    params = dict(action_params or {})
    if action == "monitor":
        _require_custom_action_params(
            "BGP Update Group state", action, params, ("case", "duration_seconds")
        )
        _require_positive_custom_action_param(
            "BGP Update Group state", action, params, "duration_seconds"
        )
        cases = {
            "fibagent_restart",
            "link_down",
            "peer_flap",
            "recovery",
            "strict",
            "sustained_link_flap",
        }
        if params["case"] not in cases:
            raise ValueError(f"monitor case must be one of {sorted(cases)}")
    expected_configured = params.get("expected_configured_session_count")
    if expected_configured is not None and (
        isinstance(expected_configured, bool)
        or not isinstance(expected_configured, int)
        or expected_configured <= 0
    ):
        raise ValueError(
            "BGP Update Group state action "
            f"{action!r} requires expected_configured_session_count to be a "
            "positive integer"
        )
    for name in ("expected_group_count", "expected_session_count"):
        _require_positive_custom_action_param(
            "BGP Update Group state", action, params, name
        )
    _require_positive_custom_action_param(
        "BGP Update Group state", action, params, "poll_interval_seconds"
    )
    if action == "verify_zero":
        _require_nonnegative_custom_action_param(
            "BGP Update Group state", action, params, "timeout_seconds"
        )
    else:
        _require_positive_custom_action_param(
            "BGP Update Group state", action, params, "timeout_seconds"
        )
    continuity = str(params.get("operational_continuity", "none"))
    continuity_modes = {"none", "group_id", "group_id_and_generation"}
    if continuity not in continuity_modes:
        raise ValueError(
            f"operational_continuity must be one of {sorted(continuity_modes)}"
        )
    payload = {
        "custom_step_name": "bgp_update_group_state",
        "hostname": device_name,
        "action": action,
        "state_key": state_key,
        **params,
    }
    return create_custom_step(
        params_dict=payload,
        description=description or f"BGP Update Group state: {action}",
    )


_DEFAULT_MAX_HARDWARE_CURRENT_DELTA = 100
_DEFAULT_MAX_HARDWARE_HIGH_WATERMARK_INCREASE = 100
_DEFAULT_HARDWARE_HIGH_WATERMARK_RESOURCES = ("fec", "ecmp")

# Settle time after admin-enabling ports, before their state is asserted.
# Testbeds on coherent ZR optics must raise this: ZR takes 120-180s to acquire
# lock, so the stock wait fails a link that is merely still coming up.
DEFAULT_LINK_UP_WAIT_S = 10

# The agent rate-limits thrift per method via a token bucket (see
# `thriftApiToRateLimitInQps` in the agent config): setPortState is 8 QPS and
# getAllPortInfo is 4. Exceeding either returns APP_OVERLOAD, which the flap
# step would otherwise treat as "thrift is unavailable" and fall back to SSH.
_SET_PORT_STATE_BATCH = 4
_SET_PORT_STATE_BATCH_DELAY_S = 0.5
_THRIFT_RATE_LIMIT_RETRIES = 4
_THRIFT_RATE_LIMIT_BACKOFF_S = 1.0


def create_hardware_capacity_delta_step(
    device_name: str,
    action: str,
    state_key: str,
    *,
    max_current_delta: int = _DEFAULT_MAX_HARDWARE_CURRENT_DELTA,
    max_high_watermark_increase: int = (_DEFAULT_MAX_HARDWARE_HIGH_WATERMARK_INCREASE),
    high_watermark_resources: tuple[str, ...] = (
        _DEFAULT_HARDWARE_HIGH_WATERMARK_RESOURCES
    ),
    description: t.Optional[str] = None,
) -> Step:
    """Create a keyed capture, compare, or clear capacity-delta action."""
    actions = {"capture", "compare", "clear"}
    if action not in actions:
        raise ValueError(
            f"Unsupported hardware-capacity delta action {action!r}; "
            f"expected one of {sorted(actions)}"
        )
    _validate_persisted_step_key("state_key", state_key)
    payload: t.Dict[str, t.Any] = {
        "custom_step_name": "hardware_capacity_delta",
        "hostname": device_name,
        "action": action,
        "state_key": state_key,
    }
    thresholds = (
        ("max_current_delta", max_current_delta),
        ("max_high_watermark_increase", max_high_watermark_increase),
    )
    for name, value in thresholds:
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer")
    supported_resources = set(_DEFAULT_HARDWARE_HIGH_WATERMARK_RESOURCES)
    if (
        not isinstance(high_watermark_resources, tuple)
        or not high_watermark_resources
        or any(
            not isinstance(resource, str) or resource not in supported_resources
            for resource in high_watermark_resources
        )
        or len(set(high_watermark_resources)) != len(high_watermark_resources)
    ):
        raise ValueError(
            "high_watermark_resources must be a non-empty tuple containing "
            "only 'fec' and/or 'ecmp', without duplicates"
        )
    is_default_high_watermark_scope = (
        set(high_watermark_resources) == supported_resources
    )
    default_thresholds = {
        "max_current_delta": _DEFAULT_MAX_HARDWARE_CURRENT_DELTA,
        "max_high_watermark_increase": (_DEFAULT_MAX_HARDWARE_HIGH_WATERMARK_INCREASE),
    }
    if action != "compare" and (
        any(value != default_thresholds[name] for name, value in thresholds)
        or not is_default_high_watermark_scope
    ):
        raise ValueError(
            "hardware-capacity comparison options are supported only for compare actions"
        )
    if action == "compare":
        for name, value in thresholds:
            payload[name] = value
        if not is_default_high_watermark_scope:
            payload["high_watermark_resources"] = high_watermark_resources
    return create_custom_step(
        params_dict=payload,
        description=description or f"Hardware-capacity delta: {action}",
    )


def create_bgp_ixia_session_recovery_step(
    device_name: str,
    ixia_bgp_peer_regex: str,
    *,
    initial_wait_seconds: int = 300,
    restart_wait_seconds: int = 120,
    poll_interval_seconds: int = 15,
    max_restart_rounds: int = 3,
    description: t.Optional[str] = None,
) -> Step:
    """Gate on every IXIA session matching the regex reaching ESTABLISHED,
    restarting stuck sessions between bounded waits and resetting their full
    peer objects once if a sparse restart leaves the down set unchanged."""
    if max_restart_rounds < 0:
        raise ValueError("max_restart_rounds must be non-negative")
    if min(initial_wait_seconds, restart_wait_seconds, poll_interval_seconds) <= 0:
        raise ValueError("wait and poll intervals must be positive")
    return create_custom_step(
        params_dict={
            "custom_step_name": "bgp_ixia_session_recovery",
            "hostname": device_name,
            "ixia_bgp_peer_regex": ixia_bgp_peer_regex,
            "initial_wait_seconds": initial_wait_seconds,
            "restart_wait_seconds": restart_wait_seconds,
            "poll_interval_seconds": poll_interval_seconds,
            "max_restart_rounds": max_restart_rounds,
        },
        description=description
        or f"Wait for IXIA BGP sessions matching {ixia_bgp_peer_regex!r} to establish",
    )


def _validate_disruption_route_verifier(
    action: str,
    params: t.Mapping[str, t.Any],
    pool_param: str,
) -> None:
    if not params.get(pool_param):
        raise ValueError(
            f"BGP Update Group disruption action {action!r} requires non-empty "
            f"{pool_param}"
        )
    if "verify_down_route_delta" in params and not isinstance(
        params["verify_down_route_delta"], bool
    ):
        raise ValueError(
            "BGP Update Group disruption verify_down_route_delta must be a boolean"
        )
    if action == "link_flap_recovery":
        _require_custom_action_params(
            "BGP Update Group disruption",
            action,
            params,
            (
                "recovered_receiver_parent_prefixes",
                "expected_recovered_receiver_count",
                "expected_route_delta",
            ),
        )
        if not params["recovered_receiver_parent_prefixes"]:
            raise ValueError(
                "link_flap_recovery recovered_receiver_parent_prefixes must be "
                "non-empty"
            )
        _require_positive_custom_action_param(
            "BGP Update Group disruption",
            action,
            params,
            "expected_recovered_receiver_count",
        )
        if not params.get("verify_down_route_delta", True):
            return
        _require_custom_action_params(
            "BGP Update Group disruption",
            action,
            params,
            (
                "down_route_receiver_addresses",
                "expected_down_receiver_count",
                "expected_down_route_delta",
                "expected_failed_ebgp_prefix_count",
            ),
        )
        if not params["down_route_receiver_addresses"]:
            raise ValueError(
                "link_flap_recovery down_route_receiver_addresses must be non-empty"
            )
        _require_positive_custom_action_param(
            "BGP Update Group disruption",
            action,
            params,
            "expected_down_receiver_count",
        )
        _require_positive_custom_action_param(
            "BGP Update Group disruption",
            action,
            params,
            "expected_failed_ebgp_prefix_count",
        )
        return
    _require_custom_action_params(
        "BGP Update Group disruption",
        action,
        params,
        (
            "receiver_parent_prefixes",
            "expected_receiver_count",
            "expected_route_delta",
        ),
    )


def _validate_fixed_peer_disruption(action: str, params: t.Mapping[str, t.Any]) -> None:
    if not params["peer_regex"]:
        raise ValueError("fixed_peer_flap peer_regex must be non-empty")
    duration = params.get("duration_seconds", 1800)
    if (
        isinstance(duration, bool)
        or not isinstance(duration, int)
        or duration <= 0
        or duration % 10
    ):
        raise ValueError(
            "fixed_peer_flap duration_seconds must be a positive integer divisible "
            "by 10"
        )
    _require_custom_action_params(
        "BGP Update Group disruption",
        action,
        params,
        (
            "route_active_seconds",
            "route_period_seconds",
            "expected_route_cycles",
        ),
    )
    for name in (
        "route_active_seconds",
        "route_period_seconds",
        "expected_route_cycles",
    ):
        value = params[name]
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(
                "fixed_peer_flap route timing params must be positive integers; "
                f"{name}={value!r}"
            )
    if params["route_active_seconds"] > params["route_period_seconds"]:
        raise ValueError(
            "fixed_peer_flap route_active_seconds must not exceed route_period_seconds"
        )
    minimum_duration = params["route_period_seconds"] * params["expected_route_cycles"]
    if duration < minimum_duration:
        raise ValueError(
            f"fixed_peer_flap duration_seconds ({duration}) must be at least "
            "route_period_seconds * expected_route_cycles "
            f"({minimum_duration})"
        )
    _validate_disruption_route_verifier(action, params, "churn_prefix_pool_regexes")


def _validate_disruption_tracks(
    action: str, params: t.Mapping[str, t.Any]
) -> tuple[t.Mapping[str, t.Any], ...]:
    tracks = tuple(params["port_tracks"])
    roles = {
        str(track.get("role", "")) for track in tracks if isinstance(track, t.Mapping)
    }
    required_roles = {"ebgp", "ibgp"}
    if roles != required_roles or len(tracks) != len(required_roles):
        raise ValueError(
            f"{action} port_tracks must contain exactly one ebgp and ibgp track"
        )
    for track in tracks:
        _require_custom_action_params(
            "BGP Update Group disruption port track",
            action,
            track,
            ("interface", "target_peer_subnets"),
        )
    return tracks


def _validate_sustained_heartbeats(action: str, params: t.Mapping[str, t.Any]) -> None:
    scenarios = tuple(params["heartbeat_scenarios"])
    validated_scenarios: list[tuple[t.Mapping[str, t.Any], t.Any]] = []
    for index, scenario in enumerate(scenarios):
        if not isinstance(scenario, t.Mapping) or "down_roles" not in scenario:
            raise ValueError(
                f"sustained_link_flap heartbeat_scenarios[{index}] must be a "
                "mapping with explicit down_roles"
            )
        down_roles = scenario["down_roles"]
        if not isinstance(down_roles, (list, tuple, set, frozenset)):
            raise ValueError(
                f"sustained_link_flap heartbeat_scenarios[{index}] must be a "
                "mapping with collection-valued down_roles"
            )
        validated_scenarios.append((scenario, down_roles))
    expected = {
        frozenset(),
        frozenset({"ebgp"}),
        frozenset({"ibgp"}),
        frozenset({"ebgp", "ibgp"}),
    }
    actual = {frozenset(down_roles) for _, down_roles in validated_scenarios}
    if actual != expected or len(scenarios) != len(expected):
        raise ValueError(
            "sustained_link_flap heartbeat_scenarios must cover full-up and "
            "all three required planned-down states"
        )
    for scenario, raw_down_roles in validated_scenarios:
        down_roles = frozenset(raw_down_roles)
        expected_mode = "route" if not down_roles else "structural"
        if scenario.get("verification_mode") != expected_mode:
            raise ValueError(
                f"sustained_link_flap state {sorted(down_roles)} requires "
                f"verification_mode={expected_mode!r}"
            )
        if expected_mode == "structural":
            if scenario.get("legs") or not scenario.get("structural_reason"):
                raise ValueError(
                    "sustained_link_flap structural states require a reason and "
                    "cannot contain route legs"
                )
            continue
        legs = tuple(scenario.get("legs", ()))
        if len(legs) != 4:
            raise ValueError(
                "sustained_link_flap full-up route state requires four legs"
            )
        for leg in legs:
            _require_custom_action_params(
                "BGP Update Group disruption heartbeat leg",
                action,
                leg,
                (
                    "expected_receiver_count",
                    "expected_route_delta",
                    "receiver_parent_prefixes",
                    "source_prefix_pool_regexes",
                ),
            )


def _validate_sustained_checkpoints(params: t.Mapping[str, t.Any]) -> None:
    required_roles = {"ebgp", "ibgp"}
    group_counts = params.get(
        "checkpoint_group_counts_by_role",
        {"ebgp": 2, "ibgp": 2},
    )
    valid_counts = set(group_counts) == required_roles and all(
        isinstance(count, int) and not isinstance(count, bool) and count > 0
        for count in group_counts.values()
    )
    if not valid_counts:
        raise ValueError(
            "checkpoint_group_counts_by_role must contain positive integer "
            "counts for ebgp and ibgp"
        )
    expected_groups = params.get("checkpoint_expected_group_count", 4)
    if (
        not isinstance(expected_groups, int)
        or isinstance(expected_groups, bool)
        or expected_groups <= 0
        or sum(group_counts.values()) != expected_groups
    ):
        raise ValueError(
            "checkpoint_expected_group_count must be a positive integer equal "
            "to the per-role checkpoint group-count sum"
        )
    expected_sessions = params.get("checkpoint_expected_session_count", 1272)
    if (
        not isinstance(expected_sessions, int)
        or isinstance(expected_sessions, bool)
        or expected_sessions <= 0
    ):
        raise ValueError("checkpoint_expected_session_count must be a positive integer")


def create_bgp_update_group_disruption_step(
    device_name: str,
    action: str,
    *,
    action_params: t.Mapping[str, t.Any],
    description: t.Optional[str] = None,
) -> Step:
    """Create a verified Update Group disruption step.

    ``fibagent_restart`` resolves and verifies the EOS L3 forwarding agent.
    ``fibagent_active`` polls that same exact agent to ACTIVE without restarting it.
    ``link_flap_recovery`` requires exact full-scale peer and timer contracts.
    ``restore_physical_links`` requires the two BAG012 ``port_tracks``.
    ``sustained_checkpoint_probe`` reads the exact sustained-checkpoint contract
    without mutating either physical link.
    ``sustained_link_flap`` requires ``port_tracks`` and
    ``heartbeat_scenarios``. ``fixed_peer_flap`` requires ``peer_regex`` and
    deterministic ``seed``. Route-producing link/peer actions must also supply
    receiver scope, receiver count, and expected route delta.
    """
    required_by_action = {
        "fibagent_active": set(),
        "fibagent_restart": set(),
        "link_flap_recovery": {
            "bgp_hold_timer_seconds",
            "expected_target_peer_count",
            "interface",
            "target_peer_subnets",
        },
        "restore_physical_links": {"port_tracks"},
        "sustained_checkpoint_probe": {"port_tracks"},
        "sustained_link_flap": {"heartbeat_scenarios", "port_tracks"},
        "fixed_peer_flap": {"peer_regex", "seed"},
    }
    if action not in required_by_action:
        raise ValueError(
            f"Unsupported BGP Update Group disruption action {action!r}; "
            f"expected one of {sorted(required_by_action)}"
        )
    params = dict(action_params)
    _require_custom_action_params(
        "BGP Update Group disruption",
        action,
        params,
        required_by_action[action],
    )
    if action == "link_flap_recovery" and not params["target_peer_subnets"]:
        raise ValueError("link_flap_recovery target_peer_subnets must be non-empty")
    for name in (
        "active_timeout_seconds",
        "bgp_hold_timer_seconds",
        "checkpoint_transition_timeout_seconds",
        "down_seconds",
        "event_timeout_seconds",
        "expected_target_peer_count",
        "flap_count",
        "poll_interval_seconds",
        "probe_iterations",
        "restart_timeout_seconds",
        "restore_timeout_seconds",
        "route_verification_timeout_seconds",
        "transition_timeout_seconds",
        "up_seconds",
    ):
        _require_positive_custom_action_param(
            "BGP Update Group disruption", action, params, name
        )
    if action == "fixed_peer_flap":
        _validate_fixed_peer_disruption(action, params)
    elif action == "link_flap_recovery":
        _validate_disruption_route_verifier(
            action, params, "first_down_prefix_pool_regexes"
        )
    elif action in {
        "restore_physical_links",
        "sustained_checkpoint_probe",
        "sustained_link_flap",
    }:
        _validate_disruption_tracks(action, params)
        if action == "sustained_link_flap":
            _validate_sustained_heartbeats(action, params)
        if action in {"sustained_checkpoint_probe", "sustained_link_flap"}:
            _validate_sustained_checkpoints(params)
    payload = {
        "custom_step_name": "bgp_update_group_disruption",
        "hostname": device_name,
        "action": action,
        **params,
    }
    return create_custom_step(
        params_dict=payload,
        description=description or f"BGP Update Group disruption: {action}",
    )


def create_verified_fibagent_restart_step(
    device_name: str,
    *,
    restart_timeout_seconds: float = 300.0,
    poll_interval_seconds: float = 1.0,
    require_uptime_change: bool = False,
    description: t.Optional[str] = None,
) -> Step:
    """Create an EOS FibAgent restart with status-transition verification."""
    if not isinstance(require_uptime_change, bool):
        raise ValueError("require_uptime_change must be a boolean")
    return create_bgp_update_group_disruption_step(
        device_name,
        "fibagent_restart",
        action_params={
            "restart_timeout_seconds": restart_timeout_seconds,
            "poll_interval_seconds": poll_interval_seconds,
            "require_uptime_change": require_uptime_change,
        },
        description=description or "Restart and verify EOS FibAgent",
    )


def create_verify_fibagent_active_step(
    device_name: str,
    *,
    active_timeout_seconds: float = 300.0,
    poll_interval_seconds: float = 1.0,
    description: t.Optional[str] = None,
) -> Step:
    """Poll the one EOS L3 forwarding agent until it reports ACTIVE."""
    return create_bgp_update_group_disruption_step(
        device_name,
        "fibagent_active",
        action_params={
            "active_timeout_seconds": active_timeout_seconds,
            "poll_interval_seconds": poll_interval_seconds,
        },
        description=description or "Verify EOS FibAgent is active",
    )


def create_bgp_update_group_physical_restore_step(
    device_name: str,
    port_tracks: t.Sequence[t.Mapping[str, t.Any]],
    *,
    transition_timeout_seconds: float = 600.0,
    description: t.Optional[str] = None,
) -> Step:
    """Restore both BAG012 IXIA links and prove full BGP/UG recovery."""
    return create_bgp_update_group_disruption_step(
        device_name,
        "restore_physical_links",
        action_params={
            "port_tracks": list(port_tracks),
            "transition_timeout_seconds": transition_timeout_seconds,
        },
        description=description or "Restore and verify all IXIA physical links",
    )


def _normalize_bgp_attribute_churn_pool_names(
    prefix_pool_names: t.Mapping[str, t.Mapping[str, str]],
) -> t.Dict[str, t.Dict[str, str]]:
    expected_afis = {"ipv4", "ipv6"}
    expected_planes = {"1", "2", "3", "4"}
    if set(prefix_pool_names) != expected_afis:
        raise ValueError("prefix_pool_names must contain exactly ipv4 and ipv6")

    normalized: t.Dict[str, t.Dict[str, str]] = {}
    for afi in sorted(expected_afis):
        pools = prefix_pool_names[afi]
        if set(pools) != expected_planes or any(not value for value in pools.values()):
            raise ValueError(
                f"prefix_pool_names[{afi!r}] must contain non-empty planes 1-4"
            )
        normalized[afi] = {plane: pools[plane] for plane in sorted(expected_planes)}
    return normalized


def _normalize_bgp_attribute_churn_matrix(
    attribute_matrix: t.Mapping[str, t.Mapping[str, t.Any]],
) -> t.Dict[str, t.Dict[str, t.Any]]:
    expected_families = {"local_pref", "med", "origin"}
    expected_values = {
        "plane_1_preferred",
        "reference",
        "plane_1_nonpreferred",
    }
    if set(attribute_matrix) != expected_families:
        raise ValueError("attribute_matrix must contain local_pref, med, and origin")

    normalized: t.Dict[str, t.Dict[str, t.Any]] = {}
    for family in sorted(expected_families):
        values = attribute_matrix[family]
        if set(values) != expected_values:
            raise ValueError(
                f"attribute_matrix[{family!r}] must contain preferred, reference, "
                "and nonpreferred values"
            )
        normalized[family] = {key: values[key] for key in sorted(expected_values)}
    return normalized


def _validate_bgp_attribute_churn_geometry(
    numeric_params: t.Mapping[str, int],
) -> None:
    if numeric_params["quiet_window_seconds"] < 0:
        raise ValueError("quiet_window_seconds must be non-negative")
    if any(
        value <= 0
        for name, value in numeric_params.items()
        if name != "quiet_window_seconds"
    ):
        raise ValueError(
            "BGP attribute-churn numeric parameters other than "
            "quiet_window_seconds must be positive"
        )
    if (
        numeric_params["selected_block_count_per_afi"]
        > numeric_params["peer_count_per_plane"]
    ):
        raise ValueError("selected block count cannot exceed peers per plane")
    if numeric_params["selected_block_count_per_afi"] < 2:
        raise ValueError("selected_block_count_per_afi must be at least 2")
    if numeric_params["samples_per_block"] > numeric_params["routes_per_block"]:
        raise ValueError("samples per block cannot exceed routes per block")
    if numeric_params["convergence_hard_timeout_seconds"] <= max(
        numeric_params["transition_timeout_seconds"],
        numeric_params["reference_setup_timeout_seconds"],
    ):
        raise ValueError(
            "convergence_hard_timeout_seconds must exceed transition and "
            "reference setup timeouts"
        )


def _bgp_attribute_churn_integer(value: t.Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be an integer")
    try:
        normalized = int(value)
    except (OverflowError, ValueError) as error:
        raise ValueError(f"{field} must be an integer") from error
    if normalized != value:
        raise ValueError(f"{field} must be an integer")
    return normalized


def create_bgp_attribute_churn_step(
    *,
    hostname: str,
    attribute_churn: AttributeChurn,
    poll_interval_seconds: int,
    transition_timeout_seconds: int,
    reference_setup_timeout_seconds: int,
    quiet_window_seconds: int,
    max_lookup_concurrency: int,
    openr_mode: str,
    ibgp_route_next_hop_starts: t.Mapping[str, t.Mapping[str, str]],
    convergence_hard_timeout_seconds: int = 300,
    transient_observation_logging: str = "off",
    description: str | None = None,
) -> Step:
    """Create the audited CICD-EBB-10 dual-stack attribute-churn workflow."""
    churn_params = attribute_churn.to_step_params()
    numeric_params = {
        "peer_count_per_plane": _bgp_attribute_churn_integer(
            churn_params["peer_count_per_plane"], "peer_count_per_plane"
        ),
        "selected_block_count_per_afi": _bgp_attribute_churn_integer(
            churn_params["selected_block_count_per_afi"],
            "selected_block_count_per_afi",
        ),
        "samples_per_block": _bgp_attribute_churn_integer(
            churn_params["samples_per_block"], "samples_per_block"
        ),
        "routes_per_block": _bgp_attribute_churn_integer(
            churn_params["routes_per_block"], "routes_per_block"
        ),
        "duration_seconds": _bgp_attribute_churn_integer(
            churn_params["duration_seconds"], "duration_seconds"
        ),
        "max_iterations": _bgp_attribute_churn_integer(
            churn_params["max_iterations"], "max_iterations"
        ),
        "cadence_seconds": _bgp_attribute_churn_integer(
            churn_params["cadence_seconds"], "cadence_seconds"
        ),
        "geometry_timeout_seconds": _bgp_attribute_churn_integer(
            churn_params["geometry_timeout_seconds"], "geometry_timeout_seconds"
        ),
        "snapshot_timeout_seconds": _bgp_attribute_churn_integer(
            churn_params["snapshot_timeout_seconds"], "snapshot_timeout_seconds"
        ),
        "work_timeout_seconds": _bgp_attribute_churn_integer(
            churn_params["work_timeout_seconds"], "work_timeout_seconds"
        ),
        "cleanup_timeout_seconds": _bgp_attribute_churn_integer(
            churn_params["cleanup_timeout_seconds"], "cleanup_timeout_seconds"
        ),
        "poll_interval_seconds": poll_interval_seconds,
        "transition_timeout_seconds": transition_timeout_seconds,
        "convergence_hard_timeout_seconds": convergence_hard_timeout_seconds,
        "reference_setup_timeout_seconds": reference_setup_timeout_seconds,
        "restore_timeout_seconds": _bgp_attribute_churn_integer(
            churn_params["restore_timeout_seconds"], "restore_timeout_seconds"
        ),
        "ixia_restore_timeout_seconds": _bgp_attribute_churn_integer(
            churn_params["ixia_restore_timeout_seconds"],
            "ixia_restore_timeout_seconds",
        ),
        "cancellation_grace_seconds": _bgp_attribute_churn_integer(
            churn_params["cancellation_grace_seconds"],
            "cancellation_grace_seconds",
        ),
        "quiet_window_seconds": quiet_window_seconds,
        "max_lookup_concurrency": max_lookup_concurrency,
    }
    if "ixia_apply_timeout_seconds" in churn_params:
        numeric_params["ixia_apply_timeout_seconds"] = _bgp_attribute_churn_integer(
            churn_params["ixia_apply_timeout_seconds"],
            "ixia_apply_timeout_seconds",
        )
    if not hostname:
        raise ValueError("hostname must be non-empty")
    scenario_id = churn_params["scenario_id"]
    if not isinstance(scenario_id, str) or not scenario_id:
        raise ValueError("scenario_id must be non-empty")
    if openr_mode not in {"none", "standalone"}:
        raise ValueError("openr_mode must be none or standalone")
    if transient_observation_logging not in {"off", "extended"}:
        raise ValueError("transient_observation_logging must be off or extended")
    _validate_bgp_attribute_churn_geometry(numeric_params)

    params: t.Dict[str, t.Any] = {
        "custom_step_name": "bgp_attribute_churn",
        "scenario_id": scenario_id,
        "hostname": hostname,
        "prefix_pool_names": _normalize_bgp_attribute_churn_pool_names(
            t.cast(
                t.Mapping[str, t.Mapping[str, str]], churn_params["prefix_pool_names"]
            )
        ),
        "attribute_matrix": _normalize_bgp_attribute_churn_matrix(
            t.cast(
                t.Mapping[str, t.Mapping[str, t.Any]],
                churn_params["attribute_matrix"],
            )
        ),
        "openr_mode": openr_mode,
        "ibgp_route_next_hop_starts": {
            afi: dict(planes) for afi, planes in ibgp_route_next_hop_starts.items()
        },
        **numeric_params,
    }
    if "prefix_sources" in churn_params:
        params["prefix_sources"] = {
            afi: dict(source)
            for afi, source in t.cast(
                t.Mapping[str, t.Mapping[str, object]],
                churn_params["prefix_sources"],
            ).items()
        }
    if transient_observation_logging == "extended":
        params["transient_observation_logging"] = transient_observation_logging
    return create_custom_step(
        params_dict=params,
        description=description or "Run audited dual-stack BGP attribute churn",
    )


def create_bgp_longevity_community_churn_step(
    *,
    duration_seconds: int,
    cadence_seconds: int,
    prefix_pool_regex: str = ".*IBGP.*PLANE_4.*",
    community_count: int = 5,
    description: str | None = None,
) -> Step:
    """Create wall-clock bounded CICD-EBB-15 community churn."""
    if prefix_pool_regex != ".*IBGP.*PLANE_4.*":
        raise ValueError(
            "prefix_pool_regex must select the topology-authored EBB Plane-4 iBGP pools"
        )
    numeric = (duration_seconds, cadence_seconds, community_count)
    if any(
        isinstance(value, bool) or not isinstance(value, int) or value <= 0
        for value in numeric
    ):
        raise ValueError("community-churn parameters must be positive integers")
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "bgp_longevity_community_churn",
        "prefix_pool_regex": prefix_pool_regex,
        "community_count": community_count,
        "duration_seconds": duration_seconds,
        "cadence_seconds": cadence_seconds,
    }
    return create_custom_step(
        params_dict=params,
        description=description or "Run wall-clock bounded longevity community churn",
    )


def create_longevity_community_churn_step(
    churn: LongevityCommunityChurn,
    *,
    description: str | None = None,
) -> Step:
    """Lower typed longevity-community intent to the CustomStep boundary."""
    return create_custom_step(
        params_dict={
            "custom_step_name": "bgp_longevity_community_churn",
            **churn.to_step_params(),
        },
        description=description or "Run wall-clock bounded longevity community churn",
    )


def create_bgp_route_storm_step(
    *,
    hostname: str,
    route_storm: RouteStorm,
    description: str | None = None,
) -> Step:
    """Lower typed CICD-EBB-11 route-storm intent to CustomStep."""
    if not hostname:
        raise ValueError("hostname must be non-empty")
    return create_custom_step(
        params_dict={
            "custom_step_name": "bgp_route_storm",
            "hostname": hostname,
            **route_storm.to_step_params(),
        },
        description=description or "Run audited dual-stack BGP route storm",
    )


def _normalize_nhg_storm_geometry(
    inactive_paths_per_afi: int | None,
    target_membership_width: int | None,
) -> tuple[int | None, int | None]:
    if inactive_paths_per_afi is None and target_membership_width is None:
        inactive_paths_per_afi = 3_000
    if (inactive_paths_per_afi is None) == (target_membership_width is None):
        raise ValueError(
            "NHG random storm requires exactly one of inactive_paths_per_afi "
            "or target_membership_width"
        )
    geometry_parameter = (
        target_membership_width
        if target_membership_width is not None
        else inactive_paths_per_afi
    )
    if (
        isinstance(geometry_parameter, bool)
        or not isinstance(geometry_parameter, int)
        or geometry_parameter <= 0
    ):
        raise ValueError(
            "NHG random-storm geometry parameter must be a positive integer"
        )
    return inactive_paths_per_afi, target_membership_width


def create_bgp_nhg_random_storm_step(
    *,
    hostname: str,
    ixia_items_by_afi: t.Mapping[str, t.Mapping[str, t.Any]],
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
    description: str | None = None,
) -> Step:
    """Create the topology-bound CICD-EBB-16 peer-by-prefix random storm.

    `ixia_apply_timeout_seconds` bounds one accepted IXIA ApplyOnTheFly, and
    `ixia_operation_timeout_seconds` bounds one whole IXIA epoch operation.
    Leave them None to keep the step's defaults.

    `entry_stage_prefix_count`, when set, moves the first epoch away from the
    baseline this many prefixes per peer at a time instead of all at once.
    """
    if not hostname:
        raise ValueError("hostname must be non-empty")
    if set(ixia_items_by_afi) != {"ipv4", "ipv6"}:
        raise ValueError("ixia_items_by_afi must contain exactly ipv4 and ipv6")
    required = {
        "logical_device_group",
        "logical_route_advertisement",
        "device_group_item",
        "peer_item",
        "route_item",
        "expected_peer_count",
        "expected_routes_per_peer",
        "target_prefix_count",
    }
    items = {afi: dict(value) for afi, value in ixia_items_by_afi.items()}
    for afi, value in items.items():
        if set(value) != required or any(value[key] in (None, "") for key in required):
            raise ValueError(f"{afi} IXIA item contract is incomplete")
    for key in ("device_group_item", "peer_item", "route_item"):
        names = tuple(str(items[afi][key]) for afi in ("ipv4", "ipv6"))
        if len(set(names)) != len(names):
            raise ValueError(f"{key} must be distinct by AFI")
    expected_route_items = tuple(
        str(items[afi]["route_item"]) for afi in ("ipv4", "ipv6")
    )
    exact_prefix_pool_scope_regex = (
        rf"^(?:{'|'.join(re.escape(name) for name in expected_route_items)})$"
    )
    if (
        prefix_pool_scope_regex is not None
        and prefix_pool_scope_regex != exact_prefix_pool_scope_regex
    ):
        raise ValueError(
            "prefix_pool_scope_regex must exactly select topology route items: "
            f"{exact_prefix_pool_scope_regex!r}"
        )
    inactive_paths_per_afi, target_membership_width = (
        _normalize_nhg_storm_geometry(
            inactive_paths_per_afi,
            target_membership_width,
        )
    )
    numeric = {
        "minimum_distinct_memberships_per_afi": minimum_distinct_memberships_per_afi,
        "minimum_observed_bgp_multiway_memberships": (
            minimum_observed_bgp_multiway_memberships
        ),
        "minimum_paused_fibagent_samples": minimum_paused_fibagent_samples,
        "minimum_confirmed_pause_fap_samples": (
            minimum_confirmed_pause_fap_samples
        ),
        "fibagent_nhg_watermark_high": fibagent_nhg_watermark_high,
        "fibagent_nhg_watermark_low": fibagent_nhg_watermark_low,
        "control_plane_sample_interval_seconds": (
            control_plane_sample_interval_seconds
        ),
        "control_plane_read_timeout_seconds": control_plane_read_timeout_seconds,
        "minimum_changed_paths_per_epoch": minimum_changed_paths_per_epoch,
        "epoch_count": epoch_count,
        "epoch_interval_seconds": epoch_interval_seconds,
    }
    if any(isinstance(value, bool) or not isinstance(value, int) or value <= 0 for value in numeric.values()):
        raise ValueError("NHG random-storm numeric parameters must be positive integers")
    if (
        fibagent_nhg_watermark_low > fibagent_nhg_watermark_high
        or fibagent_nhg_watermark_high > (1 << 31) - 1
    ):
        raise ValueError(
            "FibAgentBgp NHG watermarks require low <= high <= INT32_MAX"
        )
    if (
        minimum_observed_bgp_multiway_memberships
        < fibagent_nhg_watermark_high + 1
    ):
        raise ValueError(
            "minimum_observed_bgp_multiway_memberships must be >= "
            "fibagent_nhg_watermark_high + 1"
        )
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError("NHG random-storm seed must be an integer")
    if not isinstance(enable_control_plane_validation, bool):
        raise ValueError("enable_control_plane_validation must be a boolean")
    staged_restore: dict[str, int] = {}
    if restoration_stage_prefix_count is not None:
        if (
            isinstance(restoration_stage_prefix_count, bool)
            or not isinstance(restoration_stage_prefix_count, int)
            or restoration_stage_prefix_count <= 0
        ):
            raise ValueError("restoration_stage_prefix_count must be a positive integer")
        staged_restore["restoration_stage_prefix_count"] = (
            restoration_stage_prefix_count
        )
    if fibagent_restart_after_epoch is not None:
        if (
            isinstance(fibagent_restart_after_epoch, bool)
            or not isinstance(fibagent_restart_after_epoch, int)
            or not 0 < fibagent_restart_after_epoch < epoch_count
        ):
            raise ValueError(
                "fibagent_restart_after_epoch must be a positive integer below "
                "epoch_count"
            )
        staged_restore["fibagent_restart_after_epoch"] = fibagent_restart_after_epoch
    if entry_stage_prefix_count is not None:
        if (
            isinstance(entry_stage_prefix_count, bool)
            or not isinstance(entry_stage_prefix_count, int)
            or entry_stage_prefix_count <= 0
        ):
            raise ValueError("entry_stage_prefix_count must be a positive integer")
        staged_restore["entry_stage_prefix_count"] = entry_stage_prefix_count
    ixia_budgets = {
        key: value
        for key, value in (
            ("ixia_apply_timeout_seconds", ixia_apply_timeout_seconds),
            ("ixia_operation_timeout_seconds", ixia_operation_timeout_seconds),
        )
        if value is not None
    }
    if any(
        isinstance(value, bool) or not isinstance(value, int) or value <= 0
        for value in ixia_budgets.values()
    ):
        raise ValueError("NHG random-storm IXIA budgets must be positive integers")
    if (
        ixia_apply_timeout_seconds is not None
        and ixia_operation_timeout_seconds is not None
        and ixia_operation_timeout_seconds <= ixia_apply_timeout_seconds
    ):
        raise ValueError(
            "ixia_operation_timeout_seconds must exceed ixia_apply_timeout_seconds"
        )
    return create_custom_step(
        params_dict={
            "custom_step_name": "bgp_nhg_random_storm",
            "hostname": hostname,
            "ixia_items_by_afi": items,
            "prefix_pool_scope_regex": exact_prefix_pool_scope_regex,
            "seed": seed,
            "inactive_paths_per_afi": inactive_paths_per_afi,
            "target_membership_width": target_membership_width,
            "enable_control_plane_validation": enable_control_plane_validation,
            **numeric,
            **staged_restore,
            **ixia_budgets,
        },
        description=description or "Run seeded dual-stack peer-by-prefix NHG storm",
    )


def create_bgp_multipath_oscillation_step(
    *,
    hostname: str,
    ipv4_peer_regex: str,
    ipv6_peer_regex: str,
    ipv4_session_count: int,
    ipv6_session_count: int,
    test_duration_seconds: int,
    oscillation_interval_seconds: int,
    min_peers_to_stop: int,
    max_peers_to_stop: int,
    cycle_count: int | None = None,
    expected_min_baseline_width: int | None = None,
    expected_max_baseline_width: int | None = None,
    min_multipath_width: int | None = None,
    prefix_subnets: t.Sequence[str] | None = None,
    probe_prefixes_per_afi: int = 2,
    poll_interval_seconds: float = 5,
    stable_sample_count: int = 2,
    bgp_read_timeout_seconds: float = 30,
    description: str | None = None,
) -> Step:
    """Create the path-aware CICD-EBB-09 multipath workflow."""
    if not hostname or not ipv4_peer_regex or not ipv6_peer_regex:
        raise ValueError("hostname and both IXIA peer regexes must be non-empty")
    params: dict[str, t.Any] = {
        "custom_step_name": "bgp_multipath_oscillation",
        "hostname": hostname,
        "ipv4_peer_regex": ipv4_peer_regex,
        "ipv6_peer_regex": ipv6_peer_regex,
        "ipv4_session_count": ipv4_session_count,
        "ipv6_session_count": ipv6_session_count,
        "test_duration_seconds": test_duration_seconds,
        "oscillation_interval_seconds": oscillation_interval_seconds,
        "min_peers_to_stop": min_peers_to_stop,
        "max_peers_to_stop": max_peers_to_stop,
        "expected_min_baseline_width": expected_min_baseline_width,
        "expected_max_baseline_width": expected_max_baseline_width,
        "min_multipath_width": min_multipath_width,
        "prefix_subnets": list(prefix_subnets or ()),
        "probe_prefixes_per_afi": probe_prefixes_per_afi,
        "poll_interval_seconds": poll_interval_seconds,
        "stable_sample_count": stable_sample_count,
        "bgp_read_timeout_seconds": bgp_read_timeout_seconds,
    }
    if cycle_count is not None:
        params["cycle_count"] = cycle_count
    return create_custom_step(
        params_dict=params,
        description=description or "Run path-aware dual-stack multipath oscillation",
    )


def create_multipath_churn_step(
    churn: MultipathChurn,
    *,
    description: str | None = None,
) -> Step:
    """Lower typed multipath churn intent to the CustomStep boundary."""
    return create_custom_step(
        params_dict={
            "custom_step_name": "bgp_multipath_oscillation",
            **churn.to_step_params(),
        },
        description=description or "Run path-aware dual-stack multipath oscillation",
    )


def create_openr_scale_injection_step(
    helper_name: str,
    dut_name: str,
    dut_host: str,
    num_spines: int,
    num_leaves: int,
    dut_role: str = "leaf",
    dut_port: int = 2018,
    simulate_neighbors: bool = False,
    verify_routes: bool = False,
    remote_path: str = "/mnt/flash/scale_test_server",
    forbidden_dut_hosts: t.Optional[t.List[str]] = None,
    topology_type: t.Optional[str] = None,
    num_prefixes_per_node: t.Optional[int] = None,
    generate_ipv4_prefixes: bool = False,
    num_sites: t.Optional[int] = None,
    num_super_spines: t.Optional[int] = None,
    prefix_seed: t.Optional[int] = None,
    extra_flags: t.Optional[t.List[str]] = None,
    run_duration_sec: t.Optional[int] = None,
    run_timeout_sec: int = 240,
    require_reachable: bool = True,
    require_binary_present: bool = True,
    restart_openr: bool = False,
    openr_ready_timeout_sec: t.Optional[int] = None,
    expected_updated_key_vals_delta: t.Optional[int] = None,
    jq_var_prefix: str = "openr_scale",
    area: t.Optional[str] = None,
    areas: t.Optional[str] = None,
    background: bool = False,
    background_log_path: t.Optional[str] = None,
    background_ready_timeout_sec: t.Optional[int] = None,
    interfaces: t.Optional[t.Sequence[str]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Run the Open/R ``scale_test_server`` injector on ``helper_name``.

    Injects a synthetic fabric into ``dut_name``'s KvStore and fails when the
    DUT received fewer key-values than the fabric should have sent.
    ``kvstore.received_key_vals`` is sampled from the DUT's own Open/R over
    Thrift immediately before and after the injector runs; the injector's own
    report of what it sent is exactly the number a policed path invalidates, so
    it is never the source. ``kvstore.updated_key_vals`` is required and logged
    over the same window by default. ``expected_updated_key_vals_delta`` opts into
    exact equality for a KvStore-merge test with a clean-store precondition.

    Also publishes what was injected, as jq variables for
    ``create_openr_kvstore_keys_check``:

    * ``<jq_var_prefix>_expected_nodes`` -- the synthetic node names the
      injector builds, derived from the same topology flags this step passes to
      it. The DUT replaces index 0 of its own role, so that name is excluded.
    * ``<jq_var_prefix>_prefixes_per_node`` -- how many ``prefix:`` keys each of
      those nodes must have.
    * ``<jq_var_prefix>_expected_keys_sent``,
      ``<jq_var_prefix>_expected_node_count`` and
      ``<jq_var_prefix>_pre_injection_counts`` -- diagnostics for the run log.

    The expectation is derived from the command line rather than read out of the
    injector's output. The only count the binary reports before injecting is its
    *generated* topology, logged before the DUT replaces a node, so it is high
    by ``1 + num_prefixes_per_node`` and can never be the expectation.

    Args:
        helper_name: device running the injector. The binary is expected to be
            pre-staged at ``remote_path``; this step never builds, copies or
            removes it.
        dut_name: device running real Open/R, whose KvStore is measured.
        dut_host: address the injector connects to. MUST be the DUT's inband
            address -- the mgmt path is control-plane policed and resets the
            large ``adj:`` requests mid-flight.
        forbidden_dut_hosts: addresses that must never be used as ``dut_host``.
            List the DUT's mgmt address here to make that mistake fail loudly.
        num_spines / num_leaves: fabric size. 64/40 is the BBF-representative
            point: the target fabric is 99 nodes (64 spines + 31 data leaves +
            4 control leaves), and per-leaf adjacency count is driven by spine
            count x links-per-spine, so 64 spines makes a leaf DUT exactly
            representative while leaf count only scales fabric size.
        dut_role: ``leaf`` (neighbors are spines) or ``spine``.
        simulate_neighbors: run SparkFaker as well as KvStore injection.
            Defaults to False: Spark simulation needs a VLAN trunk between the
            helper and the DUT.
        verify_routes: have the injector wait for the DUT to compute routes.
            Defaults to False -- this test gates on key-values reaching the
            DUT's KvStore, not on route computation or FIB programming.
        run_duration_sec: how long the injector serves the fabric before
            exiting. The injected keys outlive it, so this only has to cover the
            injection itself.
        run_timeout_sec: cap on the foreground command; must exceed
            ``run_duration_sec``. The device command channel gives up near 300s.
        require_binary_present: verify ``test -x remote_path`` on the helper
            before injecting, so a missing pre-staged binary fails as a setup
            problem rather than as an empty injector run.
        restart_openr: cycle Open/R on the DUT before injecting. Defaults to
            False. The gate measures key-values received across the injection,
            which is independent of what the store already holds, and a
            restart's full sync from the peer inflates that same counter. Open/R
            on EOS is a configured daemon, so this is ``daemon Openr`` /
            ``shutdown`` then ``no shutdown``, verified from both sides via
            Open/R's own Thrift interface.
        openr_ready_timeout_sec: budget for Open/R to serve Thrift again after
            the restart. Observed cost to INITIALIZED is ~26s.
        expected_updated_key_vals_delta: optional exact increase required from
            ``kvstore.updated_key_vals.sum``. Omitted by default so existing
            Test 2 serialization and diagnostic-only behavior remain unchanged.
        prefix_seed: derive each node's prefixes from
            ``(prefix_seed, node, index)`` instead of drawing them at random,
            which makes the injected ``prefix:`` key names computable off-box
            and lets a check assert them by name. 0 or omitted keeps the
            historical random behaviour. Published as
            ``{jq_var_prefix}_prefix_seed``.
        generate_ipv4_prefixes: ask the injector to append one IPv4 /32 prefix
            for every IPv6 /128 prefix. Defaults to False.
        area: restrict key accounting to one KvStore area. Read side only --
            it scopes what the step counts, and does not reach the injector.
        areas: comma-separated area names for the injector's ``--areas``. Two or
            more replicate the topology into each area and patch the DUT in as an
            ABR; the binary treats one name as single-area. Distinct from
            ``area``, which only scopes counting.
        background: leave the finite-duration injector running while later Steps
            disrupt the physical test link. Foreground behavior remains the default.
        background_log_path: absolute helper path used to capture detached injector
            output. Required when ``background`` is true.
        background_ready_timeout_sec: readiness budget for the detached injector.
        interfaces: EOS interfaces used by SparkFaker. Required when
            simulate_neighbors is true.
    """
    if num_spines <= 0 or num_leaves <= 0:
        raise ValueError(
            f"num_spines and num_leaves must be positive, got "
            f"{num_spines} and {num_leaves}"
        )
    if dut_role not in ("leaf", "spine"):
        raise ValueError(f"dut_role must be 'leaf' or 'spine', got {dut_role!r}")
    if (
        expected_updated_key_vals_delta is not None
        and expected_updated_key_vals_delta < 0
    ):
        raise ValueError(
            "expected_updated_key_vals_delta must be non-negative, got "
            f"{expected_updated_key_vals_delta}"
        )
    if background and not background_log_path:
        raise ValueError("background_log_path is required in background mode")
    if (
        background_ready_timeout_sec is not None
        and background_ready_timeout_sec <= 0
    ):
        raise ValueError("background_ready_timeout_sec must be positive")
    if simulate_neighbors and not interfaces:
        raise ValueError("interfaces is required when simulate_neighbors is true")
    if interfaces is not None and any(not interface for interface in interfaces):
        raise ValueError("interfaces must contain only nonempty names")

    params: t.Dict[str, t.Any] = {
        "custom_step_name": "openr_scale_injection",
        "helper_name": helper_name,
        "dut_name": dut_name,
        "dut_host": dut_host,
        "dut_port": dut_port,
        "num_spines": num_spines,
        "num_leaves": num_leaves,
        "dut_role": dut_role,
        "simulate_neighbors": simulate_neighbors,
        "verify_routes": verify_routes,
        "remote_path": remote_path,
        "run_timeout_sec": run_timeout_sec,
        "require_reachable": require_reachable,
        "require_binary_present": require_binary_present,
        "restart_openr": restart_openr,
        "jq_var_prefix": jq_var_prefix,
    }
    if generate_ipv4_prefixes:
        params["generate_ipv4_prefixes"] = True
    if background:
        params["background"] = True
    for key, value in (
        ("forbidden_dut_hosts", forbidden_dut_hosts),
        ("topology_type", topology_type),
        ("num_prefixes_per_node", num_prefixes_per_node),
        ("num_sites", num_sites),
        ("num_super_spines", num_super_spines),
        ("prefix_seed", prefix_seed),
        ("extra_flags", extra_flags),
        ("run_duration_sec", run_duration_sec),
        ("openr_ready_timeout_sec", openr_ready_timeout_sec),
        ("expected_updated_key_vals_delta", expected_updated_key_vals_delta),
        ("area", area),
        ("areas", areas),
        ("background_log_path", background_log_path),
        ("background_ready_timeout_sec", background_ready_timeout_sec),
        ("interfaces", list(interfaces) if interfaces is not None else None),
    ):
        if value is not None:
            params[key] = value

    return create_custom_step(
        params_dict=params,
        description=description
        or (
            f"Inject {num_spines}-spine/{num_leaves}-leaf Open/R topology into "
            f"{dut_name} KvStore from {helper_name}"
        ),
    )


def create_openr_scale_performance_step(
    dut_name: str,
    profile: str,
    phase: str,
    state_key: str,
    action: t.Literal["start", "validate", "cleanup"],
) -> Step:
    """Create one side of an Open/R scale performance bracket."""
    if action not in {"start", "validate", "cleanup"}:
        raise ValueError(f"Unsupported performance action {action!r}")
    if not profile or not dut_name or not phase or not state_key:
        raise ValueError("performance step requires a profile, DUT, phase, and state key")
    return create_custom_step(
        params_dict={
            "custom_step_name": "openr_scale_performance",
            "action": action,
            "dut_name": dut_name,
            "profile": profile,
            "phase": phase,
            "state_key": state_key,
        },
        description=f"{action.title()} Open/R scale performance {phase} on {dut_name}",
    )


def create_openr_fibagent_pause_step(
    dut_name: str,
    pause_seconds: float = 1.0,
    metric_increments: t.Optional[t.List[t.Dict[str, t.Any]]] = None,
    metric_interval_seconds: float = 0.0,
    agent: str = "FibAgent",
    description: t.Optional[str] = None,
) -> Step:
    """Freeze an EOS daemon (FibAgent by default) with SIGSTOP.

    While the daemon is frozen, each ``metric_increments`` entry
    (``{"interfaces": [...], "increment": N}``, 0 clears) is applied through
    Open/R's ctrl Thrift API, ``metric_interval_seconds`` apart; the daemon
    stays frozen ``pause_seconds`` longer, then gets SIGCONT. Fails if the
    daemon's PID or start time changed.
    """
    params_dict: t.Dict[str, t.Any] = {
        "custom_step_name": "openr_fibagent_pause",
        "dut_name": dut_name,
        "agent": agent,
        "pause_seconds": pause_seconds,
    }
    if metric_increments:
        params_dict["metric_increments"] = metric_increments
        params_dict["metric_interval_seconds"] = metric_interval_seconds
    return create_custom_step(
        params_dict=params_dict,
        description=description or f"Pause {agent} on {dut_name}",
    )


def create_openr_fib_pause_validation_step(
    dut_name: str,
    action: t.Literal["ready", "start", "validate", "burst_start", "burst_check"],
    state_key: str = "fibagent_pause",
    max_thrift_failures: int = 0,
    max_sync_fib_calls: int = 0,
    min_route_updates: int = 1,
    max_route_updates: t.Optional[int] = None,
    timeout_seconds: int = 120,
    expected_routes: t.Optional[int] = None,
    allowed_interfaces: t.Optional[t.List[str]] = None,
    threshold_profile: t.Optional[str] = None,
) -> Step:
    """Bracket FibAgent pauses with Open/R Fib counter and programming checks.

    ``ready`` waits until Open/R holds ``expected_routes`` routes, FibAgent has
    programmed all of them, and every next hop is on ``allowed_interfaces``.
    ``burst_start``/``burst_check`` bracket one pause: ``burst_check`` waits for
    recovery, checks EOS, and gates the burst on the configerator threshold
    ``threshold_profile`` (default ``fibagent_pause``): CPU, RSS, FibAgent route
    sets per stall, and backlog drain time.
    ``start`` records the Open/R Fib counters. ``validate`` waits until
    ``fib.synced`` is 1 and FibAgent has programmed every Open/R route, then
    asserts the thrift-failure and syncFib deltas stay within bounds and that at
    least ``min_route_updates`` (and, when set, at most ``max_route_updates``)
    route updates reached FibAgent.
    """
    if action not in {"ready", "start", "validate", "burst_start", "burst_check"}:
        raise ValueError(f"Unsupported Open/R FIB pause validation action {action!r}")
    if action in {"ready", "burst_check"} and expected_routes is None:
        raise ValueError(f"{action} requires expected_routes")
    params_dict: t.Dict[str, t.Any] = {
        "custom_step_name": "openr_fib_pause_validation",
        "action": action,
        "dut_name": dut_name,
        "state_key": state_key,
        "max_thrift_failures": max_thrift_failures,
        "max_sync_fib_calls": max_sync_fib_calls,
        "min_route_updates": min_route_updates,
        "timeout_seconds": timeout_seconds,
    }
    if max_route_updates is not None:
        params_dict["max_route_updates"] = max_route_updates
    if threshold_profile is not None:
        params_dict["threshold_profile"] = threshold_profile
    if expected_routes is not None:
        params_dict["expected_routes"] = expected_routes
        params_dict["allowed_interfaces"] = allowed_interfaces or []
    return create_custom_step(
        params_dict=params_dict,
        description=f"{action.title()} Open/R FIB pause validation on {dut_name}",
    )


def create_openr_update_loss_validation_step(
    dut_name: str,
    action: t.Literal["ready", "validate"],
    state_key: str = "update_loss",
    timeout_seconds: int = 600,
    min_moved_prefixes: int = 1,
    stimulus_cmd: t.Optional[str] = None,
    metric_interfaces: t.Optional[t.List[str]] = None,
) -> Step:
    """Bracket a FibAgent stall with Decision/Fib/EOS value comparison.

    ``ready`` waits for a stable programmed fabric and snapshots the baseline
    per-prefix Decision/Fib/EOS state. ``validate`` fails when Decision moved
    (stimulus landed) but Fib or EOS kept stale values -- a route update lost
    in the Decision->Fib queue -- and also fails when Decision never moved
    (broken stimulus). ``stimulus_cmd`` is echoed into the failure evidence.
    Open/R link-metric increments on ``metric_interfaces`` are cleared before
    ``ready`` and after ``validate``.
    """
    if action not in {"ready", "validate"}:
        raise ValueError(f"Unsupported Open/R update-loss action {action!r}")
    params_dict: t.Dict[str, t.Any] = {
        "custom_step_name": "openr_update_loss_validation",
        "action": action,
        "dut_name": dut_name,
        "state_key": state_key,
        "timeout_seconds": timeout_seconds,
        "min_moved_prefixes": min_moved_prefixes,
    }
    if stimulus_cmd is not None:
        params_dict["stimulus_cmd"] = stimulus_cmd
    if metric_interfaces:
        params_dict["metric_interfaces"] = metric_interfaces
    return create_custom_step(
        params_dict=params_dict,
        description=f"{action.title()} Open/R update-loss validation on {dut_name}",
    )


def create_openr_scale_performance_cleanup_step(
    dut_name: str,
    profile: str,
    phase: str,
    state_key: str,
) -> Step:
    """Remove one exact performance bracket state during playbook cleanup."""
    if not profile or not dut_name or not phase or not state_key:
        raise ValueError("performance cleanup requires a profile, DUT, phase, and state key")
    return create_custom_step(
        params_dict={
            "custom_step_name": "openr_scale_performance_cleanup",
            "action": "cleanup",
            "dut_name": dut_name,
            "profile": profile,
            "phase": phase,
            "state_key": state_key,
        },
        description=f"Cleanup Open/R scale performance {phase} on {dut_name}",
    )



def create_openr_scale_cold_boot_step(
    *,
    action: t.Literal[
        "baseline", "mark_reboot", "activate", "recover", "finalize", "cleanup"
    ],
    dut_name: str,
    helper_name: str,
    num_spines: int,
    num_leaves: int,
    num_control_nodes: int,
    num_sites: int,
    prefixes_per_node: int,
    prefix_seed: int,
    dut_role: t.Literal["leaf", "spine"],
    area: str,
    interface: str,
    scale_interfaces: t.Sequence[str],
    injector_jq_var_prefix: str = "openr_scale",
    state_key: str = "openr_scale_dut_cold_boot",
    profile: str = "cold_boot_64_256_leaf",
    poll_interval_seconds: float = 1.0,
    baseline_timeout_seconds: float = 120.0,
    memory_settle_seconds: float = 60.0,
) -> Step:
    """Create one phase of full-fabric DUT cold-boot validation.

    ``memory_settle_seconds`` after recovery, Open/R memory warnings are
    reported but not gated; crashes and allocation failures always are.
    """
    if action not in {
        "baseline",
        "mark_reboot",
        "activate",
        "recover",
        "finalize",
        "cleanup",
    }:
        raise ValueError(f"unsupported cold-boot action {action!r}")
    if not all(
        (
            dut_name,
            helper_name,
            area,
            interface,
            injector_jq_var_prefix,
            state_key,
            profile,
        )
    ):
        raise ValueError("cold-boot step names, area, state key, and profile are required")
    if not scale_interfaces or any(not interface for interface in scale_interfaces):
        raise ValueError("cold-boot scale interfaces must be nonempty")
    if dut_role not in {"leaf", "spine"}:
        raise ValueError(f"unsupported DUT role {dut_role!r}")
    if min(num_spines, num_leaves, prefixes_per_node, prefix_seed) <= 0:
        raise ValueError("cold-boot topology counts and prefix seed must be positive")
    if min(num_control_nodes, num_sites) < 0:
        raise ValueError("cold-boot topology counts must be nonnegative")
    if poll_interval_seconds <= 0:
        raise ValueError("poll_interval_seconds must be positive")
    if baseline_timeout_seconds <= 0:
        raise ValueError("baseline_timeout_seconds must be positive")
    if memory_settle_seconds < 0:
        raise ValueError("memory_settle_seconds must be nonnegative")
    return create_custom_step(
        params_dict={
            "custom_step_name": "openr_scale_cold_boot",
            "action": action,
            "dut_name": dut_name,
            "helper_name": helper_name,
            "num_spines": num_spines,
            "num_leaves": num_leaves,
            "num_control_nodes": num_control_nodes,
            "num_sites": num_sites,
            "prefixes_per_node": prefixes_per_node,
            "prefix_seed": prefix_seed,
            "dut_role": dut_role,
            "area": area,
            "interface": interface,
            "scale_interfaces": list(scale_interfaces),
            "injector_jq_var_prefix": injector_jq_var_prefix,
            "state_key": state_key,
            "profile": profile,
            "poll_interval_seconds": poll_interval_seconds,
            "baseline_timeout_seconds": baseline_timeout_seconds,
            "memory_settle_seconds": memory_settle_seconds,
        },
        description=f"{action.title()} Open/R full-fabric DUT cold boot on {dut_name}",
    )


def create_openr_scale_kvstore_state_step(  # noqa: C901
    dut_name: str,
    seeds: t.Sequence[int],
    num_spines: int,
    num_leaves: int,
    num_control_nodes: int,
    num_sites: int,
    ecmp_width: int,
    prefixes_per_node: int,
    dut_role: t.Literal["leaf", "spine"],
    area: str,
    generate_ipv4_prefixes: bool = False,
    checkpoint: t.Literal["single", "after_a", "after_b"] = "single",
    state_key: str | None = None,
    retry_count: int = 6,
    retry_delay_seconds: float = 5.0,
    adjacency_batch_size: int = 16,
    prefix_batch_size: int = 500,
    enforce_production_counts: bool = True,
    exact_scope: bool = False,
    dut_neighbor_interfaces: t.Mapping[str, str] | None = None,
) -> Step:
    """Create a semantic KvStore validation barrier for one or two injections."""
    expected_seed_count = {"single": 1, "after_a": 1, "after_b": 2}.get(checkpoint)
    if expected_seed_count is None:
        raise ValueError(f"Unsupported checkpoint {checkpoint!r}")
    if len(seeds) != expected_seed_count or any(
        not isinstance(seed, int) or isinstance(seed, bool) or seed <= 0
        for seed in seeds
    ):
        raise ValueError(
            f"{checkpoint} requires exactly {expected_seed_count} positive integer "
            f"seed(s), got {seeds!r}"
        )
    if len(set(seeds)) != len(seeds):
        raise ValueError(f"seeds must be distinct positive integers, got {seeds!r}")
    if not dut_name or not area:
        raise ValueError("dut_name and area must be nonempty")
    if dut_role not in {"leaf", "spine"}:
        raise ValueError(f"dut_role must be 'leaf' or 'spine', got {dut_role!r}")
    if checkpoint == "single" and state_key is not None:
        raise ValueError("single must not include state_key")
    if checkpoint != "single" and (not isinstance(state_key, str) or not state_key):
        raise ValueError(f"{checkpoint} requires nonempty state_key")
    if not isinstance(enforce_production_counts, bool):
        raise ValueError("enforce_production_counts must be a boolean")
    if not isinstance(generate_ipv4_prefixes, bool):
        raise ValueError("generate_ipv4_prefixes must be a boolean")
    if not isinstance(exact_scope, bool):
        raise ValueError("exact_scope must be a boolean")
    if checkpoint != "single" and enforce_production_counts and dut_role != "leaf":
        raise ValueError("production KvStore counts require dut_role='leaf'")
    if (
        min(num_spines, num_leaves, ecmp_width, adjacency_batch_size, prefix_batch_size)
        <= 0
    ):
        raise ValueError("spines, leaves, ECMP width, and batch sizes must be positive")
    if min(num_control_nodes, num_sites, prefixes_per_node, retry_count) < 0:
        raise ValueError("counts and retry_count must be nonnegative")
    if retry_delay_seconds < 0:
        raise ValueError("retry_delay_seconds must be nonnegative")
    if dut_neighbor_interfaces is not None and (
        not dut_neighbor_interfaces
        or any(
            not isinstance(node, str)
            or not node
            or not isinstance(interface, str)
            or not interface
            for node, interface in dut_neighbor_interfaces.items()
        )
    ):
        raise ValueError(
            "dut_neighbor_interfaces must be a nonempty string mapping"
        )

    params: dict[str, t.Any] = {
        "custom_step_name": "openr_scale_kvstore_state",
        "dut_name": dut_name,
        "seeds": list(seeds),
        "num_spines": num_spines,
        "num_leaves": num_leaves,
        "num_control_nodes": num_control_nodes,
        "num_sites": num_sites,
        "ecmp_width": ecmp_width,
        "prefixes_per_node": prefixes_per_node,
        "dut_role": dut_role,
        "area": area,
        "checkpoint": checkpoint,
        "retry_count": retry_count,
        "retry_delay_seconds": retry_delay_seconds,
        "adjacency_batch_size": adjacency_batch_size,
        "prefix_batch_size": prefix_batch_size,
    }
    if generate_ipv4_prefixes:
        params["generate_ipv4_prefixes"] = True
    if exact_scope:
        params["exact_scope"] = True
    if checkpoint != "single":
        params.update(
            action="validate",
            state_key=state_key,
            enforce_production_counts=enforce_production_counts,
        )
    if dut_neighbor_interfaces is not None:
        params["dut_neighbor_interfaces"] = dict(dut_neighbor_interfaces)
    return create_custom_step(
        params_dict=params,
        description=f"Validate Open/R scale KvStore state {checkpoint} on {dut_name}",
    )


def create_openr_scale_kvstore_state_cleanup_step(state_key: str) -> Step:
    """Create an idempotent runner-local fingerprint cleanup step."""
    if not state_key:
        raise ValueError("state_key must be nonempty")
    return create_custom_step(
        params_dict={
            "custom_step_name": "openr_scale_kvstore_state_cleanup",
            "state_key": state_key,
        },
        description="Clear Open/R scale KvStore fingerprint state",
    )


def create_snapshot_bgp_sent_route_counts_step(
    hostname: str,
    snapshot_key: str,
    peer_addrs: t.Optional[t.List[str]] = None,
    peer_group_filter: t.Optional[str] = None,
    peer_parent_prefixes: t.Optional[t.List[str]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Snapshot ``postpolicy_sent_prefix_count`` for a set of BGP peers on the
    DUT, tagged with ``snapshot_key`` for later look-up by
    ``create_verify_bgp_sent_route_count_delta_step``. Backs the spec-loyal
    "storm delivery" gate for BGP++ UG backpressure tests -- the check asserts
    that peer receive-counts grew by at least ``storm_prefix_count`` between
    snapshot and verify, independent of whatever baseline RIB fanout the DUT
    is doing.

    Peers are selected by ONE of: ``peer_parent_prefixes`` (subnets — every
    session whose peer address falls inside one, AFI-specific; the reliable way
    to scope to a whole AFI update group on bag011, where the per-session
    peer-group field is not the AFI peer-group name), ``peer_group_filter`` (a
    peer-group substring, for testbeds that expose it per session), or explicit
    ``peer_addrs``. At least one must be supplied; if more than one is set they
    are resolved by precedence (peer_parent_prefixes > peer_group_filter >
    peer_addrs), so pass just the one you intend.

    Args:
        hostname: Device hostname (bgpcpp source of truth).
        snapshot_key: Unique key across the playbook; the matching verify step
            must use the same string.
        peer_addrs: Peer IPs to snapshot.
        peer_group_filter: Peer-group substring to snapshot every member of.
        peer_parent_prefixes: Subnets; snapshot every peer whose address is in
            one (e.g. the iBGP v4 plane /16s or v6 plane /80s).
        description: Optional custom description.
    """
    if (
        peer_addrs is None
        and peer_group_filter is None
        and peer_parent_prefixes is None
    ):
        raise ValueError(
            "create_snapshot_bgp_sent_route_counts_step: pass peer_addrs, "
            "peer_group_filter, or peer_parent_prefixes"
        )
    if description is None:
        _who = (
            f"peers under {peer_parent_prefixes}"
            if peer_parent_prefixes
            else (
                f"peer-group ~{peer_group_filter!r}"
                if peer_group_filter
                else f"{len(peer_addrs or [])} peer(s)"
            )
        )
        description = (
            f"Snapshot BGP sent-count for {_who} on {hostname} (key={snapshot_key})"
        )
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "snapshot_bgp_sent_route_counts",
        "hostname": hostname,
        "snapshot_key": snapshot_key,
    }
    if peer_addrs is not None:
        params["peer_addrs"] = list(peer_addrs)
    if peer_group_filter is not None:
        params["peer_group_filter"] = peer_group_filter
    if peer_parent_prefixes is not None:
        params["peer_parent_prefixes"] = list(peer_parent_prefixes)
    return create_custom_step(params_dict=params, description=description)


def create_snapshot_bgp_dut_best_path_as_path_step(
    hostname: str,
    snapshot_key: str,
    test_prefix_parents: t.List[str],
    discriminator_asn: int,
    expected_prefix_count: int,
    test_prefix_length: t.Optional[int] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Baseline the DUT's selected best-path AS-PATH for the 2.9.1 test prefixes
    while ONLY the loser set is advertised, so the paired
    ``create_verify_bgp_dut_best_path_as_path_converged_step`` can assert
    convergence to the winner without hard-coding absolute AS-PATH values.

    Records, per test prefix, the count of ``discriminator_asn`` in the DUT
    Loc-RIB best path (uniform at baseline). Reads the RIB (Loc-RIB / best-path
    selection), which is correct under Update Group -- unlike adj-RIB-out
    (T271301144) -- and needs no BGP flap.

    Args:
        hostname: DUT hostname (bgpcpp source of truth).
        snapshot_key: Unique key; the matching verify step must reuse it.
        test_prefix_parents: CIDRs the test prefixes fall under (e.g. the /15
            covering the 500 competing /24s).
        discriminator_asn: ASN whose occurrence-count distinguishes the sets (the
            loser prepends it N more times than the winner).
        expected_prefix_count: number of test prefixes expected in the RIB.
        description: Optional custom description.
    """
    if not test_prefix_parents:
        raise ValueError(
            "create_snapshot_bgp_dut_best_path_as_path_step: test_prefix_parents "
            "must be non-empty"
        )
    if description is None:
        description = (
            f"Baseline DUT best-path AS{discriminator_asn} count for "
            f"{expected_prefix_count} test prefixes on {hostname} "
            f"(key={snapshot_key})"
        )
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "snapshot_bgp_dut_best_path_as_path",
        "hostname": hostname,
        "snapshot_key": snapshot_key,
        "test_prefix_parents": list(test_prefix_parents),
        "discriminator_asn": int(discriminator_asn),
        "expected_prefix_count": int(expected_prefix_count),
    }
    if test_prefix_length is not None:
        params["test_prefix_length"] = int(test_prefix_length)
    return create_custom_step(params_dict=params, description=description)


def create_verify_bgp_dut_best_path_as_path_converged_step(
    hostname: str,
    snapshot_key: str,
    test_prefix_parents: t.List[str],
    discriminator_asn: int,
    expected_prefix_count: int,
    expected_as_path_delta: int = 3,
    tolerance: int = 0,
    expected_fail: bool = False,
    expected_fail_reason: t.Optional[str] = None,
    test_prefix_length: t.Optional[int] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Strict criterion-1 for 2.9.1: assert the DUT converged EVERY test prefix's
    best path to the winner set (best-path AS-PATH ``discriminator_asn`` count ==
    baseline - ``expected_as_path_delta``). Any prefix still at the baseline count
    is reported as stuck on the loser (best-path change did not complete /
    split-brain). Raises ``TestCaseFailure`` if more than ``tolerance`` prefixes
    violate, or if the baseline snapshot is missing / test prefixes are absent
    (never vacuous).

    SCOPE: this verifies the DUT best-path SELECTION converged to the winner for
    every prefix (read from Loc-RIB). Under Update Group the DUT distributes that
    one best path to all group members by construction; it does NOT independently
    read each peer, so a per-peer split-brain (DUT selects the winner but fails to
    re-advertise it to a member) is out of scope pending the deferred per-peer
    reader (T271301144).

    Requires the paired ``create_snapshot_bgp_dut_best_path_as_path_step`` to have
    run earlier under the same ``snapshot_key``.

    Args:
        hostname: DUT hostname (bgpcpp source of truth).
        snapshot_key: must match the paired snapshot step.
        test_prefix_parents: CIDRs the test prefixes fall under.
        discriminator_asn: ASN whose occurrence-count distinguishes the sets.
        expected_prefix_count: number of test prefixes expected in the RIB.
        expected_as_path_delta: extra ``discriminator_asn`` prepends the loser
            carries vs the winner (2.9.1 Set A prepends it 3 more times).
        tolerance: prefixes allowed to violate before failing.
        expected_fail / expected_fail_reason: XFAIL handling.
        description: Optional custom description.
    """
    if not test_prefix_parents:
        raise ValueError(
            "create_verify_bgp_dut_best_path_as_path_converged_step: "
            "test_prefix_parents must be non-empty"
        )
    if description is None:
        description = (
            f"Verify DUT converged {expected_prefix_count} test prefixes to the "
            f"winning best path on {hostname} (key={snapshot_key})"
        )
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "verify_bgp_dut_best_path_as_path_converged",
        "hostname": hostname,
        "snapshot_key": snapshot_key,
        "test_prefix_parents": list(test_prefix_parents),
        "discriminator_asn": int(discriminator_asn),
        "expected_prefix_count": int(expected_prefix_count),
        "expected_as_path_delta": int(expected_as_path_delta),
        "tolerance": int(tolerance),
        "expected_fail": expected_fail,
    }
    if expected_fail_reason is not None:
        params["expected_fail_reason"] = expected_fail_reason
    if test_prefix_length is not None:
        params["test_prefix_length"] = int(test_prefix_length)
    return create_custom_step(params_dict=params, description=description)


def create_snapshot_bgp_peer_advertised_as_path_step(
    hostname: str,
    snapshot_key: str,
    peer_parent_prefixes: t.List[str],
    test_prefix_parents: t.List[str],
    discriminator_asn: int,
    expected_prefix_count: int,
    max_concurrency: int = 20,
    expected_fail: bool = False,
    expected_fail_reason: t.Optional[str] = None,
    test_prefix_length: t.Optional[int] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Per-peer baseline: while only the loser set is up, record the (uniform) count of
    ``discriminator_asn`` in the AS-PATH the DUT ADVERTISED to each in-scope iBGP peer
    (``getPostfilterAdvertisedNetworks``, readable under UG since D109395098) for the
    test prefixes. Paired with
    ``create_verify_bgp_peer_advertised_as_path_converged_step``. This is the true
    per-peer distribution baseline (vs the DUT's single best-path selection). With
    ``expected_fail`` it logs + skips storing on any problem (XFAIL / measure-first)."""
    if not peer_parent_prefixes or not test_prefix_parents:
        raise ValueError(
            "create_snapshot_bgp_peer_advertised_as_path_step: peer_parent_prefixes "
            "and test_prefix_parents must be non-empty"
        )
    if description is None:
        description = (
            f"Baseline per-peer advertised AS{discriminator_asn} count for "
            f"{expected_prefix_count} test prefixes on {hostname} (key={snapshot_key})"
        )
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "snapshot_bgp_peer_advertised_as_path",
        "hostname": hostname,
        "snapshot_key": snapshot_key,
        "peer_parent_prefixes": list(peer_parent_prefixes),
        "test_prefix_parents": list(test_prefix_parents),
        "discriminator_asn": int(discriminator_asn),
        "expected_prefix_count": int(expected_prefix_count),
        "max_concurrency": int(max_concurrency),
        "expected_fail": expected_fail,
    }
    if expected_fail_reason is not None:
        params["expected_fail_reason"] = expected_fail_reason
    if test_prefix_length is not None:
        params["test_prefix_length"] = int(test_prefix_length)
    return create_custom_step(params_dict=params, description=description)


def create_verify_bgp_peer_advertised_as_path_converged_step(
    hostname: str,
    snapshot_key: str,
    peer_parent_prefixes: t.List[str],
    test_prefix_parents: t.List[str],
    discriminator_asn: int,
    expected_prefix_count: int,
    expected_as_path_delta: int = 3,
    max_concurrency: int = 20,
    tolerance: int = 0,
    expected_fail: bool = False,
    expected_fail_reason: t.Optional[str] = None,
    test_prefix_length: t.Optional[int] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Strict per-peer criterion-1: assert EVERY in-scope iBGP peer was advertised the
    winner set for EVERY test prefix (advertised-AS-PATH ``discriminator_asn`` count ==
    baseline - ``expected_as_path_delta``), catching a per-peer split-brain the
    DUT-side Loc-RIB check cannot see. Reads ``getPostfilterAdvertisedNetworks`` per
    peer (all peers, async-batched). Requires the paired snapshot; honors
    ``expected_fail`` (XFAIL) for the measure-first first run; never vacuous."""
    if not peer_parent_prefixes or not test_prefix_parents:
        raise ValueError(
            "create_verify_bgp_peer_advertised_as_path_converged_step: "
            "peer_parent_prefixes and test_prefix_parents must be non-empty"
        )
    if description is None:
        description = (
            f"Verify all in-scope iBGP peers were advertised the winning path for "
            f"{expected_prefix_count} test prefixes on {hostname} (key={snapshot_key})"
        )
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "verify_bgp_peer_advertised_as_path_converged",
        "hostname": hostname,
        "snapshot_key": snapshot_key,
        "peer_parent_prefixes": list(peer_parent_prefixes),
        "test_prefix_parents": list(test_prefix_parents),
        "discriminator_asn": int(discriminator_asn),
        "expected_prefix_count": int(expected_prefix_count),
        "expected_as_path_delta": int(expected_as_path_delta),
        "max_concurrency": int(max_concurrency),
        "tolerance": int(tolerance),
        "expected_fail": expected_fail,
    }
    if expected_fail_reason is not None:
        params["expected_fail_reason"] = expected_fail_reason
    if test_prefix_length is not None:
        params["test_prefix_length"] = int(test_prefix_length)
    return create_custom_step(params_dict=params, description=description)


def _describe_bgp_sent_route_count_delta(
    *,
    hostname: str,
    snapshot_key: str,
    min_delta: int,
    max_delta: t.Optional[int],
    tolerance: int,
    peer_addrs: t.Optional[t.List[str]],
    peer_group_filter: t.Optional[str],
    peer_parent_prefixes: t.Optional[t.List[str]],
) -> str:
    bound = (
        f"in [{min_delta}, {max_delta}]" if max_delta is not None else f">= {min_delta}"
    )
    if peer_parent_prefixes:
        scope = f"peers under {peer_parent_prefixes}"
    elif peer_group_filter:
        scope = f"peer-group ~{peer_group_filter!r}"
    else:
        scope = f"{len(peer_addrs or [])} peer(s)"
    return (
        f"Verify BGP sent-count delta {bound} on {scope} on {hostname} "
        f"(key={snapshot_key}, tol={tolerance})"
    )


def _add_bgp_sent_route_delta_optional_params(
    params: t.Dict[str, t.Any],
    *,
    peer_addrs: t.Optional[t.List[str]],
    peer_group_filter: t.Optional[str],
    peer_parent_prefixes: t.Optional[t.List[str]],
    max_delta: t.Optional[int],
    min_baseline: int,
    expected_fail: bool,
    expected_fail_reason: t.Optional[str],
) -> None:
    if peer_addrs is not None:
        params["peer_addrs"] = list(peer_addrs)
    if peer_group_filter is not None:
        params["peer_group_filter"] = peer_group_filter
    if peer_parent_prefixes is not None:
        params["peer_parent_prefixes"] = list(peer_parent_prefixes)
    if max_delta is not None:
        params["max_delta"] = max_delta
    if min_baseline:
        params["min_baseline"] = min_baseline
    if expected_fail:
        params["expected_fail"] = True
        if expected_fail_reason is not None:
            params["expected_fail_reason"] = expected_fail_reason


def _add_bgp_sent_route_delta_convergence_params(
    params: t.Dict[str, t.Any],
    *,
    hard_timeout_seconds: t.Optional[float],
    poll_interval_seconds: t.Optional[float],
    stability_window_seconds: t.Optional[float],
    soft_threshold_seconds: t.Optional[float],
) -> None:
    if hard_timeout_seconds is None:
        return
    params["convergence_hard_timeout_seconds"] = hard_timeout_seconds
    for name, value in (
        ("convergence_poll_interval_seconds", poll_interval_seconds),
        ("convergence_stability_window_seconds", stability_window_seconds),
        ("convergence_soft_threshold_seconds", soft_threshold_seconds),
    ):
        if value is not None:
            params[name] = value


def create_verify_bgp_sent_route_count_delta_step(
    hostname: str,
    snapshot_key: str,
    min_delta: int,
    peer_addrs: t.Optional[t.List[str]] = None,
    peer_group_filter: t.Optional[str] = None,
    peer_parent_prefixes: t.Optional[t.List[str]] = None,
    max_delta: t.Optional[int] = None,
    tolerance: int = 0,
    min_baseline: int = 0,
    expected_fail: bool = False,
    expected_fail_reason: t.Optional[str] = None,
    # Opt-in convergence polling (default None = one-shot read, byte-identical
    # params). When ``convergence_hard_timeout_seconds`` is set, the step POLLS the
    # per-peer delta until it satisfies the constraint and holds for
    # ``convergence_stability_window_seconds``, up to the hard timeout -- instead of
    # relying on a fixed pre-read settle step.
    convergence_hard_timeout_seconds: t.Optional[float] = None,
    convergence_poll_interval_seconds: t.Optional[float] = None,
    convergence_stability_window_seconds: t.Optional[float] = None,
    convergence_soft_threshold_seconds: t.Optional[float] = None,
    description: t.Optional[str] = None,
    convergence_trigger_time_jq_var: t.Optional[str] = None,
) -> Step:
    """Verify each peer's ``postpolicy_sent_prefix_count`` moved by the expected
    delta since the matching ``create_snapshot_bgp_sent_route_counts_step`` step:
    at least ``min_delta`` and (optionally) at most ``max_delta``. Raises
    ``TestCaseFailure`` if more than ``tolerance`` peers violate. Paired with
    a snapshot step to close the spec-loyalty gap left by dropping absolute
    anchor counts on UG backpressure equality gates.

    ``min_delta``/``max_delta`` bound the SIGNED delta, so this expresses
    advertise (``min_delta=490, max_delta=510`` for +500), withdraw
    (``min_delta=-210, max_delta=-190`` for a ~200 drop), and "unchanged"
    (``min_delta=0, max_delta=0``) -- the three shapes the dual-stack-isolation
    (2.9.4) per-AFI distribution + isolation checks need.

    Peers are selected by ``peer_parent_prefixes`` (subnets),
    ``peer_group_filter`` (peer-group substring), or ``peer_addrs`` -- and the
    selector MUST match the one the paired snapshot used (the verify re-queries
    with it; a mismatch fails loudly). At least one must be supplied; if more
    than one is set they are resolved by precedence (peer_parent_prefixes >
    peer_group_filter > peer_addrs).

    Args:
        hostname: Device hostname.
        snapshot_key: Key from the matching snapshot step.
        min_delta: Minimum per-peer signed count change (inclusive).
        peer_addrs: Peer IPs to verify.
        peer_group_filter: Peer-group substring.
        peer_parent_prefixes: Subnets; verify every peer whose address is in one.
        max_delta: Optional maximum per-peer signed count change (inclusive).
        tolerance: Peers allowed to violate before the step fails
            (default 0 -- all must satisfy).
        min_baseline: Skip peers whose snapshot-time (baseline) count is below
            this -- e.g. peers not yet Established when the snapshot was taken
            (default 0 -- check every peer).
        description: Optional custom description.
    """
    if (
        peer_addrs is None
        and peer_group_filter is None
        and peer_parent_prefixes is None
    ):
        raise ValueError(
            "create_verify_bgp_sent_route_count_delta_step: pass peer_addrs, "
            "peer_group_filter, or peer_parent_prefixes"
        )
    if description is None:
        description = _describe_bgp_sent_route_count_delta(
            hostname=hostname,
            snapshot_key=snapshot_key,
            min_delta=min_delta,
            max_delta=max_delta,
            tolerance=tolerance,
            peer_addrs=peer_addrs,
            peer_group_filter=peer_group_filter,
            peer_parent_prefixes=peer_parent_prefixes,
        )
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "verify_bgp_sent_route_count_delta",
        "hostname": hostname,
        "snapshot_key": snapshot_key,
        "min_delta": min_delta,
        "tolerance": tolerance,
    }
    _add_bgp_sent_route_delta_optional_params(
        params,
        peer_addrs=peer_addrs,
        peer_group_filter=peer_group_filter,
        peer_parent_prefixes=peer_parent_prefixes,
        max_delta=max_delta,
        min_baseline=min_baseline,
        expected_fail=expected_fail,
        expected_fail_reason=expected_fail_reason,
    )
    _add_bgp_sent_route_delta_convergence_params(
        params,
        hard_timeout_seconds=convergence_hard_timeout_seconds,
        poll_interval_seconds=convergence_poll_interval_seconds,
        stability_window_seconds=convergence_stability_window_seconds,
        soft_threshold_seconds=convergence_soft_threshold_seconds,
    )
    if convergence_trigger_time_jq_var is not None:
        if convergence_hard_timeout_seconds is None:
            raise ValueError(
                "convergence_trigger_time_jq_var requires convergence polling"
            )
        if not convergence_trigger_time_jq_var:
            raise ValueError("convergence_trigger_time_jq_var must be non-empty")
        params["convergence_trigger_time_jq_var"] = convergence_trigger_time_jq_var
    return create_custom_step(params_dict=params, description=description)


def create_snapshot_bgp_vmhwm_step(
    hostname: str,
    snapshot_key: str,
    process_name: t.Optional[str] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Snapshot the BGP++ (``bgpcpp``) VmHWM (peak RSS) on the DUT, tagged with
    ``snapshot_key`` for later look-up by ``create_verify_bgp_vmhwm_growth_step``.

    This is the snapshot-before half of a whole-test memory-growth bracket: it
    lets a long test snapshot VmHWM before an EMERGENT-length flap window and
    verify the growth after, so the measurement auto-matches however long the
    flap emergently runs -- unlike the fixed-duration spanning
    ``bgp_vmhwm_growth_monitor``. Reuses the same bgpcpp VmHWM read primitive.

    Args:
        hostname: DUT hostname (bgpcpp source of truth).
        snapshot_key: Unique key across the playbook; the matching verify step
            must use the same string.
        process_name: Optional BGP++ process name (default "bgpcpp").
        description: Optional custom description.
    """
    if description is None:
        description = (
            f"Snapshot BGP++ VmHWM baseline on {hostname} (key={snapshot_key})"
        )
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "snapshot_bgp_vmhwm",
        "hostname": hostname,
        "snapshot_key": snapshot_key,
    }
    if process_name is not None:
        params["process_name"] = process_name
    return create_custom_step(params_dict=params, description=description)


def create_verify_bgp_vmhwm_growth_step(
    hostname: str,
    snapshot_key: str,
    growth_threshold_bytes: int,
    expected_fail: bool = False,
    expected_fail_reason: t.Optional[str] = None,
    process_name: t.Optional[str] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Verify the BGP++ (``bgpcpp``) VmHWM grew by less than
    ``growth_threshold_bytes`` since the matching ``create_snapshot_bgp_vmhwm_step``
    -- the verify-after half of a whole-test memory-growth bracket.

    Same semantics as the spanning ``bgp_vmhwm_growth_monitor``: a DECREASE
    (VmHWM went down => bgpcpp restarted) hard-fails ALWAYS; growth over the
    threshold fails, unless ``expected_fail`` is set (then it logs a loud XFAIL
    and the test continues); otherwise PASS.

    Args:
        hostname: DUT hostname (bgpcpp source of truth).
        snapshot_key: Key from the matching snapshot step.
        growth_threshold_bytes: Max allowed VmHWM growth (current - baseline)
            in bytes (e.g. 500 * 1024**2 for "growth < 500 MB").
        expected_fail: When True, an over-threshold growth is a KNOWN discrepancy
            (XFAIL) -- logged loudly and marked, but the step does NOT raise (a
            DECREASE still hard-fails). Default False.
        expected_fail_reason: Reason surfaced in the XFAIL banner. Ignored unless
            ``expected_fail`` is True.
        process_name: Optional BGP++ process name (default "bgpcpp").
        description: Optional custom description.
    """
    if description is None:
        description = (
            f"Verify BGP++ VmHWM growth < "
            f"{growth_threshold_bytes / (1024 * 1024):.1f} MiB on {hostname} "
            f"(key={snapshot_key})"
        )
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "verify_bgp_vmhwm_growth",
        "hostname": hostname,
        "snapshot_key": snapshot_key,
        "growth_threshold_bytes": int(growth_threshold_bytes),
    }
    if expected_fail:
        params["expected_fail"] = True
        if expected_fail_reason is not None:
            params["expected_fail_reason"] = expected_fail_reason
    if process_name is not None:
        params["process_name"] = process_name
    return create_custom_step(params_dict=params, description=description)


def create_verify_bgp_sent_route_counts_uniform_step(
    hostname: str,
    peer_addrs: t.Optional[t.List[str]] = None,
    peer_group_filter: t.Optional[str] = None,
    peer_parent_prefixes: t.Optional[t.List[str]] = None,
    min_count: int = 1,
    max_spread: int = 0,
    tolerance: int = 0,
    min_count_tolerance: t.Optional[int] = None,
    expected_fail: bool = False,
    expected_fail_reason: t.Optional[str] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Verify every selected peer's ``postpolicy_sent_prefix_count`` is NON-ZERO
    and UNIFORM (max-min spread <= ``max_spread``).

    The UG-safe "all peers received the same route set / no peer is missing
    routes" gate (spec 2.9.6 criteria 1-2, or any "route counts identical on all
    peers" criterion). Reads the live PS gauge -- which works under Update Group --
    NOT ``getPostfilterAdvertisedNetworks`` (vacuous under UG, T271301144), so it
    cannot be fooled into a vacuous pass. Unlike the delta step this needs no prior
    snapshot -- it queries the current counts and asserts uniformity directly.

    Peers are selected by ``peer_parent_prefixes`` (subnets), ``peer_group_filter``
    (peer-group substring), or ``peer_addrs`` (precedence in that order; at least
    one required; a dynamic selector matching 0 sessions fails loudly).

    Args:
        hostname: Device hostname.
        peer_addrs / peer_group_filter / peer_parent_prefixes: peer selection.
        min_count: each peer's PS must be >= this -- a NON-ZERO floor that catches
            a peer that received nothing (default 1).
        max_spread: permitted (max - min) across peers; 0 = exactly equal.
        tolerance: peers allowed to violate before the step fails (default 0).
            With ``min_count_tolerance`` set this budget covers ONLY the spread
            violations; otherwise (default) it covers both violation classes.
        min_count_tolerance: OPT-IN split accounting. None (default) keeps the
            historical single-``tolerance`` budget for both below-min_count and
            spread violations -- byte-identical params, so existing callers/goldens
            are unchanged and this key is omitted. When set, below-min_count /
            non-zero-floor violations are checked against this budget while spread
            violations are checked against ``tolerance`` (fail if EITHER is
            exceeded). Pass 0 to require every peer non-zero (e.g. enforce a single
            recovered peer's advertised count) while still allowing spread slack.
        expected_fail: mark XFAIL (logged loudly + non-fatal) for a documented
            external uncertainty (e.g. the v6 cold-start next-hop-resolution
            slowness); warns if it unexpectedly passes. Default False.
        expected_fail_reason: reason surfaced in the XFAIL banner.
        description: optional custom description.
    """
    if (
        peer_addrs is None
        and peer_group_filter is None
        and peer_parent_prefixes is None
    ):
        raise ValueError(
            "create_verify_bgp_sent_route_counts_uniform_step: pass peer_addrs, "
            "peer_group_filter, or peer_parent_prefixes"
        )
    if description is None:
        _who = (
            f"peers under {peer_parent_prefixes}"
            if peer_parent_prefixes
            else (
                f"peer-group ~{peer_group_filter!r}"
                if peer_group_filter
                else f"{len(peer_addrs or [])} peer(s)"
            )
        )
        description = (
            f"Verify BGP sent-count uniform (>= {min_count}, spread <= {max_spread}) "
            f"on {_who} on {hostname} (tol={tolerance})"
        )
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "verify_bgp_sent_route_counts_uniform",
        "hostname": hostname,
        "min_count": min_count,
        "max_spread": max_spread,
        "tolerance": tolerance,
    }
    if peer_addrs is not None:
        params["peer_addrs"] = list(peer_addrs)
    if peer_group_filter is not None:
        params["peer_group_filter"] = peer_group_filter
    if peer_parent_prefixes is not None:
        params["peer_parent_prefixes"] = list(peer_parent_prefixes)
    # Only serialize the split-accounting key when opted in, so existing callers
    # produce byte-identical params (no golden regression).
    if min_count_tolerance is not None:
        params["min_count_tolerance"] = min_count_tolerance
    if expected_fail:
        params["expected_fail"] = True
        if expected_fail_reason is not None:
            params["expected_fail_reason"] = expected_fail_reason
    return create_custom_step(params_dict=params, description=description)


def create_verify_bgp_update_group_member_addresses_step(
    hostname: str,
    ebgp_v4_peer_regex: str,
    ebgp_v6_peer_regex: str,
    ebgp_v4_peer_group: str,
    ebgp_v6_peer_group: str,
    flap_start_idx: int = 1,
    flap_end_idx: int = 32,
    expected_peer_state: str = "JOINED_RUNNING",
    assert_bit_position_unique: bool = False,
    description: t.Optional[str] = None,
) -> Step:
    """Verify the SPECIFIC flapped eBGP peers rejoined the CORRECT update group --
    literal criterion-1 identity parity for spec 2.6.1.

    Resolves the exact peer addresses of the flapped session range (``[flap_start_idx,
    flap_end_idx]`` per AFI) at RUNTIME via ``get_bgp_session_addresses`` (never
    re-derived arithmetically -- that is the start_index/DutIp offset bug), then
    asserts each target peer is (a) a member of an update group whose
    ``peer_group_name`` matches the expected eBGP peer-group (substring) AND whose
    negotiated AFI matches, (b) ESTABLISHED (getBgpSessions), and (c) in
    ``expected_peer_state`` (``peer_state_update_group``, default
    ``JOINED_RUNNING``). Unlike the aggregate 140/AFI member-count proxy this
    catches a duplicated / stale / wrong-identity member. Reports every violation
    together; a vacuous run (0 resolved addresses) FAILS loudly.

    Args:
        hostname: Device hostname.
        ebgp_v4_peer_regex / ebgp_v6_peer_regex: IXIA peer-name regexes for the
            flapped eBGP device groups (per AFI).
        ebgp_v4_peer_group / ebgp_v6_peer_group: expected update-group
            ``peer_group_name`` (matched as a substring) per AFI.
        flap_start_idx / flap_end_idx: inclusive 1-based session index range that
            was flapped, per AFI (default 1..32). Must match the flap track.
        expected_peer_state: required ``peer_state_update_group`` for every target
            peer (default "JOINED_RUNNING").
        assert_bit_position_unique: also assert each targeted eBGP update group
            allocated a DISTINCT ``bit_position`` to its members (a direct-ish
            bit-allocation signal). Skipped (warning, not failure) when
            bit_position looks like a vacuous stub. Default False.
        description: Optional custom description.
    """
    if description is None:
        description = (
            f"Verify flapped eBGP peers [{flap_start_idx}, {flap_end_idx}]/AFI "
            f"rejoined the correct update group (v4 ~{ebgp_v4_peer_group!r}, v6 "
            f"~{ebgp_v6_peer_group!r}) in {expected_peer_state} on {hostname}"
        )
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "verify_bgp_update_group_member_addresses",
        "hostname": hostname,
        "ebgp_v4_peer_regex": ebgp_v4_peer_regex,
        "ebgp_v6_peer_regex": ebgp_v6_peer_regex,
        "ebgp_v4_peer_group": ebgp_v4_peer_group,
        "ebgp_v6_peer_group": ebgp_v6_peer_group,
        "flap_start_idx": flap_start_idx,
        "flap_end_idx": flap_end_idx,
        "expected_peer_state": expected_peer_state,
    }
    # Only serialize the bit-uniqueness opt-in when set, so existing callers /
    # goldens stay byte-identical.
    if assert_bit_position_unique:
        params["assert_bit_position_unique"] = True
    return create_custom_step(params_dict=params, description=description)


def create_log_bgp_route_distribution_probe_step(
    hostname: str,
    label: str = "",
    received_parent_prefixes: t.Optional[t.List[str]] = None,
    sent_parent_prefixes: t.Optional[t.List[str]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Diagnostic step (NEVER fails): log per-peer RECEIVED + SENT route counts.

    For crit-2 distribution debugging -- logs, for the inject-SOURCE peers
    (``received_parent_prefixes`` -> ``prepolicy_rcvd_prefix_count``) and the
    re-advertise targets (``sent_parent_prefixes`` -> ``postpolicy_sent_prefix_count``),
    each scope's peers/min/max/sum. Run before/after the inject and after the settle
    to see whether the DUT received the inject and how the re-advertisement climbs,
    disambiguating settle-too-short (sent climbs toward received) vs egress (received
    > 0, sent stays 0) vs inject-not-received (received == 0). Pure logging; raises
    nothing, so it never affects the run verdict.

    Args:
        hostname: Device hostname.
        label: free-text marker for the log line (e.g. "after-settle").
        received_parent_prefixes: peer-address subnets of the inject-source peers.
        sent_parent_prefixes: peer-address subnets of the re-advertise targets.
        description: Optional custom description.
    """
    if description is None:
        description = (
            f"Probe BGP route distribution ({label}) on {hostname}: received vs sent"
        )
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "log_bgp_route_distribution_probe",
        "hostname": hostname,
        "label": label,
    }
    if received_parent_prefixes is not None:
        params["received_parent_prefixes"] = received_parent_prefixes
    if sent_parent_prefixes is not None:
        params["sent_parent_prefixes"] = sent_parent_prefixes
    return create_custom_step(params_dict=params, description=description)


def create_verify_bgp_advertised_nlris_step(
    hostname: str,
    peer_parent_prefixes: t.List[str],
    min_count: int = 1,
    require_identical: bool = True,
    expected_prefixes: t.Optional[t.List[str]] = None,
    max_concurrency: int = 20,
    tolerance: int = 0,
    expected_fail: bool = False,
    expected_fail_reason: t.Optional[str] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Verify per-peer ADVERTISED NLRIs across every peer under
    ``peer_parent_prefixes``: each advertises >= ``min_count`` NLRIs and (default)
    all advertise the IDENTICAL set -- the Update Group guarantee, checked on ALL
    members via ``getPostfilterAdvertisedNetworks`` rather than a two-peer on-wire
    dump. Reads the per-peer post-policy adj-RIB-out (populated under UG on the
    fixed binary, T271301144/T281417842).

    Args:
        hostname: Device hostname (bgpcpp source of truth).
        peer_parent_prefixes: Subnets; every session whose peer address is inside
            one is checked (they should all belong to ONE update group for the
            identity assertion to be meaningful). A selector matching 0 sessions
            fails loudly (no vacuous pass).
        min_count: NON-ZERO floor -- each peer must advertise at least this many
            NLRIs (default 1; catches a peer that received nothing).
        require_identical: assert every peer advertises the identical NLRI set
            (default True -- the UG guarantee).
        expected_prefixes: optional CIDR list; each peer's set must contain all of
            them.
        max_concurrency: bound on concurrent per-peer reads (default 20).
        tolerance: peers allowed to violate before the step fails (default 0).
        expected_fail: mark XFAIL (logged loudly + non-fatal) for a documented
            external uncertainty; warns if it unexpectedly passes. Default False.
        expected_fail_reason: reason surfaced in the XFAIL banner.
        description: optional custom description.
    """
    if not peer_parent_prefixes:
        raise ValueError(
            "create_verify_bgp_advertised_nlris_step: peer_parent_prefixes is required"
        )
    if description is None:
        description = (
            f"Verify per-peer advertised NLRIs (identical={require_identical}, "
            f">= {min_count}) for peers under {peer_parent_prefixes} on {hostname} "
            f"(tol={tolerance})"
        )
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "verify_bgp_advertised_nlris",
        "hostname": hostname,
        "peer_parent_prefixes": list(peer_parent_prefixes),
        "min_count": min_count,
        "require_identical": require_identical,
        "tolerance": tolerance,
    }
    if expected_prefixes is not None:
        params["expected_prefixes"] = list(expected_prefixes)
    # Only serialize non-default max_concurrency so existing/typical callers stay
    # byte-identical (no golden churn from the tuning knob).
    if max_concurrency != 20:
        params["max_concurrency"] = max_concurrency
    if expected_fail:
        params["expected_fail"] = True
        if expected_fail_reason is not None:
            params["expected_fail_reason"] = expected_fail_reason
    return create_custom_step(params_dict=params, description=description)


def create_verify_bgp_notification_occurred_step(
    hostname: str,
    snapshot_key: str,
    mode: str = "verify",
    peer_addrs: t.Optional[t.List[str]] = None,
    peer_group_filter: t.Optional[str] = None,
    peer_parent_prefixes: t.Optional[t.List[str]] = None,
    expected_notified_peers: int = 1,
    notified_tolerance: int = 0,
    reason_substrings: t.Optional[t.List[str]] = None,
    expected_fail: bool = False,
    expected_fail_reason: t.Optional[str] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Assert a BGP hold-timer NOTIFICATION isolated to the targeted peer(s).

    Two modes over the SAME scope (``snapshot_key`` pairs them):

    - ``mode="snapshot"``: record each in-scope peer's ``num_resets`` baseline
      BEFORE the trigger (spec 2.9.3 step 2).
    - ``mode="verify"`` (default): re-read; the peers whose ``num_resets`` grew
      since the snapshot are the ones that reset in-window. Assert (a) at least
      ``expected_notified_peers`` and at most ``expected_notified_peers +
      notified_tolerance`` peers reset (spec "NOTIFICATION to ONE peer"), (b)
      each reset peer's ``last_reset_reason`` matches a hold-timer substring (a
      Hold-Timer-Expired NOTIFICATION, not some other reset), and (c) every
      in-scope peer that did NOT reset is still Established (intra-group
      isolation -- the other peers in the group are undisturbed).

    Peers are selected by ``peer_parent_prefixes`` (subnets, e.g. the eBGP AFI
    parent), ``peer_group_filter``, or ``peer_addrs`` (same precedence + vacuous
    guard as the PS-gauge steps). ``reason_substrings`` defaults to the
    hold-timer-expiry phrasings; ``expected_fail`` is the XFAIL escape hatch.
    """
    if (
        peer_addrs is None
        and peer_group_filter is None
        and peer_parent_prefixes is None
    ):
        raise ValueError(
            "create_verify_bgp_notification_occurred_step: pass peer_addrs, "
            "peer_group_filter, or peer_parent_prefixes"
        )
    if mode not in ("snapshot", "verify"):
        raise ValueError(
            f"create_verify_bgp_notification_occurred_step: mode must be "
            f"'snapshot' or 'verify', got {mode!r}"
        )
    if description is None:
        _who = (
            f"peers under {peer_parent_prefixes}"
            if peer_parent_prefixes
            else (
                f"peer-group ~{peer_group_filter!r}"
                if peer_group_filter
                else f"{len(peer_addrs or [])} peer(s)"
            )
        )
        if mode == "snapshot":
            description = (
                f"Snapshot BGP reset baseline for {_who} on {hostname} "
                f"(key={snapshot_key})"
            )
        else:
            description = (
                f"Verify hold-timer NOTIFICATION isolated to "
                f"{expected_notified_peers} peer(s) among {_who} on {hostname} "
                f"(key={snapshot_key})"
            )
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "verify_bgp_notification_occurred",
        "hostname": hostname,
        "snapshot_key": snapshot_key,
        "mode": mode,
    }
    if peer_addrs is not None:
        params["peer_addrs"] = list(peer_addrs)
    if peer_group_filter is not None:
        params["peer_group_filter"] = peer_group_filter
    if peer_parent_prefixes is not None:
        params["peer_parent_prefixes"] = list(peer_parent_prefixes)
    if mode == "verify":
        params["expected_notified_peers"] = expected_notified_peers
        params["notified_tolerance"] = notified_tolerance
        if reason_substrings is not None:
            params["reason_substrings"] = list(reason_substrings)
        if expected_fail:
            params["expected_fail"] = True
            if expected_fail_reason is not None:
                params["expected_fail_reason"] = expected_fail_reason
    return create_custom_step(params_dict=params, description=description)


def create_verify_bgp_peers_joined_running_step(
    hostname: str,
    peer_addrs: t.Optional[t.List[str]] = None,
    peer_group_filter: t.Optional[str] = None,
    peer_parent_prefixes: t.Optional[t.List[str]] = None,
    expected_state: str = "JOINED_RUNNING",
    tolerance: int = 0,
    expected_fail: bool = False,
    expected_fail_reason: t.Optional[str] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Verify every selected peer's update-group state is ``JOINED_RUNNING``.

    Reads ``TBgpSession.peer_state_update_group`` (the reliable per-session UG
    state under next-hop-self) via ``getBgpSessions`` and asserts each selected
    peer equals ``expected_state`` -- the "recovered peer + its group-mates
    re-synced into the update group" gate (spec 2.9.3 step 8). Scope the whole
    update group with ``peer_parent_prefixes`` (the eBGP AFI parent). Vacuous
    guard + XFAIL escape hatch match the PS-gauge steps.
    """
    if (
        peer_addrs is None
        and peer_group_filter is None
        and peer_parent_prefixes is None
    ):
        raise ValueError(
            "create_verify_bgp_peers_joined_running_step: pass peer_addrs, "
            "peer_group_filter, or peer_parent_prefixes"
        )
    if description is None:
        _who = (
            f"peers under {peer_parent_prefixes}"
            if peer_parent_prefixes
            else (
                f"peer-group ~{peer_group_filter!r}"
                if peer_group_filter
                else f"{len(peer_addrs or [])} peer(s)"
            )
        )
        description = (
            f"Verify update-group state {expected_state} on {_who} on {hostname} "
            f"(tol={tolerance})"
        )
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "verify_bgp_peers_joined_running",
        "hostname": hostname,
        "expected_state": expected_state,
        "tolerance": tolerance,
    }
    if peer_addrs is not None:
        params["peer_addrs"] = list(peer_addrs)
    if peer_group_filter is not None:
        params["peer_group_filter"] = peer_group_filter
    if peer_parent_prefixes is not None:
        params["peer_parent_prefixes"] = list(peer_parent_prefixes)
    if expected_fail:
        params["expected_fail"] = True
        if expected_fail_reason is not None:
            params["expected_fail_reason"] = expected_fail_reason
    return create_custom_step(params_dict=params, description=description)


def create_add_bgp_peers_step(
    hostname: str,
    peer_addr: str,
    local_addr: str,
    remote_as: int,
    peer_group_name: str,
    egress_policy_name: t.Optional[str] = None,
    expected_fail: bool = False,
    expected_fail_reason: t.Optional[str] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Dynamically add a BGP peer to the DUT at runtime via the ``addPeers``
    control-plane thrift RPC (``TBgpService.addPeers``). Backs UG spec 2.4.4 --
    the peer is ABSENT from the static bgpcpp config, so this call is what
    causally creates it; it should then establish and join the existing
    ``peer_group_name`` update group and receive the full route dump.

    Args:
        hostname: DUT hostname (bgpcpp source of truth).
        peer_addr: New peer's IXIA-side address (``BgpPeer.peer_addr``).
        local_addr: DUT-side /127 interface address (``BgpPeer.local_addr``).
        remote_as: Peer's 4-byte remote ASN (``BgpPeer.remote_as_4_byte``).
        peer_group_name: Existing update-group peer-group to join (e.g.
            ``"EB-FA-V6"``).
        egress_policy_name: Optional explicit egress policy; omit to inherit the
            peer-group's policy.
        expected_fail / expected_fail_reason: XFAIL escape hatch.
        description: Optional custom description.
    """
    if description is None:
        description = (
            f"addPeers: dynamically add peer {peer_addr} (local {local_addr}, "
            f"AS {remote_as}) to {peer_group_name} on {hostname}"
        )
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "add_bgp_peers",
        "hostname": hostname,
        "peer_addr": peer_addr,
        "local_addr": local_addr,
        "remote_as": remote_as,
        "peer_group_name": peer_group_name,
    }
    if egress_policy_name is not None:
        params["egress_policy_name"] = egress_policy_name
    if expected_fail:
        params["expected_fail"] = True
        if expected_fail_reason is not None:
            params["expected_fail_reason"] = expected_fail_reason
    return create_custom_step(params_dict=params, description=description)


def create_del_bgp_peers_step(
    hostname: str,
    peer_addrs: t.List[str],
    expected_fail: bool = False,
    expected_fail_reason: t.Optional[str] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Remove dynamically-added BGP peers from the DUT via the ``delPeers``
    control-plane thrift RPC. The cleanup half of ``create_add_bgp_peers_step``
    (UG spec 2.4.4) -- restores the DUT to its static-config baseline.

    Args:
        hostname: DUT hostname.
        peer_addrs: Peer addresses to remove.
        expected_fail / expected_fail_reason: XFAIL escape hatch.
        description: Optional custom description.
    """
    if description is None:
        description = f"delPeers: remove {len(peer_addrs)} peer(s) from {hostname}"
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "del_bgp_peers",
        "hostname": hostname,
        "peer_addrs": list(peer_addrs),
    }
    if expected_fail:
        params["expected_fail"] = True
        if expected_fail_reason is not None:
            params["expected_fail_reason"] = expected_fail_reason
    return create_custom_step(params_dict=params, description=description)


def create_snapshot_ixia_bgp_rx_stats_step(
    hostname: str,
    interface: str,
    snapshot_key: str,
    description: t.Optional[str] = None,
) -> Step:
    """Snapshot IXIA-side wire-received BGP counters (Rx Total Messages,
    Rx Updates, Routes Rx) on the given DUT-facing port. Pair with
    ``create_verify_ixia_bgp_rx_stats_delta_step`` to assert DUT sent
    updates on wire during a test window. Bypasses DUT-side egress-
    policy blind spots (spec 2.3.1 wire-side observability)."""
    if description is None:
        description = (
            f"Snapshot IXIA-side wire BGP RX stats on {hostname}:{interface} "
            f"(key={snapshot_key})"
        )
    return create_custom_step(
        params_dict={
            "custom_step_name": "snapshot_ixia_bgp_rx_stats",
            "hostname": hostname,
            "interface": interface,
            "snapshot_key": snapshot_key,
        },
        description=description,
    )


def create_snapshot_bgp_update_sent_counter_step(
    hostname: str,
    snapshot_key: str,
) -> Step:
    """Snapshot BGP++'s cumulative sent-UPDATE counter before a trigger."""
    return create_custom_step(
        params_dict={
            "custom_step_name": "snapshot_bgp_update_sent_counter",
            "hostname": hostname,
            "snapshot_key": snapshot_key,
        },
        description=(
            f"Snapshot BGP++ sent-UPDATE counter on {hostname} (key={snapshot_key})"
        ),
    )


def create_mark_bgp_update_trigger_step(
    hostname: str,
    snapshot_key: str,
) -> Step:
    """Record the start of an Open/R trigger for BGP convergence timing."""
    return create_custom_step(
        params_dict={
            "custom_step_name": "mark_bgp_update_trigger",
            "hostname": hostname,
            "snapshot_key": snapshot_key,
        },
        description=f"Start BGP UPDATE convergence timer on {hostname}",
    )


def create_verify_openr_pnh_route_state_step(
    hostname: str,
    start_ipv4s: t.Sequence[str],
    start_ipv6s: t.Sequence[str],
    count: int,
    step: int,
    expected_present: bool,
    timeout_seconds: int = 30,
    poll_interval_seconds: int = 2,
) -> Step:
    """Verify selected Open/R PNH routes in FibAgent and hardware FIB."""
    expected_state = "present" if expected_present else "absent"
    return create_custom_step(
        params_dict={
            "custom_step_name": "verify_openr_pnh_route_state",
            "hostname": hostname,
            "start_ipv4s": list(start_ipv4s),
            "start_ipv6s": list(start_ipv6s),
            "count": count,
            "step": step,
            "expected_present": expected_present,
            "timeout_seconds": timeout_seconds,
            "poll_interval_seconds": poll_interval_seconds,
        },
        description=(
            f"Verify selected Open/R PNH routes are {expected_state} on {hostname}"
        ),
    )


def create_wait_for_bgp_update_sent_step(
    hostname: str,
    snapshot_key: str,
    timeout_seconds: int = 60,
    poll_interval_seconds: int = 5,
    late_observation_timeout_seconds: int = 0,
) -> Step:
    """Require an UPDATE in-window and optionally observe late UPDATEs."""
    return create_custom_step(
        params_dict={
            "custom_step_name": "wait_for_bgp_update_sent",
            "hostname": hostname,
            "snapshot_key": snapshot_key,
            "timeout_seconds": timeout_seconds,
            "poll_interval_seconds": poll_interval_seconds,
            "late_observation_timeout_seconds": late_observation_timeout_seconds,
        },
        description=(
            f"Require BGP++ to send an UPDATE on {hostname} within {timeout_seconds}s; "
            f"observe late UPDATEs for {late_observation_timeout_seconds}s"
        ),
    )


def create_verify_bgp_update_send_quiet_step(
    hostname: str,
    snapshot_key: str,
) -> Step:
    """Verify BGP++ sent no UPDATEs after the trigger window."""
    return create_custom_step(
        params_dict={
            "custom_step_name": "verify_bgp_update_send_quiet",
            "hostname": hostname,
            "snapshot_key": snapshot_key,
        },
        description=(
            f"Verify sustained BGP UPDATE stability on {hostname} (key={snapshot_key})"
        ),
    )


def create_snapshot_bgp_withdraw_sent_counter_step(
    hostname: str,
    snapshot_key: str,
) -> Step:
    """Snapshot BGP++'s cumulative sent-withdrawal counter."""
    return create_custom_step(
        params_dict={
            "custom_step_name": "snapshot_bgp_withdraw_sent_counter",
            "hostname": hostname,
            "snapshot_key": snapshot_key,
        },
        description=(
            f"Snapshot BGP++ sent-withdrawal counter on {hostname} (key={snapshot_key})"
        ),
    )


def create_verify_bgp_withdraw_send_quiet_step(
    hostname: str,
    snapshot_key: str,
) -> Step:
    """Verify BGP++ sent no withdrawals during metric oscillation."""
    return create_custom_step(
        params_dict={
            "custom_step_name": "verify_bgp_withdraw_send_quiet",
            "hostname": hostname,
            "snapshot_key": snapshot_key,
        },
        description=f"Verify BGP++ sent no withdrawals on {hostname}",
    )


def create_verify_ixia_bgp_rx_stats_delta_step(
    hostname: str,
    interface: str,
    snapshot_key: str,
    min_rx_delta: int = 1,
    counter_name: str = "rx_total_messages",
    description: t.Optional[str] = None,
) -> Step:
    """Verify IXIA-side wire-received BGP ``counter_name`` grew by at
    least ``min_rx_delta`` since the matching snapshot. Proves DUT
    actively sent BGP traffic to fast peers on-wire during storm --
    spec 2.3.1 wire-side observability that works even under restrictive
    DUT egress policy (keepalives always pass)."""
    if description is None:
        description = (
            f"Verify IXIA-side wire BGP {counter_name} delta >= "
            f"{min_rx_delta} on {hostname}:{interface} "
            f"(key={snapshot_key})"
        )
    return create_custom_step(
        params_dict={
            "custom_step_name": "verify_ixia_bgp_rx_stats_delta",
            "hostname": hostname,
            "interface": interface,
            "snapshot_key": snapshot_key,
            "min_rx_delta": min_rx_delta,
            "counter_name": counter_name,
        },
        description=description,
    )


def create_snapshot_per_peer_bgp_rx_stats_step(
    hostname: str,
    interface: str,
    snapshot_key: str,
    peer_addrs: t.List[str],
    counter_name: str = "rx_total_messages",
    description: t.Optional[str] = None,
) -> Step:
    """Snapshot IXIA-side per-peer wire-received BGP counters. Reads the
    same ``BGP+ Peer Per Port`` StatView as the aggregate G3 snapshot but
    keeps per-peer rows indexed by neighbor peer IP. Pair with
    ``create_verify_per_peer_bgp_rx_asymmetry_step`` to prove fast peers
    receive more wire updates than slow peers in the same UG (spec 2.3.1
    wire-side asymmetry -- complement to the DUT-internal queue-depth
    asymmetry proof in ``verify_fast_peer_queue_shallower``)."""
    if description is None:
        description = (
            f"Snapshot IXIA-side per-peer BGP {counter_name} on "
            f"{hostname}:{interface} for {len(peer_addrs)} peer(s) "
            f"(key={snapshot_key})"
        )
    return create_custom_step(
        params_dict={
            "custom_step_name": "snapshot_per_peer_bgp_rx_stats",
            "hostname": hostname,
            "interface": interface,
            "snapshot_key": snapshot_key,
            "peer_addrs": peer_addrs,
            "counter_name": counter_name,
        },
        description=description,
    )


def create_verify_per_peer_bgp_rx_asymmetry_step(
    hostname: str,
    interface: str,
    snapshot_key: str,
    fast_peer_addrs: t.List[str],
    slow_peer_addrs: t.List[str],
    min_ratio: float = 1.0,
    counter_name: str = "rx_total_messages",
    description: t.Optional[str] = None,
) -> Step:
    """Verify median IXIA-side wire-received ``counter_name`` on
    ``fast_peer_addrs`` is at least ``min_ratio`` times median on
    ``slow_peer_addrs`` since the matching snapshot. Wire-side proof of
    the spec 2.3.1 central claim: fast peers, in the same UG as slow
    peers, receive more BGP messages on wire during storm -- DUT drains
    fast independently of slow inside the UG. Median (not mean) for
    outlier robustness against a flapping peer."""
    if description is None:
        description = (
            f"Verify IXIA per-peer BGP {counter_name} asymmetry on "
            f"{hostname}:{interface}: median(fast)/median(slow) >= "
            f"{min_ratio} across {len(fast_peer_addrs)} fast + "
            f"{len(slow_peer_addrs)} slow peer(s) (key={snapshot_key})"
        )
    return create_custom_step(
        params_dict={
            "custom_step_name": "verify_per_peer_bgp_rx_asymmetry",
            "hostname": hostname,
            "interface": interface,
            "snapshot_key": snapshot_key,
            "fast_peer_addrs": fast_peer_addrs,
            "slow_peer_addrs": slow_peer_addrs,
            "min_ratio": min_ratio,
            "counter_name": counter_name,
        },
        description=description,
    )


def create_snapshot_peer_egress_stats_step(
    hostname: str,
    peer_addrs: t.List[str],
    snapshot_key: str,
    description: t.Optional[str] = None,
) -> Step:
    """Snapshot per-peer ``TPeerEgressStats`` backpressure counters
    (``adjribout_queue_blocks``, ``send_queue_blocks``,
    ``total_async_socket_buffered``) for later delta verification via
    ``create_verify_backpressure_observed_step``. DUT-internal signal --
    works regardless of egress-policy filtering that would blind a wire-
    side probe (spec 2.3.1)."""
    if description is None:
        description = (
            f"Snapshot per-peer egress stats on {hostname} for "
            f"{len(peer_addrs)} peer(s) (key={snapshot_key})"
        )
    return create_custom_step(
        params_dict={
            "custom_step_name": "snapshot_peer_egress_stats",
            "hostname": hostname,
            "peer_addrs": list(peer_addrs),
            "snapshot_key": snapshot_key,
        },
        description=description,
    )


def create_verify_backpressure_observed_step(
    hostname: str,
    peer_addrs: t.List[str],
    snapshot_key: str,
    min_peers_with_block: int = 1,
    description: t.Optional[str] = None,
) -> Step:
    """Verify at least ``min_peers_with_block`` of ``peer_addrs`` show an
    ``adjribout_queue_blocks`` delta > 0 since the matching snapshot. Spec
    2.3.1 pre-condition: the storm actually stressed DUT's UG send path.
    If this fires with 0 blocks the workload didn't induce backpressure
    and the rest of the 2.3.1 asymmetry assertion is not meaningfully
    testable."""
    if description is None:
        description = (
            f"Verify backpressure observed on {hostname}: >= "
            f"{min_peers_with_block} of {len(peer_addrs)} peer(s) with "
            f"adjribout_queue_blocks delta (key={snapshot_key})"
        )
    return create_custom_step(
        params_dict={
            "custom_step_name": "verify_backpressure_observed",
            "hostname": hostname,
            "peer_addrs": list(peer_addrs),
            "snapshot_key": snapshot_key,
            "min_peers_with_block": min_peers_with_block,
        },
        description=description,
    )


def create_verify_ug_queue_recovered_step(
    hostname: str,
    peer_addrs: t.List[str],
    max_queue_size: int = 0,
    num_samples: int = 3,
    sample_interval_s: float = 10,
    description: t.Optional[str] = None,
) -> Step:
    """Verify per-peer ``total_async_socket_buffered`` <= ``max_queue_size``
    PERSISTENTLY across ``num_samples`` samples ``sample_interval_s`` apart.
    Spec 2.3.1 "no peer PERMANENTLY stuck" — a transient in-flight byte at
    one instant is normal traffic, not stuck state. Only peers > max in
    EVERY sample fail. No tolerance knob — strict spec loyalty."""
    if description is None:
        description = (
            f"Verify UG queues recovered on {hostname}: {len(peer_addrs)} "
            f"peer(s) persistently <= {max_queue_size} across "
            f"{num_samples} samples ({sample_interval_s}s apart)"
        )
    return create_custom_step(
        params_dict={
            "custom_step_name": "verify_ug_queue_recovered",
            "hostname": hostname,
            "peer_addrs": list(peer_addrs),
            "max_queue_size": max_queue_size,
            "num_samples": num_samples,
            "sample_interval_s": sample_interval_s,
        },
        description=description,
    )


def create_verify_fast_peer_queue_shallower_step(
    hostname: str,
    fast_peer_addrs: t.List[str],
    slow_peer_addrs: t.List[str],
    snapshot_key: str,
    min_delta: float = 0,
    description: t.Optional[str] = None,
) -> Step:
    """Verify avg ``adjribout_queue_blocks`` DELTA on ``fast_peer_addrs``
    is at least ``min_delta`` less than avg DELTA on ``slow_peer_addrs``
    since the matching ``snapshot_peer_egress_stats`` step (spec 2.3.1
    central claim -- run mid-storm). Positive delta proves DUT blocks
    on slow peers MORE than fast peers within the same UG."""
    if description is None:
        description = (
            f"Verify fast peers shallower than slow peers on {hostname} "
            f"(fast={len(fast_peer_addrs)}, slow={len(slow_peer_addrs)}, "
            f"key={snapshot_key}, min_delta={min_delta})"
        )
    return create_custom_step(
        params_dict={
            "custom_step_name": "verify_fast_peer_queue_shallower",
            "hostname": hostname,
            "fast_peer_addrs": list(fast_peer_addrs),
            "slow_peer_addrs": list(slow_peer_addrs),
            "snapshot_key": snapshot_key,
            "min_delta": min_delta,
        },
        description=description,
    )


def create_verify_dut_received_from_peer_group_step(
    hostname: str,
    sender_peer_addr_prefix: str,
    min_prefix_count: int,
    description: t.Optional[str] = None,
) -> Step:
    """Verify DUT's ingress RIB has received at least ``min_prefix_count``
    prefixes from sender peers whose ``peer_addr`` starts with
    ``sender_peer_addr_prefix``. Spec-loyal "storm arrived at DUT" probe --
    decoupled from egress-policy filtering, which controls what DUT then
    re-advertises OUT to other peers (some topologies drop heavy-attr storms
    at egress, making per-peer ``sent_prefix_count`` an unreliable
    "storm delivered" signal). Ingress RIB inspection is topology-agnostic.

    Filters by peer address prefix rather than DUT-side ``peer_group`` name
    because DUT-side peer_group values reflect BGP peer-group naming (e.g.
    ``EB-EB``) not IXIA topology names.

    Args:
        hostname: Device hostname.
        sender_peer_addr_prefix: String prefix of storm-sender peer IPv6
            addresses (e.g. ``"2401:db00:e50d:11:9"`` for iBGP plane 1).
        min_prefix_count: Assert total ``prepolicy_rcvd_prefix_count`` across
            matching peers >= this. Raises ``TestCaseFailure`` otherwise.
        description: Optional custom description.
    """
    if description is None:
        description = (
            f"Verify DUT {hostname} ingress RIB received >= "
            f"{min_prefix_count} prefix(es) from peers with peer_addr "
            f"starting with {sender_peer_addr_prefix!r}"
        )
    return create_custom_step(
        params_dict={
            "custom_step_name": "verify_dut_received_prefixes_from_peer_group",
            "hostname": hostname,
            "sender_peer_addr_prefix": sender_peer_addr_prefix,
            "min_prefix_count": min_prefix_count,
        },
        description=description,
    )


def create_record_jq_timestamp_step(
    var_name: str,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to record the current timestamp as a jq variable.

    Args:
        var_name: Name of the jq variable to store the timestamp in
        description: Custom description for the step

    Returns:
        Step object for recording a jq timestamp
    """
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or f"Record timestamp as '{var_name}'",
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "record_jq_timestamp",
                    "var_name": var_name,
                }
            )
        ),
    )


def create_fpf_set_interface_admin_step(
    interfaces: t.List[str],
    enable: bool,
    best_effort: bool = False,
    record_event_time: bool = True,
    description: t.Optional[str] = None,
) -> Step:
    """Disable/enable interface(s) on the live agent via thrift (held).

    Unlike ``create_interface_permanent_flap_step`` (COOP change_port_admin_state
    config patcher — only patches config, does not shut the running port without
    a reload/warmboot), this sets the agent port admin state immediately via
    ``setPortState`` and holds it until changed. Use it for FPF interface-disable
    tests that must have the port actually down during the assertion window; pair
    a disable (enable=False) with an enable (enable=True) to restore.
    """
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "fpf_set_interface_admin",
        "interfaces": interfaces,
        "is_enable": enable,
    }
    if best_effort:
        params["best_effort"] = True
    if not record_event_time:
        params["record_event_time"] = False
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or f"{'Enable' if enable else 'Disable'} {interfaces} (thrift admin state)",
        step_params=Params(json_params=json.dumps(params)),
    )


def create_fpf_drain_interface_step(
    interfaces: t.Optional[t.List[str]],
    drain: bool,
    target_device: t.Optional[str] = None,
    mutation_token: t.Optional[str] = None,
    best_effort: bool = False,
    record_event_time: bool = True,
    description: t.Optional[str] = None,
) -> Step:
    """Soft-drain / undrain through the on-box LOCAL_DRAINER FPF custom task.

    Interface targets are passed directly to the FPF custom task, which applies
    them through the singular local-drainer interface API. GPU-facing agent
    ports therefore need not appear in testbed topology. With no interfaces,
    this performs a whole-device soft drain or undrain. This FPF helper also
    supports remote-device selection and mutation tokens; use the generic
    drain/undrain factory for the bulk local/NDS workflow.
    """
    intfs = interfaces or []
    if intfs:
        default_desc = f"{'Soft-drain' if drain else 'Undrain'} {intfs} (local drainer)"
    else:
        default_desc = f"{'Soft-drain' if drain else 'Undrain'} DEVICE (local drainer)"
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "fpf_drain_interface",
        "interfaces": intfs,
        "is_drain": drain,
    }
    if target_device:
        params["target_device"] = target_device
    if mutation_token:
        params["mutation_token"] = mutation_token
    if best_effort:
        params["best_effort"] = True
    if not record_event_time:
        params["record_event_time"] = False
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or default_desc,
        step_params=Params(json_params=json.dumps(params)),
    )


def create_fpf_conditional_undrain_step(
    interfaces: t.Optional[t.List[str]],
    mutation_token: str,
    target_device: t.Optional[str] = None,
    best_effort: bool = False,
    description: t.Optional[str] = None,
) -> Step:
    """Restore only a drain owned by this playbook's mutation token.

    With no matching marker the step is an explicit no-op. This makes it safe
    to put in ``Playbook.cleanup_steps``: cancellation after the drain is
    restored, while a precondition failure cannot clear ambient drain state.
    """
    intfs = interfaces or []
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "fpf_conditional_undrain",
        "interfaces": intfs,
        "mutation_token": mutation_token,
        "best_effort": best_effort,
    }
    if target_device:
        params["target_device"] = target_device
    scope = f"interface(s) {intfs}" if intfs else "whole device"
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or f"Restore owned drain on {scope}",
        step_params=Params(json_params=json.dumps(params)),
    )


def create_fpf_verify_disruption_step(
    interfaces: t.List[str],
    expect_admin_enabled: bool = False,
    expect_oper_up: bool = False,
    mode: str = "admin_oper",
    expect_drained: bool = True,
    fail_if_ineffective: bool = False,
    target_device: t.Optional[str] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Disruption-effectiveness gate: verify the disrupted interface(s) actually
    changed state on the live agent and record the verdict so downstream lane
    checks SKIP (inconclusive) instead of FAILing when the disruption did not
    take. Place right after the disrupt/longevity.

    mode="admin_oper" (default): verify admin/oper state via wedge_agent thrift.
    Defaults expect the port DOWN (admin DISABLED, oper DOWN), i.e. a disable.

    mode="drain": verify each port's ``isDrained`` flag (getPortInfo) matches
    ``expect_drained`` — the correct signal for a link DRAIN, where the port
    stays admin=ENABLED / oper=UP by design (control up, data depreferenced).

    mode="device_clean": read-only precondition that requires both the
    device-level drain flag and every per-port drain flag to be clear.

    fail_if_ineffective=True RAISES (fails the step / aborts the playbook) when
    the disruption did not take, instead of only recording it for downstream
    SKIP. Use for a disable, where a no-op makes the whole test meaningless.
    """
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "fpf_verify_disruption",
        "interfaces": interfaces,
        "mode": mode,
        "expect_admin_enabled": expect_admin_enabled,
        "expect_oper_up": expect_oper_up,
        "expect_drained": expect_drained,
        "fail_if_ineffective": fail_if_ineffective,
    }
    if target_device:
        params["target_device"] = target_device
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or f"Verify disruption effective on {interfaces}",
        step_params=Params(json_params=json.dumps(params)),
    )


def create_fpf_record_disruption_time_step(
    description: t.Optional[str] = None,
) -> Step:
    """Record the FPF disruption wall-clock time into the collector registry.

    Place immediately before the interface flap / link drain in a link-event
    disrupt playbook. The prod/broad-prefix transition health check then measures
    the reachable->unreachable transition from this exact moment (30s SLA),
    rather than from test_case_start (which precedes the long stabilization).
    """
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or "Record FPF disruption time",
        step_params=Params(
            json_params=json.dumps({"custom_step_name": "record_fpf_disruption_time"})
        ),
    )


def create_fpf_record_mutation_time_step(
    description: t.Optional[str] = None,
) -> Step:
    """Record the wall-clock start of an FPF prefix scale mutation."""
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or "Record FPF scale mutation time",
        step_params=Params(
            json_params=json.dumps({"custom_step_name": "record_fpf_mutation_time"})
        ),
    )


def create_fpf_record_recovered_baseline_time_step(
    description: t.Optional[str] = None,
) -> Step:
    """Anchor strict collector windows after all current recovery gates pass."""
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or "Record recovered-baseline qualification start",
        step_params=Params(
            json_params=json.dumps(
                {"custom_step_name": "record_fpf_recovered_baseline_time"}
            )
        ),
    )


def create_fpf_verify_recovered_state_step(
    *,
    device_planes_by_host: t.Dict[str, t.Dict[str, t.List[int]]],
    expected_count: int,
    expected_sessions: int,
    prod_prefix_expectations_by_host: t.Dict[
        str, t.Dict[str, t.Dict[str, t.List[int]]]
    ],
    rf_vf_groups: t.List[t.Dict[str, t.Any]],
    max_age_sec: float = 30.0,
    future_timestamp_grace_sec: float = 1.0,
    description: t.Optional[str] = None,
) -> Step:
    """Point gate for fresh exact recovered state before baseline qualification."""
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or "Verify current recovered FPF state",
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_verify_recovered_state",
                    "device_planes_by_host": device_planes_by_host,
                    "expected_count": expected_count,
                    "expected_sessions": expected_sessions,
                    "prod_prefix_expectations_by_host": (
                        prod_prefix_expectations_by_host
                    ),
                    "rf_vf_groups": rf_vf_groups,
                    "max_age_sec": max_age_sec,
                    "future_timestamp_grace_sec": future_timestamp_grace_sec,
                }
            )
        ),
    )


def create_fpf_record_restart_time_step(
    description: t.Optional[str] = None,
) -> Step:
    """Record an FPF recovery/restart timestamp without replacing disruption time.

    Place immediately before starting a service after an intentional outage.
    Restart-aware RIB checks can then measure their recovery SLA from this point
    while disruption-window checks retain the original pre-outage timestamp.
    """
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or "Record FPF restart time",
        step_params=Params(
            json_params=json.dumps({"custom_step_name": "record_fpf_restart_time"})
        ),
    )


def create_fpf_record_restart_completion_time_step(
    description: t.Optional[str] = None,
) -> Step:
    """Record the timestamp immediately after a restart command completes."""
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or "Record FPF restart completion time",
        step_params=Params(
            json_params=json.dumps(
                {"custom_step_name": "record_fpf_restart_completion_time"}
            )
        ),
    )


def create_fpf_remote_prefix_gr_sequence_step(
    local_gtsw: str,
    remote_gtsw: str,
    between_stops_sec: int = 30,
    before_local_restart_sec: int = 30,
    max_fsdb_outage_sec: int = 120,
    service_state_timeout_sec: int = 30,
    description: t.Optional[str] = None,
) -> Step:
    """Stop local FSDB, stop remote BGP, then restore only local FSDB."""
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or "Create one-way remote-prefix withdrawal inside local FSDB GR",
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_remote_prefix_gr_sequence",
                    "local_gtsw": local_gtsw,
                    "remote_gtsw": remote_gtsw,
                    "between_stops_sec": int(between_stops_sec),
                    "before_local_restart_sec": int(before_local_restart_sec),
                    "max_fsdb_outage_sec": int(max_fsdb_outage_sec),
                    "service_state_timeout_sec": int(service_state_timeout_sec),
                }
            )
        ),
    )


def create_fpf_remote_prefix_start_origin_bgp_step(
    remote_gtsw: str,
    service_state_timeout_sec: int = 30,
    description: t.Optional[str] = None,
) -> Step:
    """Restore the remote origin BGP service without reinjecting its routes."""
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or f"Start remote bgpd on {remote_gtsw}",
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_remote_prefix_start_origin_bgp",
                    "remote_gtsw": remote_gtsw,
                    "service_state_timeout_sec": int(service_state_timeout_sec),
                }
            )
        ),
    )


def create_fpf_repeated_service_crash_step(
    service: taac_types.Service,
    every_sec: int = 1,
    duration_sec: int = 60,
    device_regexes: t.Optional[t.List[str]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Repeatedly crash a service (SIGKILL) over a window on the target device.

    Drives ``async_crash_service`` (``pkill -9``) every ``every_sec`` for
    ``duration_sec`` on the in-scope device (``device_regexes``, typically the
    DUT GTSW). For the FSDB unclean-exit FPF test: kill ``fsdb`` every 1s for 60s
    so the daemon never exits gracefully and the recovery path is exercised under
    sustained churn. Implemented as a CUSTOM_STEP (no new StepName enum).

    Args:
        service: The service to crash (e.g. ``taac_types.Service.FSDB``).
        every_sec: Seconds between successive kills (default 1).
        duration_sec: Total crash window in seconds (default 60).
        device_regexes: Optional device-regex scope (e.g. the DUT GTSW).
        description: Custom step description.
    """
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or f"Crash {service.name} every {every_sec}s for {duration_sec}s",
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_repeated_service_crash",
                    "service": int(service.value),
                    "every_sec": every_sec,
                    "duration_sec": duration_sec,
                }
            )
        ),
        device_regexes=device_regexes,
    )


def create_fpf_repeated_sw_hw_agent_crash_step(
    every_sec: int = 15,
    duration_sec: int = 300,
    recovery_timeout_sec: int = 120,
    recovery_poll_interval_sec: int = 5,
    device_regexes: t.Optional[t.List[str]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Repeatedly SIGKILL only fboss_sw_agent and fboss_hw_agent.

    Unlike ``Service.AGENT`` on a multi-switch FBOSS platform, this deliberately
    avoids the broad ``pkill -f fboss_`` driver path. The custom handler issues
    both exact process-name kills every cycle, collects errors independently,
    and requires the corresponding systemd services to recover ACTIVE.
    """
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or (
            "SIGKILL fboss_sw_agent then fboss_hw_agent every "
            f"{every_sec}s for {duration_sec}s"
        ),
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_repeated_sw_hw_agent_crash",
                    "process_names": ["fboss_sw_agent", "fboss_hw_agent"],
                    "recovery_services": [
                        int(taac_types.Service.FBOSS_SW_AGENT.value),
                        int(taac_types.Service.FBOSS_HW_AGENT_0.value),
                    ],
                    "every_sec": every_sec,
                    "duration_sec": duration_sec,
                    "recovery_timeout_sec": recovery_timeout_sec,
                    "recovery_poll_interval_sec": recovery_poll_interval_sec,
                }
            )
        ),
        device_regexes=device_regexes,
    )


def create_fpf_ndp_clear_loop_step(
    target_interface: str,
    neighbor_host: str,
    every_sec: int = 1,
    duration_sec: int = 120,
    device_regexes: t.Optional[t.List[str]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Repeatedly clear the NDP table over a window on the target GTSW.

    Calls the sw-agent bulk neighbor-flush Thrift API every ``every_sec`` for
    ``duration_sec`` — a persistent NDP flush that exercises neighbor
    re-resolution under sustained clearing during a NIC-side link-flap FPF
    test. Implemented as a CUSTOM_STEP (no new StepName enum).

    Args:
        target_interface: Exact local interface whose NDP entries are cleared.
        neighbor_host: Exact LLDP neighbor expected on ``target_interface``.
        every_sec: Seconds between successive clears (default 1).
        duration_sec: Total clearing window in seconds (default 120).
        device_regexes: Optional device-regex scope (e.g. the DUT GTSW).
        description: Custom step description.
    """
    if not target_interface or not neighbor_host:
        raise ValueError("NDP clear requires target_interface and neighbor_host")
    if any(
        isinstance(value, bool) or not isinstance(value, (int, float))
        for value in (every_sec, duration_sec)
    ) or not all(
        math.isfinite(float(value)) and float(value) > 0
        for value in (every_sec, duration_sec)
    ):
        raise ValueError("NDP clear duration and cadence must be finite and > 0")
    slot_ratio = float(duration_sec) / float(every_sec)
    if not math.isclose(
        slot_ratio,
        round(slot_ratio),
        rel_tol=0.0,
        abs_tol=1e-9,
    ):
        raise ValueError(
            "NDP clear duration_sec must be an exact multiple of every_sec"
        )
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or f"Clear NDP every {every_sec}s for {duration_sec}s",
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_ndp_clear_loop",
                    "target_interface": target_interface,
                    "neighbor_host": neighbor_host,
                    "every_sec": every_sec,
                    "duration_sec": duration_sec,
                }
            )
        ),
        device_regexes=device_regexes,
    )


def _add_skip_start_traffic_param(
    params: t.Dict[str, t.Any], start_traffic: bool
) -> None:
    if not start_traffic:
        params["skip_start_traffic"] = True


def _skip_start_traffic_step_params(start_traffic: bool) -> t.Optional[Params]:
    params: t.Dict[str, t.Any] = {}
    _add_skip_start_traffic_param(params, start_traffic)
    return Params(json_params=json.dumps(params)) if params else None


def create_fpf_rapid_flap_step(
    interfaces_by_device: t.Dict[str, t.List[str]],
    duration_sec: int,
    flap_interval_sec: int = 1,
    device_regexes: t.Optional[t.List[str]] = None,
    description: t.Optional[str] = None,
    start_traffic: bool = True,
) -> Step:
    """Rapidly flap per-device interfaces over a window.

    Wraps the driver's ``async_do_rapid_interface_flaps`` (tx_disable -> sleep
    0.1 -> tx_enable per flap). At runtime the step picks the entry in
    ``interfaces_by_device`` matching the DUT it runs on and flaps those ports
    ``duration_sec // flap_interval_sec`` times. Used for the all-downlinks /
    all-uplinks rapid-flap FPF tests; the interface map is supplied by the config
    (e.g. via LLDP discovery). Implemented as a CUSTOM_STEP (no new StepName).

    Args:
        interfaces_by_device: {device_name: [interface, ...]} resolved map.
        duration_sec: Total flap window in seconds.
        flap_interval_sec: Seconds between flaps (== interval_to_link_up); also
            the per-flap cost used to derive the flap count (default 1).
        device_regexes: Optional device-regex scope.
        description: Custom step description.
        start_traffic: Whether the generic step pre-hook should start IXIA.
    """
    params_dict = {
        "custom_step_name": "fpf_rapid_flap",
        "interfaces_by_device": interfaces_by_device,
        "duration_sec": duration_sec,
        "flap_interval_sec": flap_interval_sec,
    }
    _add_skip_start_traffic_param(params_dict, start_traffic)
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or f"Rapid-flap interfaces for {duration_sec}s "
        f"({', '.join(interfaces_by_device.keys())})",
        step_params=Params(json_params=json.dumps(params_dict)),
        device_regexes=device_regexes,
    )


def create_snake_rapid_a_end_flap_step(
    duration_sec: int,
    flap_interval_sec: int = 6,
    device_regexes: t.Optional[t.List[str]] = None,
    description: t.Optional[str] = None,
    neighbor_hostnames: t.Optional[t.List[str]] = None,
) -> Step:
    """Rapidly flap the A-end of every snake circuit over a window.

    CUSTOM_STEP wrapping the driver's ``async_do_rapid_interface_flaps``
    (wedge_qsfp_util tx_disable/tx_enable). At run time the handler
    (``snake_rapid_a_end_flap``) resolves this DUT's snake circuits from LLDP.
    It supports same-device loopbacks and an explicit cross-device peer list;
    IXIA taps and management ports are excluded. The handler selects one local
    endpoint per circuit and flaps that set repeatedly until
    ``duration_sec`` of WALL TIME has elapsed, holding ``flap_interval_sec`` s
    between flaps. tx_disabling the A-end downs the whole circuit, so only one
    end per circuit is toggled (gearbox sibling-lane safe).

    ``duration_sec`` is a deadline, not a flap count. A flap costs
    ``flap_interval_sec`` PLUS two ``wedge_qsfp_util`` invocations across every
    A-end, which dominates on wide snakes (measured ~18.7s per flap against a 6s
    interval on fboss159's 95 A-ends). The achieved flap count is therefore a
    dependent variable and is logged by the handler; the step may overrun the
    deadline by at most one flap, since the final flap is never interrupted
    mid-cycle.

    Args:
        duration_sec: wall-clock flap window in seconds.
        flap_interval_sec: seconds to hold the link UP between flaps
            (== interval_to_link_up, default 6). NOT the per-flap cost.
        device_regexes: Optional device-regex scope.
        description: Custom step description.
        neighbor_hostnames: Optional explicit peer devices for cross-device
            snakes. The local endpoint of every link facing these peers is
            selected instead of requiring a same-device loopback.
    """
    step_params: t.Dict[str, t.Any] = {
        "custom_step_name": "snake_rapid_a_end_flap",
        "duration_sec": duration_sec,
        "flap_interval_sec": flap_interval_sec,
    }
    if neighbor_hostnames is not None:
        step_params["neighbor_hostnames"] = neighbor_hostnames

    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or f"Rapid-flap snake A-ends for {duration_sec}s "
        f"(interval={flap_interval_sec}s)",
        step_params=Params(json_params=json.dumps(step_params)),
        device_regexes=device_regexes,
    )


def create_clear_port_stats_step(
    device_regexes: t.Optional[t.List[str]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Clear all device port counters on the DUT (CUSTOM_STEP).

    Wraps the driver's ``async_clear_all_port_counters`` via the
    ``snake_clear_port_stats`` handler. Distinct from
    ``create_clear_traffic_stats_step`` (which clears IXIA traffic-generator
    stats); this clears the device's own interface/port counters.
    """
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or "Clear all device port counters",
        step_params=Params(
            json_params=json.dumps({"custom_step_name": "snake_clear_port_stats"})
        ),
        device_regexes=device_regexes,
    )


def create_fpf_rapid_flap_step_lldp(
    neighbor_pattern: t.Optional[str] = None,
    duration_sec: int = 0,
    flap_interval_sec: int = 1,
    neighbor_hosts: t.Optional[t.List[str]] = None,
    flap_down_time_sec: float = 6.0,
    flap_up_time_sec: float = 6.0,
    fail_closed: bool = False,
    expected_interfaces: t.Optional[t.List[str]] = None,
    require_exact_neighbor_hosts: bool = False,
    final_up_timeout_sec: int = 60,
    final_up_poll_interval_sec: int = 5,
    nic_recovery_by_interface: t.Optional[
        t.Dict[str, t.Dict[str, t.Union[str, int]]]
    ] = None,
    device_regexes: t.Optional[t.List[str]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Rapid-flap variant that resolves interfaces from LLDP at run time.

    Unlike ``create_fpf_rapid_flap_step``, which takes a pre-resolved
    ``{device: [interface]}`` map (configs build at import time with no device
    access), this variant defers interface selection to step execution: the
    handler calls ``async_get_lldp_neighbors`` on the DUT driver and picks the
    local interfaces whose LLDP remote system name matches either an explicit
    ``neighbor_hosts`` set (exact match, preferred) or a ``neighbor_pattern``
    (fnmatch shell glob, fallback).

    The handler flaps the resolved set on a WALL-CLOCK bound: it keeps issuing
    single flaps until ``duration_sec`` elapses, so the step always stops on
    time even when each flap of many ports takes minutes. ``flap_down_time_sec``
    controls how long each port is held tx_disabled per flap.

    Use this for tc32/tc33-style downlink/uplink flap tests when the testbed
    wiring may change — pass an explicit ``neighbor_hosts`` list (e.g. the
    configured ``GPU_HOSTS``) to scope precisely, or a stable PATTERN (e.g.
    ``"stsw*"`` for the spine) instead of hardcoding lane breakouts.

    Args:
        neighbor_pattern: fnmatch glob matched (case-insensitive) against the
            LLDP remote system name. Drivers strip ``.tfbnw.net`` /
            ``.facebook.com`` before exposing the name. Used only when
            ``neighbor_hosts`` is not set.
        duration_sec: Total flap window in seconds (wall-clock bound).
        flap_interval_sec: Seconds between flaps / link-up settle; default 1.
        neighbor_hosts: explicit list of remote system names to match exactly
            (domain-stripped, case-insensitive). Preferred over the glob.
        flap_down_time_sec: Seconds the port is held tx_disabled per cycle;
            default 6.
        flap_up_time_sec: Seconds the port is held tx_enabled (UP) per cycle;
            default 6. Each flap cycle is a full on-box loop —
            ``tx_enable -> sleep up -> tx_disable -> sleep down`` — and the
            handler leaves the link UP at the end. ``flap_interval_sec`` is
            unused with the symmetric cycle.
        fail_closed: Opt into fatal discovery/execution/restore errors and
            positive final-UP verification. False preserves legacy callers.
        expected_interfaces: Exact LLDP-resolved interface set required when
            fail_closed is enabled.
        require_exact_neighbor_hosts: Require exact explicit-host LLDP coverage.
        final_up_timeout_sec: Maximum wait for final admin+oper UP state.
        final_up_poll_interval_sec: Final-state polling interval.
        nic_recovery_by_interface: Optional exact interface -> {host, dev, lane}
            PAOS-UP fallback for an admin-UP/oper-DOWN latch.
        device_regexes: Optional device-regex scope (e.g. the DUT GTSW).
        description: Custom step description.
    """
    if fail_closed and not expected_interfaces:
        raise ValueError(
            "fail_closed rapid flap requires a non-empty exact "
            "expected_interfaces scope"
        )

    params: t.Dict[str, t.Any] = {
        "custom_step_name": "fpf_rapid_flap_lldp",
        "neighbor_pattern": None if neighbor_hosts else neighbor_pattern,
        "neighbor_hosts": neighbor_hosts,
        "duration_sec": duration_sec,
        "flap_interval_sec": flap_interval_sec,
        "down_time_sec": flap_down_time_sec,
        "up_time_sec": flap_up_time_sec,
    }
    if fail_closed:
        params.update(
            {
                "fail_closed": True,
                "expected_interfaces": expected_interfaces,
                "require_exact_neighbor_hosts": require_exact_neighbor_hosts,
                "final_up_timeout_sec": final_up_timeout_sec,
                "final_up_poll_interval_sec": final_up_poll_interval_sec,
                "nic_recovery_by_interface": nic_recovery_by_interface,
            }
        )
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or (
            "Rapid-flap LLDP-resolved interfaces "
            f"(neighbors~={neighbor_hosts or neighbor_pattern!r}) "
            f"for {duration_sec}s"
        ),
        step_params=Params(json_params=json.dumps(params)),
        device_regexes=device_regexes,
    )


def create_fpf_multi_gtsw_rapid_flap_step(
    gtsws: t.List[str],
    duration_sec: int,
    neighbor_hosts: t.Optional[t.List[str]] = None,
    neighbor_pattern: t.Optional[str] = None,
    flap_down_time_sec: float = 7.0,
    flap_up_time_sec: float = 7.0,
    flap_interval_sec: int = 1,
    churn_service: t.Optional[taac_types.Service] = None,
    churn_action: str = "restart",
    churn_every_sec: int = 120,
    churn_initial_delay_sec: int = 0,
    churn_recovery_timeout_sec: int = 0,
    churn_recovery_poll_interval_sec: int = 5,
    churn_devices: t.Optional[t.List[str]] = None,
    uniform_interface_discovery: bool = False,
    final_up_timeout_sec: int = 60,
    final_up_poll_interval_sec: int = 5,
    retry_final_cleanup_after_churn: bool = False,
    final_cleanup_service_recovery_timeout_sec: int = 120,
    final_cleanup_retry_timeout_sec: int = 120,
    fail_closed: bool = False,
    expected_interfaces: t.Optional[t.List[str]] = None,
    require_exact_neighbor_hosts: bool = False,
    nic_recovery_by_gtsw_interface: t.Optional[
        t.Dict[str, t.Dict[str, t.Dict[str, t.Union[str, int]]]]
    ] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Flap the links facing a GPU host across MANY GTSWs CONCURRENTLY.

    Single CUSTOM_STEP that, for every GTSW in ``gtsws``, builds that GTSW's
    driver, resolves (at run time, via LLDP) the local interfaces facing
    ``neighbor_hosts`` (the chosen rtptest GPU host), and runs a wall-clock
    bounded symmetric flap loop on them. All GTSWs flap in PARALLEL
    (``asyncio.gather`` inside the handler) — the runner's per-Step device
    fan-out is sequential, so cross-GTSW parallelism lives in the handler.

    Optionally runs a CONCURRENT service-churn loop for the same window: when
    ``churn_service`` is set, every ``churn_every_sec`` it ``restart``s
    (graceful) or ``crash``es (SIGKILL) the service across ``churn_devices``
    (defaults to ``gtsws``) in parallel. Models "flap all GTSWs AND restart
    bgpd/fsdb/wedge_agent every 2 min in parallel".

    Args:
        gtsws: GTSW hostnames to flap (each gets its own driver).
        duration_sec: total flap window in seconds (wall-clock bound).
        neighbor_hosts: GPU host(s) whose facing links are flapped (exact match).
        neighbor_pattern: fnmatch glob fallback when neighbor_hosts is empty.
        flap_down_time_sec: per-cycle link-down hold (default 7).
        flap_up_time_sec: per-cycle link-up hold (default 7).
        flap_interval_sec: interval_to_link_up passed to the driver (default 1).
        churn_service: optional service to churn in parallel; omit for pure flap.
        churn_action: "restart" (default) or "crash".
        churn_every_sec: seconds between churn rounds (default 120 = 2 min).
        churn_initial_delay_sec: seconds of active flapping before the first
            churn round. Zero preserves the legacy immediate-first-round mode.
        churn_recovery_timeout_sec: when positive, require the churned service
            to return ACTIVE within this timeout after every action.
        churn_recovery_poll_interval_sec: service recovery polling interval.
        churn_devices: devices to churn (defaults to ``gtsws``).
        final_up_timeout_sec: maximum wait for every touched interface to be
            admin-enabled and operationally UP after cleanup (default 60).
        final_up_poll_interval_sec: final-state polling interval (default 5).
        fail_closed: Opt into fatal discovery/execution/restore errors and
            positive final-UP verification. False preserves legacy callers.
        expected_interfaces: Exact interface set required on each GTSW.
        require_exact_neighbor_hosts: Require exact explicit-host LLDP coverage.
        nic_recovery_by_gtsw_interface: Optional GTSW -> interface ->
            {host, dev, lane} PAOS-UP fallback for an admin-UP/oper-DOWN latch.
        description: Custom step description.
    """
    if fail_closed and not expected_interfaces:
        raise ValueError(
            "fail_closed multi-GTSW rapid flap requires a non-empty exact "
            "expected_interfaces scope"
        )
    if churn_service is not None and churn_action not in ("restart", "crash"):
        raise ValueError(
            f"Unsupported service churn action {churn_action!r}; expected "
            "'restart' or 'crash'"
        )
    if retry_final_cleanup_after_churn and churn_service is None:
        raise ValueError("retry_final_cleanup_after_churn requires churn_service")

    params: t.Dict[str, t.Any] = {
        "custom_step_name": "fpf_multi_gtsw_rapid_flap",
        "gtsws": gtsws,
        "neighbor_hosts": neighbor_hosts,
        "neighbor_pattern": None if neighbor_hosts else neighbor_pattern,
        "duration_sec": duration_sec,
        "down_time_sec": flap_down_time_sec,
        "up_time_sec": flap_up_time_sec,
        "flap_interval_sec": flap_interval_sec,
        "churn_every_sec": churn_every_sec,
        "churn_action": churn_action,
        "churn_devices": churn_devices,
        "uniform_interface_discovery": uniform_interface_discovery,
    }
    if churn_initial_delay_sec:
        params["churn_initial_delay_sec"] = churn_initial_delay_sec
    if churn_recovery_timeout_sec:
        params["churn_recovery_timeout_sec"] = churn_recovery_timeout_sec
    if fail_closed:
        params.update(
            {
                "fail_closed": True,
                "expected_interfaces": expected_interfaces,
                "require_exact_neighbor_hosts": require_exact_neighbor_hosts,
                "final_up_timeout_sec": final_up_timeout_sec,
                "final_up_poll_interval_sec": final_up_poll_interval_sec,
                "nic_recovery_by_gtsw_interface": (nic_recovery_by_gtsw_interface),
            }
        )
    if churn_service is not None:
        params["churn_service"] = int(churn_service.value)
        params["churn_recovery_poll_interval_sec"] = churn_recovery_poll_interval_sec
    if retry_final_cleanup_after_churn:
        params.update(
            {
                "retry_final_cleanup_after_churn": True,
                "final_cleanup_service_recovery_timeout_sec": (
                    final_cleanup_service_recovery_timeout_sec
                ),
                "final_cleanup_retry_timeout_sec": final_cleanup_retry_timeout_sec,
            }
        )
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or (
            f"Concurrently flap {len(gtsws)} GTSW(s) facing "
            f"{neighbor_hosts or neighbor_pattern} for {duration_sec}s"
            + (
                f" + {churn_action} {churn_service.name} every {churn_every_sec}s"
                if churn_service is not None
                else ""
            )
        ),
        step_params=Params(json_params=json.dumps(params)),
    )


def create_fpf_multi_device_drain_step(
    devices: t.List[str],
    drain: bool,
    description: t.Optional[str] = None,
) -> Step:
    """Drain or undrain MULTIPLE devices simultaneously (on-box soft-drain).

    Single CUSTOM_STEP that builds each device's driver and issues the on-box
    device soft-drain (or undrain) across all of them in PARALLEL via
    ``asyncio.gather`` — so e.g. gtsw001 and gtsw005 drain "at the same time"
    rather than the runner's sequential per-device Step fan-out.

    Args:
        devices: device hostnames to drain/undrain.
        drain: True to drain, False to undrain.
        description: Custom step description.
    """
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or f"{'Drain' if drain else 'Undrain'} {len(devices)} device(s): {devices}",
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_multi_device_drain",
                    "devices": devices,
                    "is_drain": drain,
                }
            )
        ),
    )


def create_fpf_gar_set_links_step(
    targets: t.List[t.Dict[str, t.Any]],
    mode: str,
    disrupt: bool,
    device_regexes: t.Optional[t.List[str]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Disrupt or restore explicit GTSW-STSW member links for GAR tests.

    Each target contains a device hostname and the exact interface list. The
    custom step handles multiple devices concurrently, supports held admin-down
    and per-interface soft-drain, and verifies the resulting state by read-back.
    """
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or f"GAR {mode} {'disrupt' if disrupt else 'restore'} on {len(targets)} pair(s)",
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_gar_set_links",
                    "targets": targets,
                    "mode": mode,
                    "disrupt": disrupt,
                }
            )
        ),
        device_regexes=device_regexes,
    )


def create_fpf_gar_validate_step(
    pairs: t.List[t.Dict[str, t.Any]],
    prefix_base: str,
    prefix_count: int,
    increment_step: str = "0:0:1::",
    timeout_sec: int = 120,
    poll_interval_sec: int = 5,
    device_regexes: t.Optional[t.List[str]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Validate GAR BGP and Agent/FIB signals for a scaled prefix set.

    Each pair specifies source, spine, observer, and expected_capacity. For
    nonzero capacity the validator checks every prefix at all three devices;
    for zero capacity it requires the prefixes to be pruned from both spine and
    observer while remaining locally originated on the source GTSW.
    """
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or "Validate scaled GAR BGP and Agent signals",
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_gar_validate",
                    "pairs": pairs,
                    "prefix_base": prefix_base,
                    "prefix_count": prefix_count,
                    "increment_step": increment_step,
                    "timeout_sec": timeout_sec,
                    "poll_interval_sec": poll_interval_sec,
                }
            )
        ),
        device_regexes=device_regexes,
    )


def create_fpf_nic_mstreg_paos_step(
    host: str,
    dev: int,
    lane: int,
    admin_up: bool,
    state_timeout_sec: float = 30.0,
    state_poll_interval_sec: float = 1.0,
    verify_link_health: bool = False,
    description: t.Optional[str] = None,
) -> Step:
    """Set one NIC PAOS admin state and fail unless readback reaches it."""
    action = "UP" if admin_up else "DOWN"
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or f"NIC-side mstreg PAOS {action} on {host}: dev={dev} lane={lane}",
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_nic_mstreg_paos",
                    "host": host,
                    "dev": int(dev),
                    "lane": int(lane),
                    "admin_up": bool(admin_up),
                    "state_timeout_sec": float(state_timeout_sec),
                    "state_poll_interval_sec": float(state_poll_interval_sec),
                    "verify_link_health": bool(verify_link_health),
                }
            )
        ),
    )


def create_fpf_nic_mstreg_verify_link_step(
    host: str,
    dev: int,
    lane: int,
    timeout_sec: float = 120.0,
    poll_interval_sec: float = 2.0,
    description: t.Optional[str] = None,
) -> Step:
    """Require PAOS UP plus an Active mlxlink state with status opcode zero."""
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or f"Verify NIC link health on {host}: dev={dev} lane={lane}",
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_nic_mstreg_verify_link",
                    "host": host,
                    "dev": int(dev),
                    "lane": int(lane),
                    "timeout_sec": float(timeout_sec),
                    "poll_interval_sec": float(poll_interval_sec),
                }
            )
        ),
    )


def create_fpf_nic_mstreg_flap_step(
    host: str,
    dev: int,
    lane: int,
    duration_sec: float = 900.0,
    down_time_sec: float = 2.0,
    up_time_sec: float = 2.0,
    state_timeout_sec: float = 30.0,
    state_poll_interval_sec: float = 1.0,
    final_cleanup_timeout_sec: float = 120.0,
    description: t.Optional[str] = None,
) -> Step:
    """Deadline-bounded NIC-side mstreg PAOS flap of one GPU-host lane.

    Issues the same admin_status DOWN/UP sequence that
    ``scripts/pavanpatil/fpf_host_signal_test.py --flap-dev/--flap-lane`` runs
    against the GPU NIC. The handler computes the PCIe BDF deterministically
    from ``dev`` + ``lane`` (no ethtool probe), then loops until the monotonic
    ``duration_sec`` deadline, each round running

      DOWN: mstreg -d <BDF> --reg_name PAOS \\
              --set "admin_status=2,ase=1,fd=1" -i "local_port=1"
      UP:   mstreg -d <BDF> --reg_name PAOS \\
              --set "admin_status=1,ase=1,fd=1" -i "local_port=1"

    with ``down_time_sec`` after DOWN and ``up_time_sec`` after UP. Every state
    transition is read back. A bounded ``finally`` cleanup always commands and
    verifies UP, including on command failure or cancellation. This is a real
    link-down event on the NIC side (the GTSW
    sees NDP go away on the peer port and withdraws the VF on that lane), so it
    is the genuine trigger for the tc37 NIC-side link-flap test rather than the
    thrift-admin placeholder previously used there.

    The BDF is ``"<DEV_BLOCK>:03:00.<LANE>"`` where ``DEV_BLOCK`` is fixed per
    GPU/dev index (dev0=0000, dev1=0002, dev2=0010, dev3=0012), the middle block
    ``03`` is constant, and the PCIe function ``00.<LANE>`` carries the lane id.
    Example: dev0 lane1 -> ``0000:03:00.1``; dev2 lane7 -> ``0010:03:00.7``.

    The step runs HOST-SIDE, not on a switch DUT: the rtptest GPU hosts are not
    FBOSS devices, are not in ``endpoints`` as DUTs, and have no per-driver SSH
    plumbing in TAAC. So ``device_regexes`` is not set; the handler always SSHes
    to the supplied ``host`` (via the same ``ssh`` CLI + Meta-SSH-CA pattern
    used by ``fpf_ib_traffic_task.async_ssh_run`` — asyncssh-key auth does NOT
    carry the root cert, but the caller's SSH cert/agent does, exactly like
    ``fpf_host_signal_test.py``).

    Args:
        host: GPU host (e.g. ``"rtptest1555.mwg2"``) to flap a beth lane on.
        dev: GPU device index (0..3). Maps to the PCIe DEV_BLOCK.
        lane: Lane within the GPU device (0..7). Maps to the PCIe function.
        duration_sec: Wall-clock flap duration (default 900 seconds).
        down_time_sec: Hold time after verified DOWN (default 2 seconds).
        up_time_sec: Hold time after verified UP (default 2 seconds).
        state_timeout_sec: Per-transition PAOS/oper readback timeout.
        state_poll_interval_sec: PAOS readback poll interval.
        final_cleanup_timeout_sec: Bound for the mandatory final UP cleanup.
        description: Custom step description.
    """
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or (
            f"NIC-side mstreg PAOS flap on {host}: dev={dev} lane={lane}, "
            f"{duration_sec:g}s with {down_time_sec:g}s DOWN/"
            f"{up_time_sec:g}s UP"
        ),
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_nic_mstreg_flap",
                    "host": host,
                    "dev": int(dev),
                    "lane": int(lane),
                    "duration_sec": float(duration_sec),
                    "down_time_sec": float(down_time_sec),
                    "up_time_sec": float(up_time_sec),
                    "state_timeout_sec": float(state_timeout_sec),
                    "state_poll_interval_sec": float(state_poll_interval_sec),
                    "final_cleanup_timeout_sec": float(final_cleanup_timeout_sec),
                }
            )
        ),
    )


def create_fpf_restart_ib_traffic_step(
    server: str,
    clients: t.List[str],
    binary_path: t.Optional[str] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Kill + restart the long-lived ``ib_write_bw`` flow on server + clients.

    Host-side CUSTOM_STEP (no switch DUT) that mirrors ``FpfStartIbTrafficTask``:
    it pkills any existing ib_write_bw on every host, restarts the server then
    each client, and confirms the processes are up. Use it at the HEAD of a
    longevity playbook (before the soak) to recover from a flap-wedged per-lane
    QP (e.g. beth0 egress stuck at 0) — a traffic-tooling artifact — so the
    longevity host-spray check observes real egress. The command, GID discovery
    and SSH transport are reused verbatim from the ib-traffic task, so the
    restarted flow is byte-identical to the setup flow.

    Args:
        server: server host (e.g. ``"rtptest1544.mwg2"``).
        clients: client host(s) (non-empty).
        binary_path: Absolute ib_write_bw path. Defaults to /usr/bin/ib_write_bw.
        description: Custom step description.
    """
    payload: t.Dict[str, t.Any] = {
        "custom_step_name": "fpf_restart_ib_traffic",
        "server": server,
        "clients": clients,
    }
    if binary_path is not None:
        payload["binary_path"] = binary_path
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or f"Restart ib_write_bw: server={server} clients={clients}",
        step_params=Params(json_params=json.dumps(payload)),
    )


def create_fpf_ensure_traffic_step(
    server: str,
    clients: t.List[str],
    binary_path: t.Optional[str] = None,
    device: t.Optional[str] = None,
    gid_iface: t.Optional[str] = None,
    gid_prefix: t.Optional[str] = None,
    gid_index: t.Optional[int] = None,
    port: t.Optional[int] = None,
    msg_size: t.Optional[int] = None,
    qp: t.Optional[int] = None,
    tclass: t.Optional[int] = None,
    iters: t.Optional[int] = None,
    min_egress_gbps: t.Optional[float] = None,
    settle_sec: t.Optional[int] = None,
    ods_window_sec: t.Optional[int] = None,
    traffic_floor_gbps: t.Optional[float] = None,
    description: t.Optional[str] = None,
) -> Step:
    """STRICT per-playbook traffic precheck (host-side CUSTOM_STEP).

    Verifies all 4 RDMA traffic planes (beth0-3) carry traffic on server+clients
    by sampling ``/sys/class/net/bethN/statistics/tx_bytes`` directly (no ODS).
    If all planes collapse or the exact configured process is absent/wrong, it
    restarts ib_write_bw and re-checks process identity, ODS egress, and direct
    lane rates. A partial dead-lane result fails without remediation so a fabric
    verdict cannot be masked. Place at the HEAD of a subsequent playbook stage
    so the preceding disruption verdict is recorded before any recovery.

    Args:
        server: server host (e.g. ``"rtptest1544.mwg2"``).
        clients: client host(s) (non-empty).
        binary_path / device / gid_iface / gid_prefix / gid_index / port /
            msg_size / qp / tclass / iters: The exact setup-time ib_write_bw
            contract. Supplying these prevents recovery from silently using
            different defaults.
        min_egress_gbps / settle_sec / ods_window_sec: ODS recovery-validation
            contract, shared with the setup task.
        traffic_floor_gbps: per-plane egress floor in Gbps (default 5.0 in the
            handler — catches a dead/0 plane while tolerating normal variation).
        description: Custom step description.
    """
    payload: t.Dict[str, t.Any] = {
        "custom_step_name": "fpf_ensure_traffic",
        "server": server,
        "clients": clients,
    }
    optional_params = {
        "binary_path": binary_path,
        "device": device,
        "gid_iface": gid_iface,
        "gid_prefix": gid_prefix,
        "gid_index": gid_index,
        "port": port,
        "msg_size": msg_size,
        "qp": qp,
        "tclass": tclass,
        "iters": iters,
        "min_egress_gbps": min_egress_gbps,
        "settle_sec": settle_sec,
        "ods_window_sec": ods_window_sec,
    }
    payload.update(
        {key: value for key, value in optional_params.items() if value is not None}
    )
    if traffic_floor_gbps is not None:
        payload["traffic_floor_gbps"] = traffic_floor_gbps
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or f"Ensure traffic on all 4 planes: server={server} clients={clients}",
        step_params=Params(json_params=json.dumps(payload)),
    )


def create_fpf_restart_hrt_step(
    hosts: t.List[str],
    description: t.Optional[str] = None,
) -> Step:
    """Restart the HostReachTracker (HRT) service on the GPU/BE host(s).

    Host-side CUSTOM_STEP (no switch DUT) that SSHes to each rtptest BE node and
    runs ``systemctl restart metalos.wds.hostreachtracker``, then confirms the
    unit is ``active``. HRT runs on the GPU host (not a FBOSS switch), so this
    uses the host-SSH transport like the ib-traffic / NIC-flap steps rather than
    the FbossSwitchInternal driver. Pair it with a longevity (settle) step so HRT
    re-subscribes to FSDB and rebuilds its 32 sessions before postchecks run.

    Args:
        hosts: GPU/BE host(s) to restart HRT on (e.g. ``["rtptest1544.mwg2"]``).
        description: Custom step description.
    """
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or f"Restart HostReachTracker on {hosts}",
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_restart_hrt",
                    "hosts": hosts,
                }
            )
        ),
    )


def create_fpf_wait_hrt_warmboot_step(
    host: str,
    phase: str = "complete",
    timeout_sec: float = 180.0,
    poll_interval_sec: float = 0.5,
    expected_devices: int = 8,
    expected_subscribers: int = 32,
    description: t.Optional[str] = None,
) -> Step:
    """Poll HRT counters until a specific warmboot phase is proven."""
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description or f"Wait for HRT warmboot phase {phase} on {host}",
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_wait_hrt_warmboot",
                    "host": host,
                    "phase": phase,
                    "timeout_sec": timeout_sec,
                    "poll_interval_sec": poll_interval_sec,
                    "expected_devices": expected_devices,
                    "expected_subscribers": expected_subscribers,
                }
            )
        ),
    )


def create_fpf_restart_hrt_and_link_drain_step(
    host: str,
    target_device: str,
    interfaces: t.List[str],
    mutation_token: str,
    description: t.Optional[str] = None,
) -> Step:
    """Start HRT restart and link drain concurrently for WB-14."""
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or f"Restart HRT on {host} and drain {target_device} {interfaces} concurrently",
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_restart_hrt_and_link_drain",
                    "host": host,
                    "target_device": target_device,
                    "interfaces": interfaces,
                    "mutation_token": mutation_token,
                }
            )
        ),
    )


def create_fpf_up_port_baseline_step(
    *,
    action: str,
    devices: t.List[str],
    baseline_key: str,
    expected_interfaces_by_device: t.Optional[t.Mapping[str, t.Sequence[str]]] = None,
    device_regexes: t.Optional[t.List[str]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Capture or verify the exact run-scoped set of operationally-UP ports."""
    if action not in {"capture", "verify"}:
        raise ValueError("action must be 'capture' or 'verify'")
    if not devices:
        raise ValueError("devices must be non-empty")
    if not baseline_key:
        raise ValueError("baseline_key must be non-empty")
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "fpf_up_port_baseline",
        "action": action,
        "devices": devices,
        "baseline_key": baseline_key,
    }
    if expected_interfaces_by_device is not None:
        params["expected_interfaces_by_device"] = {
            str(device): [str(interface) for interface in interfaces]
            for device, interfaces in expected_interfaces_by_device.items()
        }
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or f"{action.title()} UP-port baseline {baseline_key!r} on {devices}",
        step_params=Params(json_params=json.dumps(params)),
        device_regexes=device_regexes,
    )


def create_fpf_lldp_batched_set_interface_admin_step(
    neighbor_pattern: str,
    enable: bool,
    device_regexes: t.Optional[t.List[str]] = None,
    interface_cache_key: t.Optional[str] = None,
    use_cached_interfaces: bool = False,
    expected_interfaces: t.Optional[t.List[str]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Resolve interfaces from LLDP at runtime, then batch admin-enable/disable.

    Variant of ``create_fpf_set_interface_admin_step`` that defers interface
    selection until step execution: the handler enumerates LLDP neighbors on
    the DUT and matches the remote system name against ``neighbor_pattern``
    (fnmatch shell glob), then issues a SINGLE batched
    ``async_thrift_disable_enable_interfaces`` call over the resolved tuple.

    "Batched" here means ONE open ``async_agent_client`` context with sequential
    per-port ``setPortState`` calls inside it (FBOSS exposes no thrift RPC
    taking a list of port IDs); this is the same primitive used by the
    existing held-admin-down step, so semantics match. Use this for
    tc36-style "shut all neighbor links at once" disruption where the member
    set is testbed-specific and not knowable at config import time.

    Args:
        neighbor_pattern: fnmatch glob matched (case-insensitive) against the
            LLDP remote system name on the DUT (e.g. ``"gtsw001*"``).
        enable: True to enable (no-shut), False to disable (held admin-down).
        device_regexes: Optional device-regex scope (e.g. the DUT STSW).
        interface_cache_key: Run-scoped key under which a disable step stores
            the exact resolved interface set for a later enable step.
        use_cached_interfaces: Prefer the cached set when enabling. If the
            cache is absent, ``expected_interfaces`` is the fail-closed fallback.
        expected_interfaces: Exact allowlist for LLDP resolution and the
            LLDP-independent restore-only fallback.
        description: Custom step description.
    """
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description
        or (
            f"{'Enable' if enable else 'Disable'} ALL LLDP-resolved interfaces "
            f"(neighbors~={neighbor_pattern!r}) in one batched thrift call"
        ),
        step_params=Params(
            json_params=json.dumps(
                {
                    "custom_step_name": "fpf_lldp_batched_set_interface_admin",
                    "neighbor_pattern": neighbor_pattern,
                    "is_enable": enable,
                    **(
                        {"interface_cache_key": interface_cache_key}
                        if interface_cache_key
                        else {}
                    ),
                    **(
                        {"use_cached_interfaces": True} if use_cached_interfaces else {}
                    ),
                    **(
                        {"expected_interfaces": expected_interfaces}
                        if expected_interfaces is not None
                        else {}
                    ),
                }
            )
        ),
        device_regexes=device_regexes,
    )


def create_fpf_stsw_drain_and_reinject_steps(
    stsw: str,
    drained: bool,
    trigger_stsws: t.List[str],
    prefix_count: int,
    community_list: str,
    drain_community: t.Optional[str] = None,
    injection_groups: t.Optional[t.Sequence[t.Mapping[str, object]]] = None,
) -> t.List[Step]:
    """Drain (or undrain) an STSW plane, then re-inject the FPF prefixes.

    Composition (no new step type): drains/undrains ``stsw`` via the existing
    LOCAL_DRAINER drain/undrain step, verifies the requested state fail-closed,
    then re-injects ``prefix_count`` prefixes on ``trigger_stsws`` via
    ``create_fpf_bgp_prefix_injection_step``. When draining, an optional
    ``drain_community`` is supplied as an extra BGP community (not concatenated
    into the named community-list preset); when undraining, only the base preset
    is used.

    Used by the cascaded STSW-plane-drain + GTSW-device-drain FPF configs.

    Args:
        stsw: The STSW device to drain/undrain (LOCAL_DRAINER, device-scoped).
        drained: True to drain, False to undrain.
        trigger_stsws: Devices to (re-)inject prefixes on after the drain action.
        prefix_count: Number of prefixes to inject.
        community_list: Base community list string for the injection.
        drain_community: Optional extra community appended to ``community_list``
            when draining (ignored on undrain).
        injection_groups: Optional split-VF group definitions. When supplied,
            each group's devices, prefix base, and count are re-injected
            independently instead of advertising one prefix base on every STSW.

    Returns:
        Ordered drain/undrain, readback, and prefix-injection step(s).
    """
    action = "Drain" if drained else "Undrain"
    drain_step = create_fpf_drain_interface_step(
        interfaces=[],
        drain=drained,
        target_device=stsw,
        description=f"{action} STSW {stsw} (local drainer)",
    )
    verify_step = create_fpf_verify_disruption_step(
        interfaces=[],
        mode="device_drain",
        expect_drained=drained,
        fail_if_ineffective=True,
        target_device=stsw,
        description=f"Fail-closed readback: STSW {stsw} is {action.lower()}ed",
    )
    if injection_groups is not None:
        if not injection_groups:
            raise ValueError("injection_groups must not be empty")
        injection_steps = []
        for group in injection_groups:
            devices = group.get("devices")
            prefix_base = group.get("prefix_base")
            count = group.get("count")
            batch_size = group.get("batch_size")
            if (
                not isinstance(devices, list)
                or not devices
                or not all(isinstance(device, str) for device in devices)
                or not isinstance(prefix_base, str)
                or not isinstance(count, int)
                or count <= 0
                or (batch_size is not None and not isinstance(batch_size, int))
            ):
                raise ValueError(f"Invalid FPF VF injection group: {group!r}")
            injection_steps.append(
                create_fpf_bgp_prefix_injection_step(
                    devices=devices,
                    prefix_base=prefix_base,
                    count=count,
                    batch_size=batch_size,
                    community_list=str(group.get("community_list", community_list)),
                    extra_communities=(
                        [drain_community] if drained and drain_community else None
                    ),
                    description=(
                        f"Re-inject {count} prefixes from {prefix_base} on "
                        f"{', '.join(devices)} after {action.lower()} of {stsw}"
                    ),
                )
            )
        return [drain_step, verify_step, *injection_steps]

    return [
        drain_step,
        verify_step,
        create_fpf_bgp_prefix_injection_step(
            devices=trigger_stsws,
            count=prefix_count,
            community_list=community_list,
            extra_communities=(
                [drain_community] if drained and drain_community else None
            ),
            description=f"Re-inject {prefix_count} prefixes on "
            f"{', '.join(trigger_stsws)} after {action.lower()} of {stsw}",
        ),
    ]


def create_bgp_lifecycle_convergence_step(
    device_name: str,
    expected_established_sessions: int,
    parent_prefixes_to_ignore: t.Sequence[str],
    convergence_hard_timeout_seconds: float,
    convergence_poll_interval_seconds: float,
    *,
    require_initialized: bool = True,
    convergence_soft_threshold_seconds: float | None = None,
    convergence_trigger_time_jq_var: str | None = None,
    description: str = "Observe exact BGP lifecycle convergence",
) -> Step:
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "test_bgp_lifecycle_convergence",
        "hostname": device_name,
        "expected_established_sessions": expected_established_sessions,
        "parent_prefixes_to_ignore": list(parent_prefixes_to_ignore),
        "require_initialized": require_initialized,
        "convergence_hard_timeout_seconds": convergence_hard_timeout_seconds,
        "convergence_poll_interval_seconds": convergence_poll_interval_seconds,
    }
    if convergence_soft_threshold_seconds is not None:
        params["convergence_soft_threshold_seconds"] = (
            convergence_soft_threshold_seconds
        )
    if convergence_trigger_time_jq_var is not None:
        if not convergence_trigger_time_jq_var:
            raise ValueError("convergence_trigger_time_jq_var must be non-empty")
        params["convergence_trigger_time_jq_var"] = convergence_trigger_time_jq_var
    return create_custom_step(params_dict=params, description=description)


def create_fibagent_bgp_ready_step(
    device_name: str,
    convergence_hard_timeout_seconds: float,
    convergence_poll_interval_seconds: float,
    *,
    convergence_soft_threshold_seconds: float | None = None,
    description: str = "Wait for FibAgentBgp to serve its route table",
) -> Step:
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "wait_for_fibagent_bgp_ready",
        "hostname": device_name,
        "convergence_hard_timeout_seconds": convergence_hard_timeout_seconds,
        "convergence_poll_interval_seconds": convergence_poll_interval_seconds,
    }
    if convergence_soft_threshold_seconds is not None:
        params["convergence_soft_threshold_seconds"] = (
            convergence_soft_threshold_seconds
        )
    return create_custom_step(params_dict=params, description=description)


def create_daemon_identity_step(
    device_name: str,
    action: str,
    record_jq_var: str,
    restarted_daemons: t.Sequence[str],
    unchanged_daemons: t.Sequence[str] = (),
    rss_summary_jq_vars: t.Mapping[str, str] | None = None,
    description: str | None = None,
    observe_resources: bool = False,
    resource_max_delta: int = 0,
    resource_observe_seconds: float = 0,
    rss_after_resource_recovery: t.Sequence[str] = (),
    resource_recovery_seconds: float = 0,
) -> Step:
    """Record or verify EOS daemon PIDs and memory around a planned restart.

    ``record`` (before the restart) stores the PID of every daemon and the
    settled memory of ``restarted_daemons`` in ``record_jq_var``. ``verify``
    (after recovery) fails unless each restarted daemon has a new PID and each
    of ``unchanged_daemons`` kept its PID, then stores a before/after memory
    summary per restarted daemon in ``rss_summary_jq_vars`` for RSS_DELTA_CHECK.

    ``observe_resources`` also records the NHG and hardware-table counters and,
    on ``verify``, logs whether they come back within ``resource_max_delta``
    in ``resource_observe_seconds``. It never fails the step.

    The memory of each restarted daemon in ``rss_after_resource_recovery``
    is read only once those counters are steady (``record``) or have
    recovered (``verify``), waiting up to ``resource_recovery_seconds``.
    """
    if action not in ("record", "verify"):
        raise ValueError(f"action must be 'record' or 'verify', got {action!r}")
    if rss_after_resource_recovery and not (
        observe_resources
        and resource_recovery_seconds > 0
        and (action == "record" or resource_recovery_seconds >= resource_observe_seconds)
    ):
        raise ValueError(
            "rss_after_resource_recovery needs observe_resources and a positive "
            "resource_recovery_seconds, on verify at least resource_observe_seconds"
        )
    summary_daemons = set(rss_summary_jq_vars or {})
    if action == "verify" and summary_daemons != set(restarted_daemons):
        raise ValueError("verify needs a summary jq var per restarted daemon")
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "verify_daemon_identity",
        "hostname": device_name,
        "action": action,
        "record_jq_var": record_jq_var,
        "restarted_daemons": list(restarted_daemons),
        "unchanged_daemons": list(unchanged_daemons),
    }
    if action == "verify":
        params["rss_summary_jq_vars"] = dict(rss_summary_jq_vars or {})
    if observe_resources:
        params["observe_resources"] = True
        if action == "verify":
            params["resource_max_delta"] = resource_max_delta
            params["resource_observe_seconds"] = resource_observe_seconds
    if rss_after_resource_recovery:
        params["rss_after_resource_recovery"] = list(rss_after_resource_recovery)
        params["resource_recovery_seconds"] = resource_recovery_seconds
    if description is None:
        restarted = ", ".join(restarted_daemons)
        kept = (
            f"; {', '.join(unchanged_daemons)} keeps its PID"
            if unchanged_daemons
            else ""
        )
        description = (
            f"Record PIDs and {restarted} memory"
            if action == "record"
            else f"Verify {restarted} restarted{kept}; read {restarted} memory"
        )
        if observe_resources:
            description += (
                "; record NHG/hardware counters"
                if action == "record"
                else "; observe NHG/hardware counters"
            )
    return create_custom_step(params_dict=params, description=description)


def create_thread_cpu_monitoring_step(
    device_name: str,
    duration_minutes: int,
    thread_cpu_monitoring_interval_seconds: int = 5,
    thread_name_filter: t.Optional[t.List[str]] = None,
    enable_bgp_events: bool = True,
    enable_perf_profiling: bool = False,
    enable_offcpu_profiling: bool = False,
    enable_socket_monitoring: bool = False,
    convergence_soft_threshold_seconds: float | None = None,
    convergence_hard_timeout_seconds: float | None = None,
    convergence_poll_interval_seconds: float | None = None,
    expected_established_sessions: int | None = None,
    parent_prefixes_to_ignore: t.Sequence[str] | None = None,
    convergence_trigger_time_jq_var: str | None = None,
) -> Step:
    """
    Create a BGP++ thread CPU monitoring step.

    Args:
        device_name: Name of the device to monitor
        duration_minutes: Monitoring duration in minutes
        thread_cpu_monitoring_interval_seconds: CPU sampling interval (default: 5s)
        thread_name_filter: List of thread names to monitor (None = top 10 by CPU)
        enable_bgp_events: Enable BGP event tracking (default: True)
        enable_perf_profiling: Enable perf-based profiling (default: False)
        enable_offcpu_profiling: Enable off-CPU profiling (default: False)
        enable_socket_monitoring: Enable socket monitoring (default: False)

    Returns:
        Step object for BGP++ thread CPU monitoring
    """
    convergence_params = (
        convergence_soft_threshold_seconds,
        convergence_hard_timeout_seconds,
        convergence_poll_interval_seconds,
        expected_established_sessions,
    )
    convergence_enabled = any(value is not None for value in convergence_params)
    if convergence_enabled and not all(
        value is not None for value in convergence_params
    ):
        raise ValueError("adaptive convergence parameters must be supplied together")

    params: t.Dict[str, t.Any] = {
        "custom_step_name": "test_bgp_thread_cpu_monitor_eos_bgp_plus_plus",
        "hostname": device_name,
        "duration_minutes": duration_minutes,
        "interval_seconds": thread_cpu_monitoring_interval_seconds,
        "thread_name_filter": thread_name_filter,
        "enable_bgp_events": enable_bgp_events,
        "enable_perf_profiling": enable_perf_profiling,
        "enable_offcpu_profiling": enable_offcpu_profiling,
        "enable_socket_monitoring": enable_socket_monitoring,
    }
    if convergence_enabled:
        params.update(
            {
                "observe_lifecycle_convergence": True,
                "convergence_soft_threshold_seconds": (
                    convergence_soft_threshold_seconds
                ),
                "convergence_hard_timeout_seconds": (convergence_hard_timeout_seconds),
                "convergence_poll_interval_seconds": (
                    convergence_poll_interval_seconds
                ),
                "expected_established_sessions": expected_established_sessions,
                "parent_prefixes_to_ignore": list(parent_prefixes_to_ignore or ()),
                "require_initialized": True,
            }
        )
        if convergence_trigger_time_jq_var is not None:
            params["convergence_trigger_time_jq_var"] = convergence_trigger_time_jq_var

    return Step(
        name=StepName.CUSTOM_STEP,
        description="Monitor BGP++ thread CPU during convergence",
        step_params=Params(json_params=json.dumps(params)),
    )


def create_run_task_step(
    task_name: str,
    params_dict: t.Dict[str, t.Any],
    description: t.Optional[str] = None,
    ixia_needed: bool = False,
    start_traffic: bool = True,
    set_outer_hostname: bool = False,
) -> Step:
    """
    Create a generic step to run a task.

    Args:
        task_name: Name of the task to run
        params_dict: Parameters to pass to the task
        description: Custom description for the step
        ixia_needed: Whether the task requires Ixia
        start_traffic: Whether the generic step pre-hook should ensure IXIA
            traffic is running before the task.
        set_outer_hostname: Also copy ``params_dict["hostname"]`` to the outer
            Task field used by runner-side routing.

    Returns:
        Step object for running the task
    """
    if description is None:
        description = f"Run task: {task_name}"

    from taac.task_definitions import create_run_task

    return Step(
        name=StepName.RUN_TASK_STEP,
        description=description,
        input_json=thrift_to_json(
            RunTaskInput(
                task=create_run_task(
                    task_name=task_name,
                    params_dict=params_dict,
                    ixia_needed=ixia_needed,
                    hostname=(
                        params_dict.get("hostname") if set_outer_hostname else None
                    ),
                )
            )
        ),
        step_params=_skip_start_traffic_step_params(start_traffic),
    )


def create_ixia_api_step(
    api_name: str,
    args_dict: t.Dict[str, t.Any],
    description: t.Optional[str] = None,
    start_traffic: bool = True,
) -> Step:
    """
    Create an Ixia API step.

    Args:
        api_name: Name of the Ixia API to call
        args_dict: Arguments to pass to the API
        description: Custom description for the step
        start_traffic: Whether the generic step pre-hook should start traffic

    Returns:
        Step object for Ixia API call
    """
    if description is None:
        description = f"Call Ixia API: {api_name}"

    params = {
        "api_name": api_name,
        "args_json": json.dumps(args_dict),
    }
    _add_skip_start_traffic_param(params, start_traffic)

    return Step(
        name=StepName.INVOKE_IXIA_API_STEP,
        description=description,
        step_params=Params(json_params=json.dumps(params)),
    )


def create_ixia_device_group_toggle_step(
    enable: bool,
    device_group_name_regex: str,
    description: t.Optional[str] = None,
    require_match: bool = False,
    verify_readback: bool = False,
    *,
    expected_match_count: t.Optional[int] = None,
) -> Step:
    """
    Create a step to enable or disable IXIA device groups.

    Args:
        enable: True to enable device groups, False to disable
        device_group_name_regex: Regex pattern to match device group names
        expected_match_count: Exact number of device groups the regex must match
        description: Custom description for the step
        require_match: Fail when the regex selects no device groups
        verify_readback: Re-read and verify every selected group's Enabled value

    Returns:
        Step object for IXIA device group toggle
    """
    if expected_match_count is not None and (
        isinstance(expected_match_count, bool)
        or not isinstance(expected_match_count, int)
        or expected_match_count < 0
    ):
        raise ValueError("expected_match_count must be a non-negative integer")
    if description is None:
        action = "Enable" if enable else "Disable"
        description = (
            f"{action} IXIA device groups matching '{device_group_name_regex}'"
        )
    args_dict: t.Dict[str, t.Any] = {
        "enable": enable,
        "device_group_name_regex": device_group_name_regex,
    }
    if require_match:
        args_dict["require_match"] = True
    if verify_readback:
        args_dict["verify_readback"] = True
    if expected_match_count is not None:
        args_dict["expected_match_count"] = expected_match_count
    return create_ixia_api_step(
        api_name="toggle_device_groups",
        args_dict=args_dict,
        description=description,
    )


def create_ixia_gateway_resolution_step(
    device_group_names: t.Sequence[str],
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step that re-resolves the gateway MAC of every named device group.

    Place it right after the device groups are enabled and before a step that
    needs their BGP sessions: IXIA does not re-resolve a gateway that stayed
    unresolved, and BGP Stop/Start leaves the IP layer alone. The step fails
    while any gateway MAC is unresolved.

    Args:
        device_group_names: Exact IXIA device group names to check
        description: Custom description for the step

    Returns:
        Step object calling Ixia.refresh_and_verify_gateway_resolution
    """
    if not device_group_names:
        raise ValueError("device_group_names must name at least one device group")
    return create_ixia_api_step(
        api_name="refresh_and_verify_gateway_resolution",
        args_dict={"device_group_names": list(device_group_names)},
        description=description
        or f"Re-resolve gateway MACs of {len(device_group_names)} IXIA device group(s)",
    )


def create_ixia_all_gateway_resolution_step(
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step that re-resolves the gateway MAC of every enabled IXIA
    device group.

    Place it after a disruption that took IXIA-facing ports down: IXIA keeps
    the stale neighbor state, so the next traffic regenerate drops every flow
    and Apply fails. It does not start traffic first, since that Apply is
    what fails while the MACs are unresolved.
    """
    return create_ixia_api_step(
        api_name="refresh_and_verify_all_gateway_resolution",
        args_dict={},
        description=description or "Re-resolve every IXIA gateway MAC",
        start_traffic=False,
    )


def create_daemon_control_step(
    device_name: str,
    daemon_name: str = "Bgpcpp",
    action: str = "enable",
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to control daemon on a device.

    Args:
        device_name: Name of the device
        daemon_name: Name of the daemon to control
        action: Action to perform ("enable", "disable", "restart")
        description: Custom description for the step

    Returns:
        Step object for daemon control
    """
    if description is None:
        description = f"{action.title()} {daemon_name} daemon on {device_name}"

    return create_run_task_step(
        task_name="arista_daemon_control",
        params_dict={
            "hostname": device_name,
            "daemon_name": daemon_name,
            "action": action,
        },
        description=description,
    )


def create_run_ssh_command_step(
    cmd: str,
    description: t.Optional[str] = None,
    step_id: t.Optional[str] = None,
    device_regexes: t.Optional[t.List[str]] = None,
    log_output: bool = False,
) -> Step:
    """Run an arbitrary shell command on the DUT via SSH.

    Used in playbooks when no purpose-built step exists for the operation
    (e.g. ad-hoc CLI invocations, bespoke scripts, or commands that have
    not been wrapped in a typed step). The command runs against the
    primary device under test using the standard SSH driver; stdout/stderr
    is captured into test logs but no parsing is performed.

    Args:
        cmd: Shell command string to execute on the DUT.
        description: Optional human-readable description shown in test
            logs. If omitted, no description is rendered.
        step_id: Optional step id, used by downstream stages to reference
            this step's output via jq.
        device_regexes: Optional device patterns restricting where the command runs.
        log_output: When True the step logs the command's stdout/stderr at
            INFO level (useful for smoke/connectivity checks). Default False
            keeps the output out of the log.

    Returns:
        A `Step` with `step_name=StepName.RUN_SSH_COMMAND_STEP`.
    """
    params: t.Dict[str, t.Any] = {"cmd": cmd}
    if log_output:
        params["log_output"] = True
    return Step(
        name=StepName.RUN_SSH_COMMAND_STEP,
        step_params=Params(json_params=json.dumps(params)),
        description=description,
        id=step_id,
        device_regexes=device_regexes,
    )


def create_wedge_agent_crash_step(
    device_regexes: t.List[str],
    description: t.Optional[str] = None,
    step_id: t.Optional[str] = None,
) -> Step:
    """Crash Agent through the driver's OS-aware service-control API."""
    return create_service_interruption_step(
        service=taac_types.Service.AGENT,
        trigger=taac_types.ServiceInterruptionTrigger.CRASH,
        description=description or "Crash the wedge_agent main process with SIGKILL",
        step_id=step_id,
        device_regexes=device_regexes,
    )


def create_longevity_step(
    duration: int,
    description: t.Optional[str] = None,
    step_id: t.Optional[str] = None,
    collect_port_state: bool = False,
    poll_interval: int = 5,
    fail_on_flap: bool = True,
    start_traffic: bool = True,
) -> Step:
    """
    Create a longevity step that waits for a specified duration.

    Args:
        duration: Duration in seconds to wait
        description: Custom description for the step
        step_id: Optional step ID
        collect_port_state: When True, poll every port's operational state for
            the hold window (same source as PORT_STATE_CHECK), record per-poll
            up/down snapshots + transitions, and everpaste the full JSONL. Use
            for steady-state soaks where spontaneous link flaps must be caught
            rather than silently ridden through.
        poll_interval: Seconds between port-state polls (only used when
            collect_port_state is True).
        fail_on_flap: When collecting port state, fail the step if any monitored
            interface flaps during the hold. A steady-state longevity hold
            should see zero flaps, so any flap is a real defect.
        start_traffic: Whether the generic step pre-hook should start IXIA.

    Returns:
        Step object for longevity/wait
    """
    params_dict: t.Dict[str, t.Any] = {"duration": duration}
    _add_skip_start_traffic_param(params_dict, start_traffic)
    if description:
        params_dict["description"] = description
    if collect_port_state:
        params_dict["collect_port_state"] = True
        params_dict["poll_interval"] = poll_interval
        params_dict["fail_on_flap"] = fail_on_flap
    return Step(
        name=StepName.LONGEVITY_STEP,
        step_params=Params(json_params=json.dumps(params_dict)),
        description=description,
        id=step_id,
    )


def create_service_interruption_step(
    service: taac_types.Service,
    trigger: taac_types.ServiceInterruptionTrigger = taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
    create_cold_boot_file: bool = False,
    intentional_stop: bool = False,
    description: t.Optional[str] = None,
    step_id: t.Optional[str] = None,
    device_regexes: t.Optional[t.List[str]] = None,
    start_traffic: bool = True,
    agents: t.Optional[t.List[str]] = None,
) -> Step:
    """
    Create a step to interrupt a service (restart, crash, etc.).

    Args:
        service: The service to interrupt (e.g., Service.AGENT, Service.BGP)
        trigger: The trigger type (SYSTEMCTL_RESTART, CRASH, etc.)
        create_cold_boot_file: Whether to create a cold boot file
        intentional_stop: For an explicit SYSTEMCTL_STOP, accept systemd's
            FAILED state only when MainPID proves that the process is absent.
            This bypasses the generic driver's INACTIVE-only retry behavior.
        description: Custom description for the step
        step_id: Optional step ID
        start_traffic: Whether the generic step pre-hook should start IXIA.
        agents: Agent names to interrupt; required for
            `Service.ARISTA_CUSTOM_AGENTS`.

    Returns:
        Step object for service interruption
    """
    if (
        intentional_stop
        and trigger != taac_types.ServiceInterruptionTrigger.SYSTEMCTL_STOP
    ):
        raise ValueError("intentional_stop is valid only for SYSTEMCTL_STOP")

    input_obj = taac_types.ServiceInterruptionInput(
        name=service,
        trigger=trigger,
        create_cold_boot_file=create_cold_boot_file,
        agents=agents,
    )
    step_params_dict: t.Dict[str, t.Any] = {}
    if intentional_stop:
        step_params_dict["intentional_stop"] = True
    _add_skip_start_traffic_param(step_params_dict, start_traffic)

    return Step(
        name=StepName.SERVICE_INTERRUPTION_STEP,
        input_json=thrift_to_json(input_obj),
        description=description,
        id=step_id,
        device_regexes=device_regexes,
        step_params=(
            Params(json_params=json.dumps(step_params_dict))
            if step_params_dict
            else None
        ),
    )


def create_service_convergence_step(
    services: t.Optional[t.List[taac_types.Service]] = None,
    description: t.Optional[str] = None,
    timeout: t.Optional[int] = None,
    service_convergence_timeout: t.Optional[t.Dict[taac_types.Service, int]] = None,
    step_id: t.Optional[str] = None,
    device_regexes: t.Optional[t.List[str]] = None,
    start_traffic: bool = True,
) -> Step:
    """
    Create a step to wait for service convergence.

    Args:
        services: List of services to wait for convergence (default: [AGENT])
        description: Custom description for the step
        timeout: Optional timeout in seconds for convergence (simple timeout)
        service_convergence_timeout: Optional dict mapping services to their timeout values
        step_id: Optional step ID
        start_traffic: Whether the generic step pre-hook should start IXIA.

    Returns:
        Step object for service convergence
    """
    if services is None:
        services = [taac_types.Service.AGENT]

    if service_convergence_timeout is not None:
        convergence_input = taac_types.ServiceConvergenceInput(
            services=services, service_convergence_timeout=service_convergence_timeout
        )
    elif timeout is not None:
        convergence_input = taac_types.ServiceConvergenceInput(
            services=services, timeout=timeout
        )
    else:
        convergence_input = taac_types.ServiceConvergenceInput(services=services)

    return Step(
        name=StepName.SERVICE_CONVERGENCE_STEP,
        input_json=thrift_to_json(convergence_input),
        description=description,
        id=step_id,
        device_regexes=device_regexes,
        step_params=_skip_start_traffic_step_params(start_traffic),
    )


def create_interface_flap_step(
    enable: bool,
    interfaces: t.Optional[t.Union[str, t.List[str]]] = None,
    description: t.Optional[str] = None,
    jq_params: t.Optional[t.Dict[str, str]] = None,
    cache_params: t.Optional[t.Dict[str, str]] = None,
    transform_params: t.Optional[t.Dict[str, t.Any]] = None,
    interface_flap_method: t.Optional[int] = None,
    delay: t.Optional[int] = None,
    device_name: t.Optional[str] = None,
    sequential: bool = False,
    step_id: t.Optional[str] = None,
    start_traffic: bool = True,
    tolerate_failures: bool = False,
    eos_tx_disable_via_cmis: bool = False,
) -> Step:
    """
    Create a step to enable or disable interfaces.

    Args:
        enable: True to enable interfaces, False to disable
        interfaces: Interface name(s) or jq expression (optional if using jq_params)
        description: Custom description for the step
        jq_params: Optional jq parameters for dynamic interface resolution
        cache_params: Optional cache parameters
        transform_params: Optional transform parameters for interface selection
        interface_flap_method: Optional interface flap method (e.g., 1 for thrift API, 4 for SSH)
        delay: Optional delay between interface operations in seconds
        device_name: Optional device name for the interface flap (used with SSH method)
        sequential: Issue per-interface operations one at a time. This is useful
            for cleanup after a concurrent stress action has partially failed.
        step_id: Optional step ID
        start_traffic: Whether the generic step pre-hook should start IXIA.
        tolerate_failures: Log rather than raise when the flap cannot be
            delivered. Set this only where the device is expected to be
            unreachable, e.g. flapping concurrently with an agent coldboot.
        eos_tx_disable_via_cmis: On EOS, make FBOSS_WEDGE_QSFP_UTIL_TX write
            the CMIS Tx Disable register instead of running `transceiver
            transmitter disabled`, which EOS accepts only for coherent optics.

    Returns:
        Step object for interface flap
    """
    params_dict: t.Dict[str, t.Any] = {"enable": enable}
    if tolerate_failures:
        params_dict["tolerate_failures"] = True
    if eos_tx_disable_via_cmis:
        params_dict["eos_tx_disable_via_cmis"] = True
    if interfaces is not None:
        params_dict["interfaces"] = interfaces
    if interface_flap_method is not None:
        params_dict["interface_flap_method"] = interface_flap_method
    if delay is not None:
        params_dict["delay"] = delay
    if device_name is not None:
        params_dict["device_name"] = device_name
    if sequential:
        params_dict["sequential"] = True
    _add_skip_start_traffic_param(params_dict, start_traffic)

    params = Params(
        json_params=json.dumps(params_dict),
        jq_params=jq_params,
        cache_params=cache_params,
        transform_params=transform_params,
    )

    return Step(
        name=StepName.INTERFACE_FLAP_STEP,
        step_params=params,
        description=description,
        id=step_id,
    )


def create_continuous_interface_flap_step(
    interface_flap_method: int,
    duration_s: int,
    down_hold_s: int = 30,
    up_hold_s: int = 10,
    up_timeout_s: int = 300,
    poll_interval_s: float = 1,
    jq_params: t.Optional[t.Dict[str, str]] = None,
    transform_params: t.Optional[t.Dict[str, t.Any]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Create a step that flaps interfaces back to back for `duration_s`.

    Each iteration disables the interfaces, holds them down for `down_hold_s`,
    enables them and records how long every interface takes to read UP
    (polled every `poll_interval_s`), then holds for `up_hold_s`. The step
    fails as soon as an interface does not go down, or is not UP within
    `up_timeout_s`. Per-interface link-up statistics and a per-iteration CSV
    are logged at the end, including when the step fails.
    """
    params = Params(
        json_params=json.dumps(
            {
                "enable": True,
                "interface_flap_method": interface_flap_method,
                "continuous_flap_duration_s": duration_s,
                "down_hold_s": down_hold_s,
                "up_hold_s": up_hold_s,
                "up_timeout_s": up_timeout_s,
                "poll_interval_s": poll_interval_s,
            }
        ),
        jq_params=jq_params,
        transform_params=transform_params,
    )
    return Step(
        name=StepName.INTERFACE_FLAP_STEP,
        step_params=params,
        description=description,
    )


def create_system_reboot_step(
    trigger: taac_types.SystemRebootTrigger,
    description: t.Optional[str] = None,
    use_ipv6: bool = True,
    device_regexes: t.Optional[t.List[str]] = None,
) -> Step:
    """
    Create a step to reboot the system.

    Args:
        trigger: The reboot trigger type (FULL_SYSTEM_REBOOT, BMC_POWER_RESET, etc.)
        description: Custom description for the step
        use_ipv6: Use IPv6 for post-reboot ping reachability check
        device_regexes: Optional exact device scope for the reboot

    Returns:
        Step object for system reboot
    """
    params_dict = {"use_ipv6": use_ipv6}
    return Step(
        name=StepName.SYSTEM_REBOOT_STEP,
        input_json=thrift_to_json(taac_types.SystemRebootInput(trigger=trigger)),
        description=description,
        step_params=Params(json_params=json.dumps(params_dict)),
        device_regexes=device_regexes,
    )


def create_validation_step(
    point_in_time_checks: t.List[taac_types.PointInTimeHealthCheck],
    stage: taac_types.ValidationStage = taac_types.ValidationStage.MID_TEST,
    description: t.Optional[str] = None,
    start_traffic: bool = True,
    fail_on_failure: bool = False,
    fail_fast: bool = False,
) -> Step:
    """
    Create a validation step with point-in-time health checks.

    Args:
        point_in_time_checks: List of health checks to perform
        stage: Validation stage (PRE_TEST, MID_TEST, POST_TEST)
        description: Custom description for the step
        start_traffic: Whether the generic step pre-hook should ensure IXIA
            traffic is running. Set False for recovery validation that must run
            while traffic remains stopped.
        fail_on_failure: Whether a failed MID_TEST check must stop the workload.
        fail_fast: Report the validation step as failed as soon as a check fails

    Returns:
        Step object for validation
    """
    params_dict: t.Dict[str, t.Any] = {}
    _add_skip_start_traffic_param(params_dict, start_traffic)
    if fail_on_failure:
        params_dict["fail_on_failure"] = True
    return Step(
        name=StepName.VALIDATION_STEP,
        input_json=thrift_to_json(
            taac_types.ValidationInput(
                point_in_time_checks=point_in_time_checks,
                stage=stage,
                fail_fast=fail_fast,
            )
        ),
        description=description,
        step_params=(
            Params(json_params=json.dumps(params_dict)) if params_dict else None
        ),
    )


def create_verify_port_operational_state_step(
    interfaces: t.List[str],
    operational_state: bool,
    description: t.Optional[str] = None,
    device_regexes: t.Optional[t.List[str]] = None,
    start_traffic: bool = True,
    allow_removed: bool = False,
) -> Step:
    """
    Create a step to verify port operational state.

    Args:
        interfaces: List of interface names to verify
        operational_state: Expected operational state (True=up, False=down)
        description: Custom description for the step
        device_regexes: Optional device patterns that scope the verification
        start_traffic: Whether the generic step pre-hook should start IXIA traffic.
        allow_removed: Count an interface missing from the agent as down, e.g.
            a subport the agent config removes when a higher speed subsumes
            its lanes. Only valid with ``operational_state=False``.

    Returns:
        Step object for port state verification
    """
    if allow_removed and operational_state:
        raise ValueError("allow_removed is only valid when expecting ports down")
    params_dict: t.Dict[str, t.Any] = {
        "interfaces": interfaces,
        "operational_state": operational_state,
    }
    if allow_removed:
        params_dict["allow_removed"] = True
    _add_skip_start_traffic_param(params_dict, start_traffic)
    return Step(
        name=StepName.VERIFY_PORT_OPERATIONAL_STATE,
        step_params=Params(json_params=json.dumps(params_dict)),
        description=description,
        device_regexes=device_regexes,
    )


def create_toggle_ixia_prefix_session_flap_churn_step(
    churn_mode: str,
    churn_duration_s: int,
    enable_prefix_flap: t.Optional[bool] = None,
    enable_session_flap: t.Optional[bool] = None,
    is_all_prefix_groups: t.Optional[bool] = None,
    is_all_session_groups: t.Optional[bool] = None,
    prefix_flap_tag_names: t.Optional[t.List[str]] = None,
    session_flap_tag_names: t.Optional[t.List[str]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a TOGGLE_IXIA_PREFIX_SESSION_FLAP step with the churn_mode shape
    used by routing/dc_routing/bgp_dc/common.py sequences.

    Builds json_params with only the kwargs explicitly set (omits None values
    to preserve byte-equivalence with hand-written sequences).
    """
    payload: t.Dict[str, t.Any] = {"churn_mode": churn_mode}
    if enable_prefix_flap is not None:
        payload["enable_prefix_flap"] = enable_prefix_flap
    if enable_session_flap is not None:
        payload["enable_session_flap"] = enable_session_flap
    if is_all_prefix_groups is not None:
        payload["is_all_prefix_groups"] = is_all_prefix_groups
    if is_all_session_groups is not None:
        payload["is_all_session_groups"] = is_all_session_groups
    if prefix_flap_tag_names is not None:
        payload["prefix_flap_tag_names"] = prefix_flap_tag_names
    if session_flap_tag_names is not None:
        payload["session_flap_tag_names"] = session_flap_tag_names
    payload["churn_duration_s"] = churn_duration_s
    return Step(
        name=StepName.TOGGLE_IXIA_PREFIX_SESSION_FLAP,
        step_params=Params(json_params=json.dumps(payload)),
        description=description,
    )


def create_toggle_ixia_prefix_session_flap_step(
    bgp_peer_group_name_regex: str,
    stable_state_duration_hours: float,
    prefix_flapping_duration_hours: t.Optional[float] = None,
    network_group_name_regex: t.Optional[str] = None,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to toggle IXIA BGP prefix/session flapping.

    Args:
        bgp_peer_group_name_regex: Regex to match BGP peer group names
        stable_state_duration_hours: Duration of stable state in hours
        prefix_flapping_duration_hours: Duration of flapping in hours (variant 1)
        network_group_name_regex: Regex for network groups (variant 2 — used by hardening conveyor)
        description: Custom description for the step
    """
    payload: t.Dict[str, t.Any] = {
        "bgp_peer_group_name_regex": bgp_peer_group_name_regex,
    }
    if network_group_name_regex is not None:
        payload["network_group_name_regex"] = network_group_name_regex
    if prefix_flapping_duration_hours is not None:
        payload["prefix_flapping_duration_hours"] = prefix_flapping_duration_hours
    payload["stable_state_duration_hours"] = stable_state_duration_hours
    return Step(
        name=StepName.TOGGLE_IXIA_PREFIX_SESSION_FLAP,
        step_params=Params(json_params=json.dumps(payload)),
        description=description,
    )


def create_mass_bgp_peer_toggle_step(
    device_group_name_regex: str,
    total_step_time_hours: float,
    peer_toggle_duration_hours: t.Optional[float] = None,
    toggle_time_interval_s: t.Optional[int] = None,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step for mass BGP peer toggling.

    Args:
        device_group_name_regex: Regex to match device group names
        total_step_time_hours: Total step time in hours
        peer_toggle_duration_hours: Duration of peer toggle in hours (variant 1)
        toggle_time_interval_s: Toggle interval in seconds (variant 2 — used by hardening conveyor)
        description: Custom description for the step
    """
    payload: t.Dict[str, t.Any] = {
        "device_group_name_regex": device_group_name_regex,
    }
    if toggle_time_interval_s is not None:
        payload["toggle_time_interval_s"] = toggle_time_interval_s
    if peer_toggle_duration_hours is not None:
        payload["peer_toggle_duration_hours"] = peer_toggle_duration_hours
    payload["total_step_time_hours"] = total_step_time_hours
    return Step(
        name=StepName.MASS_BGP_PEER_TOGGLE,
        step_params=Params(json_params=json.dumps(payload)),
        description=description,
    )


def create_allocate_cgroup_memory_step(
    total_memory_pct_decimal: float,
    cgroup_slice_name: t.Optional[str] = None,
    cgroup_unit_name: t.Optional[str] = None,
    oom_score_adj: int = 1000,
    description: t.Optional[str] = None,
    slice_name: t.Optional[str] = None,
    duration: t.Optional[int] = None,
    minimum_memory_allocation: t.Optional[int] = None,
    *,
    executable_path: t.Optional[str] = None,
) -> Step:
    """
    Create a step to allocate cgroup slice memory.

    Args:
        total_memory_pct_decimal: Memory percentage as decimal (e.g., 0.25 for 25%)
        cgroup_slice_name: Name of the cgroup slice (variant 1)
        cgroup_unit_name: Name of the cgroup unit (variant 1)
        oom_score_adj: OOM score adjustment value
        slice_name: Alternative slice name kwarg (variant 2 — used by hardening conveyor)
        duration: Optional duration in seconds (variant 2)
        minimum_memory_allocation: Optional minimum memory bytes (variant 2)
        description: Custom description for the step
        executable_path: Absolute path to an already staged helper on the DUT.
            Omit to use the default /opt/memory_pressure.
    """
    payload: t.Dict[str, t.Any] = {
        "total_memory_pct_decimal": total_memory_pct_decimal,
    }
    if slice_name is not None:
        payload["slice_name"] = slice_name
    if duration is not None:
        payload["duration"] = duration
    if minimum_memory_allocation is not None:
        payload["minimum_memory_allocation"] = minimum_memory_allocation
    if cgroup_slice_name is not None:
        payload["cgroup_slice_name"] = cgroup_slice_name
    if cgroup_unit_name is not None:
        payload["cgroup_unit_name"] = cgroup_unit_name
    if executable_path is not None:
        if not os.path.isabs(executable_path) or "\0" in executable_path:
            raise ValueError("executable_path must be an absolute DUT path")
        payload["executable_path"] = executable_path
    payload["oom_score_adj"] = oom_score_adj
    return Step(
        name=StepName.ALLOCATE_CGROUP_SLICE_MEMORY_STEP,
        step_params=Params(json_params=json.dumps(payload)),
        description=description,
    )


def create_ecmp_member_static_route_step(
    max_ecmp_group: t.Optional[int] = None,
    max_ecmp_members: t.Optional[int] = None,
    nh_prefix_1: t.Optional[str] = None,
    lb_prefix_agg: t.Optional[str] = None,
    device_group_count: t.Optional[int] = None,
    delete_patcher_and_exit_step: bool = False,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step for ECMP member static route configuration.

    Args:
        max_ecmp_group: Maximum ECMP group size
        max_ecmp_members: Maximum ECMP members per group
        nh_prefix_1: Next-hop prefix
        lb_prefix_agg: Load-balanced prefix aggregate
        device_group_count: Number of device groups
        delete_patcher_and_exit_step: Whether to delete patcher and exit
        description: Custom description for the step
    """
    params_dict: t.Dict[str, t.Any] = {}
    if max_ecmp_group is not None:
        params_dict["max_ecmp_group"] = max_ecmp_group
    if max_ecmp_members is not None:
        params_dict["max_ecmp_members"] = max_ecmp_members
    if nh_prefix_1 is not None:
        params_dict["nh_prefix_1"] = nh_prefix_1
    if lb_prefix_agg is not None:
        params_dict["lb_prefix_agg"] = lb_prefix_agg
    if device_group_count is not None:
        params_dict["device_group_count"] = device_group_count
    params_dict["delete_patcher_and_exit_step"] = delete_patcher_and_exit_step

    return Step(
        name=StepName.ECMP_MEMBER_STATIC_ROUTE,
        step_params=Params(json_params=json.dumps(params_dict)),
        description=description,
    )


def create_service_restart_steps(
    service: taac_types.Service,
    convergence_services: t.Optional[t.List[taac_types.Service]] = None,
) -> t.List[Step]:
    """
    Create a list of steps to restart a service and wait for convergence.

    Args:
        service: The service to restart
        convergence_services: Services to wait for convergence (default: [AGENT, BGP])

    Returns:
        List of Step objects for service restart and convergence
    """
    if convergence_services is None:
        convergence_services = [taac_types.Service.AGENT, taac_types.Service.BGP]

    return [
        create_service_interruption_step(
            service=service,
            trigger=taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
        ),
        create_service_convergence_step(services=convergence_services),
    ]


def create_drain_undrain_step(
    drain: bool,
    drain_handler: t.Optional[taac_types.DrainHandler] = None,
    interfaces: t.Optional[t.List[str]] = None,
    description: t.Optional[str] = None,
    device_regexes: t.Optional[t.List[str]] = None,
    hard_drain_interfaces: bool = False,
    start_traffic: bool = True,
) -> Step:
    """
    Create a step to drain or undrain a device, or specific interfaces.

    Args:
        drain: True to drain, False to undrain
        drain_handler: Optional drain handler (e.g., LOCAL_DRAINER)
        interfaces: Optional list of interface names to scope the drain to
            specific links instead of the whole device. With LOCAL_DRAINER each
            interface is soft-drained on-box (BGP depreference, data plane stays
            up); with NDS the interface list is passed through to the NDS drain.
            When omitted, the whole device is drained.
        description: Custom description for the step
        device_regexes: Optional exact device scope for the drain operation
        hard_drain_interfaces: For a LOCAL_DRAINER interface drain, use the
            bulk hard ``drain_interfaces`` API instead of the bulk
            ``softdrain_interfaces`` API. Set this on its paired undrain as
            well, because hard-drained interfaces report UNKNOWN rather than
            an authoritative ``isDrained`` value. Invalid for device drains.
        start_traffic: Whether the generic step pre-hook should start IXIA.

    Returns:
        Step object for drain/undrain operation
    """
    if hard_drain_interfaces and (
        drain_handler != taac_types.DrainHandler.LOCAL_DRAINER or not interfaces
    ):
        raise ValueError(
            "hard_drain_interfaces requires a LOCAL_DRAINER operation with at "
            "least one interface"
        )
    input_kwargs: t.Dict[str, t.Any] = {"drain": drain}
    if drain_handler is not None:
        input_kwargs["drain_handler"] = drain_handler

    step_params_dict: t.Dict[str, t.Any] = {}
    if interfaces:
        step_params_dict.update(
            {
                "interfaces": interfaces,
                "hard_drain_interfaces": hard_drain_interfaces,
            }
        )
    _add_skip_start_traffic_param(step_params_dict, start_traffic)
    step_params = (
        Params(json_params=json.dumps(step_params_dict)) if step_params_dict else None
    )

    return Step(
        name=StepName.DRAIN_UNDRAIN_STEP,
        description=description,
        input_json=thrift_to_json(taac_types.DrainUndrainInput(**input_kwargs)),
        step_params=step_params,
        device_regexes=device_regexes,
    )


def create_module_power_toggle_step(
    modules: t.List[str],
    enable: bool,
    sequential: bool = False,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to toggle module power on/off.

    Args:
        modules: List of module names to toggle
        enable: True to enable (power on), False to disable (power off)
        sequential: Whether to toggle modules sequentially
        description: Custom description for the step

    Returns:
        Step object for module power toggle
    """
    return Step(
        name=StepName.MODULE_POWER_TOGGLE_STEP,
        step_params=Params(
            json_params=json.dumps(
                {
                    "modules": modules,
                    "enable": enable,
                    "sequential": sequential,
                }
            )
        ),
        description=description,
    )


def create_arista_custom_agents_service_interruption_step(
    agents: t.List[str],
    trigger: taac_types.ServiceInterruptionTrigger,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to interrupt Arista custom agents.

    Args:
        agents: List of agent names to interrupt
        trigger: The trigger type (SYSTEMCTL_RESTART, CRASH, etc.)
        description: Custom description for the step

    Returns:
        Step object for service interruption of Arista custom agents
    """
    input_obj = taac_types.ServiceInterruptionInput(
        name=taac_types.Service.ARISTA_CUSTOM_AGENTS,
        trigger=trigger,
        agents=agents,
    )

    return Step(
        name=StepName.SERVICE_INTERRUPTION_STEP,
        input_json=thrift_to_json(input_obj),
        description=description,
    )


def create_verify_port_speed_step_v2(
    ports: t.List[str],
    speed_to_verify: int,
    description: t.Optional[str] = None,
    start_traffic: bool = True,
) -> Step:
    """
    Create a step to verify port speed.

    Args:
        ports: List of port names to verify
        speed_to_verify: Expected speed in Gbps
        description: Custom description for the step
        start_traffic: Whether the generic step pre-hook should start IXIA.

    Returns:
        Step object for port speed verification
    """
    params_dict: t.Dict[str, t.Any] = {
        "ports": ports,
        "speed_to_verify": speed_to_verify,
    }
    _add_skip_start_traffic_param(params_dict, start_traffic)
    return Step(
        name=StepName.VERIFY_PORT_SPEED,
        step_params=Params(json_params=json.dumps(params_dict)),
        description=description,
    )


def create_register_speed_flip_patcher_step(
    register_patcher: bool,
    port_state_change: t.Any,
    patcher_name: str,
    endpoints: t.Any,
    speed_in_gbps: int,
    description: t.Optional[str] = None,
    target_port_cage_count: int = 4,
    apply_patcher_method: t.Optional[int] = None,
    coldboot: bool = False,
) -> Step:
    """
    Create a step to register/unregister speed flip patcher (v3 shape used by speed_flip_test_configs).

    Args:
        register_patcher: True to register, False to unregister
        port_state_change: Port state change descriptor
        patcher_name: Name of the patcher
        endpoints: List of endpoints
        speed_in_gbps: Target speed in Gbps
        description: Custom description for the step
        target_port_cage_count: Minimum number of distinct dual-cage ports that
            must be supplied per device in ``endpoints``. Enforced at test
            runtime (see ``RegisterSpeedFlipPatcherStep.run``). The onus is on
            the POC configuring/running the test to supply at least this many
            cages per device; defaults to 4.
        apply_patcher_method: ``ApplyPatcherMethod`` value used to activate the
            change; AGENT_WARMBOOT when unset. AGENT_RELOAD applies it with a
            config reload alone, without restarting the agent.
        coldboot: Apply the change with an agent cold boot on every device
            instead of ``apply_patcher_method``, for speed changes a platform
            only takes on a cold boot (e.g. to and from 800G).
    """
    params: t.Dict[str, t.Any] = {
        "register_patcher": register_patcher,
        "port_state_change": port_state_change,
        "patcher_name": patcher_name,
        "endpoints": endpoints,
        "speed_in_gbps": speed_in_gbps,
        "target_port_cage_count": target_port_cage_count,
    }
    if apply_patcher_method is not None:
        params["apply_patcher_method"] = apply_patcher_method
    if coldboot:
        params["coldboot"] = True
    return Step(
        name=StepName.REGISTER_SPEED_FLIP_PATCHER,
        step_params=Params(json_params=json.dumps(params)),
        description=description,
    )


def create_register_speed_flip_patcher_step_v2(
    ports: t.List[str],
    apply_patcher_method: t.Any,
    register_patcher: bool,
    speed_in_gbps: t.Optional[int] = None,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to register/unregister speed flip patcher.

    Args:
        ports: List of port names for speed flip
        apply_patcher_method: Method to apply patcher (enum value)
        register_patcher: True to register, False to unregister
        speed_in_gbps: Target speed in Gbps (required when registering)
        description: Custom description for the step

    Returns:
        Step object for speed flip patcher registration
    """
    params_dict: t.Dict[str, t.Any] = {
        "ports": ports,
        "apply_patcher_method": apply_patcher_method,
        "register_patcher": register_patcher,
    }
    if speed_in_gbps is not None:
        params_dict["speed_in_gbps"] = speed_in_gbps

    return Step(
        name=StepName.REGISTER_SPEED_FLIP_PATCHER,
        step_params=Params(json_params=json.dumps(params_dict)),
        description=description,
    )


def create_prefix_flap_step(
    enable: bool,
    tag_names: t.Optional[t.List[str]] = None,
    is_all_groups: bool = False,
    duration_s: int = 30,
    uptime_range: t.Optional[t.Tuple[int, int]] = None,
    downtime_range: t.Optional[t.Tuple[int, int]] = None,
    rerandomize_interval_s: int = 0,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to enable or disable IXIA prefix flapping.

    Args:
        enable: True to start prefix flaps, False to stop
        tag_names: Device group tag names to target (e.g. ["CONTROL"]).
            Required when enable=True.
        is_all_groups: If True, target all prefix groups (used when disabling)
        duration_s: Duration of the churn operation in seconds
        uptime_range: (min, max) seconds for randomized uptime (default: (15, 15))
        downtime_range: (min, max) seconds for randomized downtime (default: (15, 15))
        rerandomize_interval_s: Re-randomize flap timing every N seconds
            during the churn duration. 0 means no re-randomization.
        description: Custom description for the step

    Returns:
        Step object for prefix flap toggle
    """
    params: t.Dict[str, t.Any] = {
        "churn_mode": "prefix_flap",
        "enable_prefix_flap": enable,
        "churn_duration_s": duration_s,
    }
    if tag_names is not None:
        params["prefix_flap_tag_names"] = tag_names
    if is_all_groups:
        params["is_all_prefix_groups"] = True
    if uptime_range is not None:
        params["uptime_min_sec"] = uptime_range[0]
        params["uptime_max_sec"] = uptime_range[1]
    if downtime_range is not None:
        params["downtime_min_sec"] = downtime_range[0]
        params["downtime_max_sec"] = downtime_range[1]
    if rerandomize_interval_s > 0:
        params["rerandomize_interval_s"] = rerandomize_interval_s

    return Step(
        name=StepName.TOGGLE_IXIA_PREFIX_SESSION_FLAP,
        step_params=Params(json_params=json.dumps(params)),
        description=description,
    )


def create_session_flap_step(
    enable: bool,
    tag_names: t.Optional[t.List[str]] = None,
    is_all_groups: bool = False,
    duration_s: int = 30,
    uptime_range: t.Optional[t.Tuple[int, int]] = None,
    downtime_range: t.Optional[t.Tuple[int, int]] = None,
    rerandomize_interval_s: int = 0,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to enable or disable IXIA session flapping.

    Args:
        enable: True to start session flaps, False to stop
        tag_names: Device group tag names to target (e.g. ["CONTROL"]).
            Required when enable=True.
        is_all_groups: If True, target all session groups (used when disabling)
        duration_s: Duration of the churn operation in seconds
        uptime_range: (min, max) seconds for randomized uptime (default: (15, 15))
        downtime_range: (min, max) seconds for randomized downtime (default: (15, 15))
        rerandomize_interval_s: Re-randomize flap timing every N seconds
            during the churn duration. 0 means no re-randomization.
        description: Custom description for the step

    Returns:
        Step object for session flap toggle
    """
    params: t.Dict[str, t.Any] = {
        "churn_mode": "session_flap",
        "enable_session_flap": enable,
        "churn_duration_s": duration_s,
    }
    if tag_names is not None:
        params["session_flap_tag_names"] = tag_names
    if is_all_groups:
        params["is_all_session_groups"] = True
    if uptime_range is not None:
        params["uptime_min_sec"] = uptime_range[0]
        params["uptime_max_sec"] = uptime_range[1]
    if downtime_range is not None:
        params["downtime_min_sec"] = downtime_range[0]
        params["downtime_max_sec"] = downtime_range[1]
    if rerandomize_interval_s > 0:
        params["rerandomize_interval_s"] = rerandomize_interval_s

    return Step(
        name=StepName.TOGGLE_IXIA_PREFIX_SESSION_FLAP,
        step_params=Params(json_params=json.dumps(params)),
        description=description,
    )


def create_combined_flap_step(
    enable: bool,
    tag_names: t.Optional[t.List[str]] = None,
    is_all_groups: bool = False,
    duration_s: int = 30,
    uptime_range: t.Optional[t.Tuple[int, int]] = None,
    downtime_range: t.Optional[t.Tuple[int, int]] = None,
    rerandomize_interval_s: int = 0,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to enable or disable both IXIA prefix and session flapping.

    Args:
        enable: True to start flaps, False to stop
        tag_names: Device group tag names to target (e.g. ["EXPERIMENT"]).
        is_all_groups: If True, target all groups (used when disabling)
        duration_s: Duration of the churn operation in seconds
        uptime_range: (min, max) seconds for randomized uptime (default: (15, 15))
        downtime_range: (min, max) seconds for randomized downtime (default: (15, 15))
        rerandomize_interval_s: Re-randomize flap timing every N seconds
            during the churn duration. 0 means no re-randomization.
        description: Custom description for the step

    Returns:
        Step object for combined prefix+session flap toggle
    """
    params: t.Dict[str, t.Any] = {
        "churn_mode": "prefix_session_flap",
        "enable_prefix_flap": enable,
        "enable_session_flap": enable,
        "churn_duration_s": duration_s,
    }
    if tag_names is not None:
        params["prefix_flap_tag_names"] = tag_names
        params["session_flap_tag_names"] = tag_names
    if is_all_groups:
        params["is_all_prefix_groups"] = True
        params["is_all_session_groups"] = True
    if uptime_range is not None:
        params["uptime_min_sec"] = uptime_range[0]
        params["uptime_max_sec"] = uptime_range[1]
    if downtime_range is not None:
        params["downtime_min_sec"] = downtime_range[0]
        params["downtime_max_sec"] = downtime_range[1]
    if rerandomize_interval_s > 0:
        params["rerandomize_interval_s"] = rerandomize_interval_s

    return Step(
        name=StepName.TOGGLE_IXIA_PREFIX_SESSION_FLAP,
        step_params=Params(json_params=json.dumps(params)),
        description=description,
    )


def create_register_port_channel_min_link_percentage_patcher_step(
    port_channel_name: str,
    min_link_percentage: t.Optional[t.Union[int, float]] = None,
    min_link_up_percentage: t.Optional[t.Union[int, float]] = None,
    patcher_name: t.Optional[str] = None,
    description: t.Optional[str] = "Register port channel min link percentage patcher",
    register_patchers: bool = True,
) -> Step:
    """
    Create a step to register or unregister the port channel min link percentage patcher.
    Args:
        register_patcher: True to register the patcher, False to unregister it
        port_channel_name: Name of the port channel to configure
        min_link_percentage: Minimum link capacity percentage to set
        min_link_up_percentage: Minimum link up percentage to set (optional)
        description: Custom description for the step
        patcher_name: Name of the patcher to register (optional)
    """
    params_dict: t.Dict[str, t.Any] = {
        "port_channel_name": port_channel_name,
    }
    if min_link_percentage is not None:
        params_dict["min_link_percentage"] = min_link_percentage
    if not register_patchers:
        params_dict["register_patchers"] = register_patchers
    if min_link_up_percentage is not None:
        params_dict["min_link_up_percentage"] = min_link_up_percentage
    if patcher_name is not None:
        params_dict["patcher_name"] = patcher_name
    if description is not None:
        params_dict["description"] = description

    return Step(
        name=StepName.REGISTER_PORT_CHANNEL_MIN_LINK_PERCENTAGE_PATCHERS,
        step_params=Params(
            json_params=json.dumps(params_dict),
        ),
        description=description,
    )


def create_modify_bgp_prefixes_origin_value_step(
    prefix_pool_regex: str,
    prefix_start_index: int,
    origin_value: t.Optional[str] = None,
    prefix_end_index: t.Optional[int] = None,
    description: t.Optional[str] = None,
    origin_values: t.Optional[t.List[str]] = None,
) -> Step:
    """Create a step to modify BGP prefix origin value.

    Supply either ``origin_value`` (scalar, applied uniformly) OR
    ``origin_values`` (list, cycled per-slot for spec-loyal per-prefix
    variety). ``origin_values`` takes precedence when both are set.

    Args:
        prefix_pool_regex: Regex pattern to match prefix pool names
        prefix_start_index: Starting index for prefix modification
        origin_value: Single origin value to broadcast (e.g., "igp")
        prefix_end_index: Ending index for prefix modification (optional)
        description: Custom description for the step
        origin_values: List of origin values to cycle per-slot (e.g.,
            ``["igp", "egp", "incomplete"]``). Enables spec 2.3.x
            "random Origin per route" without touching the thrift enum.

    Returns:
        Step object for BGP prefix origin value modification
    """
    if description is None:
        description = (
            f"Modify BGP prefix origin value on pool regex {prefix_pool_regex}"
        )
    params_dict: t.Dict[str, t.Any] = {
        "prefix_pool_regex": prefix_pool_regex,
        "prefix_start_index": prefix_start_index,
    }
    if origin_values:
        params_dict["origin_values"] = list(origin_values)
    else:
        params_dict["origin_value"] = origin_value or "igp"

    if prefix_end_index is not None:
        params_dict["prefix_end_index"] = prefix_end_index

    return create_run_task_step(
        task_name="ixia_modify_bgp_prefixes_origin_value",
        params_dict=params_dict,
        description=description,
        ixia_needed=True,
    )


def create_bgp_prefixes_med_value_step(
    prefix_pool_regex: str,
    prefix_start_index: int,
    prefix_end_index: t.Optional[int] = None,
    med_value: int = -1,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to modify BGP prefix MED value.

    Args:
        prefix_pool_regex: Regex pattern to match prefix pool names
        prefix_start_index: Starting index for prefix modification
        prefix_end_index: Ending index for prefix modification (optional)
        med_value: MED value to set (default: -1)
        description: Custom description for the step

    Returns:
        Step object for BGP prefix MED value modification
    """
    if description is None:
        description = f"Modify BGP prefix MED value on pool regex {prefix_pool_regex}"
    params_dict: t.Dict[str, t.Any] = {
        "prefix_pool_regex": prefix_pool_regex,
        "prefix_start_index": prefix_start_index,
        "med_value": med_value,
    }

    if prefix_end_index is not None:
        params_dict["prefix_end_index"] = prefix_end_index

    return create_run_task_step(
        task_name="ixia_modify_bgp_prefixes_med_value",
        params_dict=params_dict,
        description=description,
        ixia_needed=True,
    )


def create_change_as_path_length_step(
    prefix_pool_regex: str,
    as_path_length: int = 1,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to modify the AS_PATH attribute by changing its length.

    Args:
        prefix_pool_regex: Regex pattern to match prefix pool names
        as_path_length: as path length
        description: Custom step description (optional)

    Returns:
        Step object for AS_PATH modification
    """

    if description is None:
        description = f"AS Segment length change on pool regex {prefix_pool_regex} to {as_path_length}"

    params_dict: t.Dict[str, t.Any] = {
        "prefix_pool_regex": prefix_pool_regex,
        "as_path_length": as_path_length,
    }

    return create_run_task_step(
        task_name="ixia_change_as_path_length",
        params_dict=params_dict,
        description=description,
        ixia_needed=True,
    )


def create_configure_bgp_peer_tcp_window_size_step(
    hostname: str,
    interface: str,
    device_group_regex: str,
    tcp_window_size_bytes: int,
    description: t.Optional[str] = None,
) -> Step:
    """Reduce TCP receive window on all Ethernet stacks in DGs matching
    ``device_group_regex`` to induce DUT adj-RIB-out backpressure on the
    slow-peer subset (spec 2.3.1 fast/slow asymmetry test)."""
    if description is None:
        description = (
            f"Throttle TCP WindowSize={tcp_window_size_bytes} on IXIA "
            f"DGs matching {device_group_regex!r} on {hostname}:{interface}"
        )
    return create_ixia_api_step(
        api_name="configure_bgp_peer_tcp_window_size",
        args_dict={
            "hostname": hostname,
            "interface": interface,
            "device_group_regex": device_group_regex,
            "tcp_window_size_bytes": tcp_window_size_bytes,
        },
        description=description,
    )


def create_configure_as_path_pool_step(
    device_name: str,
    interface: str,
    as_path_pool: list[str],
    device_group_regex: str = ".*",
    description: str | None = None,
    stop_protocols: bool = True,
) -> Step:
    """
    Create a step to configure an AS path pool on IXIA prefix pools.

    Uses the IXIA ValueList API to distribute AS paths cyclically across routes.

    Args:
        device_name: Hostname of the device
        interface: Interface to configure AS path pool on
        as_path_pool: List of AS path strings (e.g. ["65001 65002", "65003 65004"])
        device_group_regex: Regex to filter device groups by name (default: ".*")
        description: Custom step description (optional)
        stop_protocols: Whether the IXIA wrapper should call ``stop_protocols()``
            before the config write (default: True). Default preserves legacy
            behavior. Set to False ONLY when the caller knows the topology can
            absorb the config change in-place -- the unconditional stop in
            ``ixia.py::configure_as_path_pool`` can cascade-reset every BGP TCP
            session on the chassis at scale.

    Returns:
        Step object for AS path pool configuration
    """
    return create_ixia_api_step(
        api_name="configure_as_path_pool",
        args_dict={
            "hostname": device_name,
            "interface": interface,
            "as_path_pool": as_path_pool,
            "restart_protocols": False,
            "device_group_regex": device_group_regex,
            "stop_protocols": stop_protocols,
        },
        description=description or "Configure AS path pool on IXIA",
    )


def create_configure_community_pool_step(
    device_name: str,
    interface: str,
    community_combinations: list[list[str]],
    device_group_regex: str = ".*",
    description: str | None = None,
    stop_protocols: bool = True,
) -> Step:
    """
    Create a step to configure a community pool on IXIA prefix pools.

    Uses the IXIA ValueList API to distribute community combinations across routes.

    Args:
        device_name: Hostname of the device
        interface: Interface to configure community pool on
        community_combinations: List of community lists per prefix
        device_group_regex: Regex to filter device groups by name (default: ".*")
        description: Custom step description (optional)
        stop_protocols: Whether the IXIA wrapper should call ``stop_protocols()``
            before the config write (default: True). Default preserves legacy
            behavior. Set to False ONLY when the caller knows the topology can
            absorb the config change in-place -- the unconditional stop in
            ``ixia.py::configure_community_pool`` can cascade-reset every BGP TCP
            session on the chassis at scale.

    Returns:
        Step object for community pool configuration
    """
    return create_ixia_api_step(
        api_name="configure_community_pool",
        args_dict={
            "hostname": device_name,
            "interface": interface,
            "community_combinations": community_combinations,
            "restart_protocols": False,
            "device_group_regex": device_group_regex,
            "stop_protocols": stop_protocols,
        },
        description=description or "Configure community pool on IXIA",
    )


def create_configure_extended_community_pool_step(
    device_name: str,
    interface: str,
    extended_community_combinations: list[list[str]],
    device_group_regex: str = ".*",
    description: str | None = None,
    stop_protocols: bool = True,
) -> Step:
    """
    Create a step to configure an extended community pool on IXIA prefix pools.

    Uses the IXIA ValueList API to distribute extended community combinations across routes.

    Args:
        device_name: Hostname of the device
        interface: Interface to configure extended community pool on
        extended_community_combinations: List of extended community lists per prefix
        device_group_regex: Regex to filter device groups by name (default: ".*")
        description: Custom step description (optional)
        stop_protocols: Whether the IXIA wrapper should call ``stop_protocols()``
            before the config write (default: True). Default preserves legacy
            behavior. Set to False ONLY when the caller knows the topology can
            absorb the config change in-place -- the unconditional stop in
            ``ixia.py::configure_extended_community_pool`` can cascade-reset
            every BGP TCP session on the chassis at scale.

    Returns:
        Step object for extended community pool configuration
    """
    return create_ixia_api_step(
        api_name="configure_extended_community_pool",
        args_dict={
            "hostname": device_name,
            "interface": interface,
            "extended_community_combinations": extended_community_combinations,
            "restart_protocols": False,
            "device_group_regex": device_group_regex,
            "stop_protocols": stop_protocols,
        },
        description=description or "Configure extended community pool on IXIA",
    )


def create_revert_route_storm_attributes_step(
    device_name: str,
    interface: str,
    device_group_regex: str = ".*",
    description: str | None = None,
) -> Step:
    """
    Create a step to revert "New Year Tree" BGP attributes on IXIA to defaults.

    Resets AS path segments, MED, local preference, ORIGIN, communities,
    and extended communities back to their default/disabled state after
    route storm testing.

    Args:
        device_name: Hostname of the device
        interface: Interface to revert attributes on
        device_group_regex: Regex to filter device groups by name (default: ".*")
        description: Custom step description (optional)

    Returns:
        Step object for reverting route storm attributes
    """
    return create_ixia_api_step(
        api_name="revert_route_storm_attributes",
        args_dict={
            "hostname": device_name,
            "interface": interface,
            "device_group_regex": device_group_regex,
        },
        description=description
        or "Revert route storm (New Year Tree) attributes to defaults on IXIA",
    )


def create_set_bgp_prefixes_local_preference_step(
    prefix_pool_regex: str,
    local_pref_value: int,
    prefix_start_index: int = 0,
    prefix_end_index: t.Optional[int] = None,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to set BGP local preference for prefixes within a specified range.

    This function modifies the local preference attribute for prefixes in the
    specified prefix pool. Local preference is a well-known BGP attribute
    used to prefer certain paths over others within an autonomous system.

    Args:
        prefix_pool_regex: Regex pattern to match prefix pool names
        local_pref_value: Local preference value to set
        prefix_start_index: Starting index (inclusive) within the network group multiplier. Defaults to 0.
        prefix_end_index: Ending index (exclusive) within the network group multiplier. If None, uses the network group multiplier value (all remaining prefixes).
        description: Custom description for the step

    Returns:
        Step object for BGP prefix local preference modification
    """
    if description is None:
        index_range = (
            f"{prefix_start_index}-{prefix_end_index}"
            if prefix_end_index
            else f"{prefix_start_index}+"
        )
        description = f"Set local preference to {local_pref_value} for prefix indices {index_range} matching '{prefix_pool_regex}'"

    params_dict: t.Dict[str, t.Any] = {
        "prefix_pool_regex": prefix_pool_regex,
        "local_pref_value": local_pref_value,
        "prefix_start_index": prefix_start_index,
    }
    if prefix_end_index is not None:
        params_dict["prefix_end_index"] = prefix_end_index

    return create_run_task_step(
        task_name="ixia_set_bgp_prefixes_local_preference",
        params_dict=params_dict,
        description=description,
        ixia_needed=True,
    )


def create_set_route_filter_step(
    device_name: str,
    config_path: t.Optional[str] = None,
    source: str = "configerator",
    json_file_path: t.Optional[str] = None,
    formulaic_prefix_sources: t.Mapping[str, t.Mapping[str, object]] | None = None,
    description: t.Optional[str] = None,
    verify_readback: bool = False,
) -> Step:
    """
    Create a step to set BGP route filter policy using setRouteFilterPolicy.

    This function applies a route filter policy to a BGP router by loading it from
    either Configerator or a JSON file and calling the setRouteFilterPolicy API.

    Args:
        device_name: Name of the device to apply the route filter policy to
        config_path: Configerator path to the route filter policy
                     (default: "taac/test_bgp_policies/ebb_route_registry_prefix_list_750.json")
        source: Policy source - "configerator" or "json" (default: "configerator")
        json_file_path: Path to JSON file containing the route filter policy
                        (required if source="json")
        description: Custom description for the step

    Returns:
        Step object for setting BGP route filter policy
    """
    if description is None:
        if source == "configerator":
            path = (
                config_path
                or "taac/test_bgp_policies/ebb_route_registry_prefix_list_750.json"
            )
            description = (
                f"Set route filter policy on {device_name} from Configerator: {path}"
            )
        else:
            description = f"Set route filter policy on {device_name} from JSON file: {json_file_path}"

    params_dict: t.Dict[str, t.Any] = {
        "hostname": device_name,
        "source": source,
    }

    if config_path is not None:
        params_dict["config_path"] = config_path

    if json_file_path is not None:
        params_dict["json_file_path"] = json_file_path
    if formulaic_prefix_sources is not None:
        params_dict["formulaic_prefix_sources"] = {
            statement: dict(prefix_source)
            for statement, prefix_source in formulaic_prefix_sources.items()
        }
    if verify_readback:
        params_dict["verify_readback"] = True

    return create_run_task_step(
        task_name="bgp_set_route_filter",
        params_dict=params_dict,
        description=description,
    )


def create_set_peer_groups_policy_step(
    device_name: str,
    peer_groups_policy: t.Dict[str, t.Dict[str, str]],
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to set BGP policies for peer groups using setPeerGroupsPolicy.

    This function applies routing policies to BGP peer groups, typically used for
    drain/undrain operations where policies modify BGP attributes like ORIGIN and AS_PATH.

    Args:
        device_name: Name of the device to apply the policies to
        peer_groups_policy: Dictionary mapping peer group names to direction->policy mappings
                            Example: {
                                "EB-FA-V6": {"OUT": "EB-FA-OUT-DRAIN"},
                                "EB-FA-V4": {"OUT": "EB-FA-OUT-DRAIN"},
                                "EB-EB-V6": {"OUT": "EB-EB-OUT-DRAIN"},
                                "EB-EB-V4": {"OUT": "EB-EB-OUT-DRAIN"},
                            }
        description: Custom description for the step

    Returns:
        Step object for setting peer group policies

    Example:
        >>> drain_policies = {
        ...     "EB-FA-V6": {"OUT": "EB-FA-OUT-DRAIN"},
        ...     "EB-FA-V4": {"OUT": "EB-FA-OUT-DRAIN"},
        ... }
        >>> step = create_set_peer_groups_policy_step(
        ...     device_name="rsw1ag.p001.f01.atn1",
        ...     peer_groups_policy=drain_policies,
        ... )
    """
    if description is None:
        peer_group_names = ", ".join(peer_groups_policy.keys())
        description = (
            f"Set policies for peer groups on {device_name}: {peer_group_names}"
        )

    params_dict: t.Dict[str, t.Any] = {
        "hostname": device_name,
        "peer_groups_policy": peer_groups_policy,
    }

    return create_run_task_step(
        task_name="bgp_set_peer_groups_policy",
        params_dict=params_dict,
        description=description,
    )


def _validated_route_stability_params(
    *,
    expected_count: t.Optional[int],
    expected_count_histogram_by_afi: t.Optional[
        t.Mapping[str, t.Mapping[int, int]]
    ],
    min_count: t.Optional[int],
    max_count: t.Optional[int],
    convergence_enabled: bool,
    duration_seconds: t.Optional[float],
    hard_timeout_seconds: t.Optional[float],
    poll_interval_seconds: t.Optional[float],
) -> t.Dict[str, float]:
    params = {
        "stability_duration_seconds": duration_seconds,
        "stability_hard_timeout_seconds": hard_timeout_seconds,
        "stability_poll_interval_seconds": poll_interval_seconds,
    }
    values = tuple(params.values())
    if not any(value is not None for value in values):
        return {}
    if (
        duration_seconds is None
        or hard_timeout_seconds is None
        or poll_interval_seconds is None
    ):
        raise ValueError(
            "stability_duration_seconds, stability_hard_timeout_seconds, and "
            "stability_poll_interval_seconds must be provided together"
        )
    if convergence_enabled:
        raise ValueError("convergence and stability observation are mutually exclusive")
    if (
        (expected_count is None) == (expected_count_histogram_by_afi is None)
        or min_count is not None
        or max_count is not None
    ):
        raise ValueError(
            "stability observation requires exactly one of expected_count or "
            "expected_count_histogram_by_afi and does not support min_count or "
            "max_count"
        )
    duration = float(duration_seconds)
    hard_timeout = float(hard_timeout_seconds)
    poll_interval = float(poll_interval_seconds)
    if duration <= 0 or poll_interval <= 0:
        raise ValueError("stability duration and poll interval must be positive")
    if hard_timeout <= duration:
        raise ValueError(
            "stability_hard_timeout_seconds must exceed stability_duration_seconds"
        )
    return {
        "stability_duration_seconds": duration,
        "stability_hard_timeout_seconds": hard_timeout,
        "stability_poll_interval_seconds": poll_interval,
    }


def _received_routes_step_description(
    *,
    device_name: str,
    expected_count: t.Optional[int],
    expected_count_histogram_by_afi: t.Optional[
        t.Mapping[str, t.Mapping[int, int]]
    ],
    min_count: t.Optional[int],
    max_count: t.Optional[int],
    descriptions_to_check: t.Optional[t.List[str]],
    exact_peer_group_names: t.Optional[t.List[str]],
) -> str:
    peer_filter = ""
    if exact_peer_group_names:
        peer_filter = f" from exact peer groups {exact_peer_group_names}"
    elif descriptions_to_check:
        peer_filter = f" from peers matching {descriptions_to_check}"

    if expected_count is not None:
        return f"Verify {device_name} receives exactly {expected_count} routes{peer_filter}"
    if expected_count_histogram_by_afi is not None:
        return (
            f"Verify {device_name} receives exact route-count distributions by AFI "
            f"{dict(expected_count_histogram_by_afi)}{peer_filter}"
        )
    if max_count is not None:
        return f"Verify {device_name} receives at most {max_count} routes{peer_filter}"
    if min_count is not None:
        return f"Verify {device_name} receives at least {min_count} routes{peer_filter}"
    return f"Check received routes count on {device_name}{peer_filter}"


def create_verify_received_routes_step(  # noqa: C901
    device_name: str,
    expected_count: t.Optional[int] = None,
    expected_count_histogram_by_afi: t.Optional[
        t.Mapping[str, t.Mapping[int, int]]
    ] = None,
    min_count: t.Optional[int] = None,
    max_count: t.Optional[int] = None,
    descriptions_to_check: t.Optional[t.List[str]] = None,
    descriptions_to_ignore: t.Optional[t.List[str]] = None,
    direction: str = "received",
    policy_type: str = "post_policy",
    description: t.Optional[str] = None,
    convergence_soft_threshold_seconds: t.Optional[float] = None,
    convergence_hard_timeout_seconds: t.Optional[float] = None,
    convergence_poll_interval_seconds: t.Optional[float] = None,
    stability_duration_seconds: t.Optional[float] = None,
    stability_hard_timeout_seconds: t.Optional[float] = None,
    stability_poll_interval_seconds: t.Optional[float] = None,
    exact_peer_group_names: t.Optional[t.List[str]] = None,
) -> Step:
    """
    Create a step to verify BGP received routes count from peers.

    This function checks the number of routes received from BGP peers after
    policy filtering using the prefilter/postfilter APIs. This is useful
    for verifying that route filter policies (prefix-lists) are working correctly.

    Args:
        device_name: Name of the device to check received routes on
        expected_count: Expected exact number of received routes (optional)
        expected_count_histogram_by_afi: Exact mapping from address family
            (ipv4/ipv6) to route-count/peer-cardinality histogram
        min_count: Minimum expected routes (optional)
        max_count: Maximum expected routes (optional)
        descriptions_to_check: List of description substrings to match peers (optional)
        descriptions_to_ignore: List of description substrings to ignore peers (optional)
        exact_peer_group_names: Exact BGP peer-group names to match (optional)
        direction: "received" or "advertised" (default: "received")
        policy_type: "pre_policy" or "post_policy" (default: "post_policy")
        description: Custom description for the step
        convergence_soft_threshold_seconds: Optional exact-count convergence SLA
        convergence_hard_timeout_seconds: Optional exact-count observation timeout
        convergence_poll_interval_seconds: Optional exact-count polling interval
        stability_duration_seconds: Optional continuous exact stability duration
        stability_hard_timeout_seconds: Optional stability operational hard timeout
        stability_poll_interval_seconds: Optional stability polling interval

    Returns:
        Step object for verifying BGP received routes count
    """
    if exact_peer_group_names and (descriptions_to_check or descriptions_to_ignore):
        raise ValueError(
            "description filters and exact_peer_group_names are mutually exclusive"
        )
    if expected_count_histogram_by_afi is not None and any(
        value is not None for value in (expected_count, min_count, max_count)
    ):
        raise ValueError(
            "expected_count_histogram_by_afi is mutually exclusive with "
            "expected_count, min_count, and max_count"
        )
    if expected_count_histogram_by_afi is not None:
        if not expected_count_histogram_by_afi:
            raise ValueError("expected_count_histogram_by_afi must not be empty")
        if not all(
            afi in ("ipv4", "ipv6")
            for afi in expected_count_histogram_by_afi
        ):
            raise ValueError(
                "expected_count_histogram_by_afi keys must be 'ipv4' or 'ipv6'"
            )
        if any(
            not histogram
            for histogram in expected_count_histogram_by_afi.values()
        ):
            raise ValueError(
                "expected_count_histogram_by_afi values must be non-empty mappings"
            )
    if description is None:
        description = _received_routes_step_description(
            device_name=device_name,
            expected_count=expected_count,
            expected_count_histogram_by_afi=expected_count_histogram_by_afi,
            min_count=min_count,
            max_count=max_count,
            descriptions_to_check=descriptions_to_check,
            exact_peer_group_names=exact_peer_group_names,
        )

    params_dict: t.Dict[str, t.Any] = {
        "hostname": device_name,
        "direction": direction,
        "policy_type": policy_type,
    }

    if descriptions_to_check is not None:
        params_dict["descriptions_to_check"] = descriptions_to_check

    if descriptions_to_ignore is not None:
        params_dict["descriptions_to_ignore"] = descriptions_to_ignore

    if exact_peer_group_names is not None:
        params_dict["exact_peer_group_names"] = exact_peer_group_names

    if expected_count is not None:
        params_dict["expected_count"] = expected_count

    if expected_count_histogram_by_afi is not None:
        params_dict["expected_count_histogram_by_afi"] = {
            afi: dict(histogram)
            for afi, histogram in expected_count_histogram_by_afi.items()
        }

    if min_count is not None:
        params_dict["min_count"] = min_count

    if max_count is not None:
        params_dict["max_count"] = max_count

    convergence_params = {
        "convergence_soft_threshold_seconds": convergence_soft_threshold_seconds,
        "convergence_hard_timeout_seconds": convergence_hard_timeout_seconds,
        "convergence_poll_interval_seconds": convergence_poll_interval_seconds,
    }
    params_dict.update(
        {key: value for key, value in convergence_params.items() if value is not None}
    )

    params_dict.update(
        _validated_route_stability_params(
            expected_count=expected_count,
            expected_count_histogram_by_afi=expected_count_histogram_by_afi,
            min_count=min_count,
            max_count=max_count,
            convergence_enabled=any(
                value is not None for value in convergence_params.values()
            ),
            duration_seconds=stability_duration_seconds,
            hard_timeout_seconds=stability_hard_timeout_seconds,
            poll_interval_seconds=stability_poll_interval_seconds,
        )
    )

    return create_run_task_step(
        task_name="bgp_verify_received_routes",
        params_dict=params_dict,
        description=description,
    )


def create_file_from_config_step(
    device_name: str,
    configerator_path: str,
    file_path: str,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to create a file from a Configerator config on an Arista device.

    Args:
        device_name: Name of the device (hostname)
        configerator_path: Path to the config in Configerator
        file_path: Path where the file should be created on the device
        description: Custom description for the step

    Returns:
        Step object for creating a file from config
    """
    if description is None:
        description = f"Create file from config on {device_name}: {file_path}"

    return create_run_task_step(
        task_name="arista_create_file_from_config",
        params_dict={
            "hostname": device_name,
            "configerator_path": configerator_path,
            "file_path": file_path,
        },
        description=description,
    )


def create_validate_bgpcpp_config_step(
    *,
    device_name: str,
    config_path: str = "/mnt/flash/bgpcpp_config",
    description: str | None = None,
) -> Step:
    return create_run_task_step(
        task_name="validate_bgpcpp_config_on_device",
        params_dict={"hostname": device_name, "config_path": config_path},
        description=description or f"Validate BGP++ config on {device_name}",
    )


def create_validate_bgpcpp_update_group_state_step(
    *,
    device_name: str,
    expect_enabled: bool,
    description: str | None = None,
) -> Step:
    return create_run_task_step(
        task_name="validate_bgpcpp_update_group_state",
        params_dict={
            "hostname": device_name,
            "expect_enabled": expect_enabled,
        },
        description=(
            description or f"Validate BGP++ update-group state on {device_name}"
        ),
    )


def create_run_commands_on_shell_step(
    device_name: str,
    cmds: t.List[str],
    description: t.Optional[str] = None,
    validate_output: bool = False,
) -> Step:
    """
    Create a step to run shell commands on a device.

    Args:
        device_name: Name of the device (hostname)
        cmds: List of shell commands to execute
        description: Custom description for the step
        validate_output: Fail the step when a shell command fails

    Returns:
        Step object for running shell commands
    """
    if description is None:
        description = f"Run shell commands on {device_name}"

    params_dict: dict[str, t.Any] = {
        "hostname": device_name,
        "cmds": cmds,
    }
    if validate_output:
        params_dict["validate_output"] = True
    return create_run_task_step(
        task_name="run_commands_on_shell",
        params_dict=params_dict,
        description=description,
    )


def create_configure_bgp_flap_step(
    peer_regex: str,
    enable: bool,
    uptime_seconds: int = 30,
    downtime_seconds: int = 30,
    description: t.Optional[str] = None,
) -> Step:
    """Enable or disable IXIA-side BGP session flapping for matching peers.

    Wraps the IXIA `configure_bgp_peers_flap` API. When `enable=True`,
    matching peers oscillate up/down with the configured uptime/downtime
    intervals; when `enable=False`, flapping is stopped (uptime/downtime
    args are ignored). Used in scale/longevity tests to drive sustained
    session churn against the DUT.

    Args:
        peer_regex: Regex matching the IXIA BGP peer names to flap.
        enable: True to start flapping, False to stop it.
        uptime_seconds: Time peers stay UP between flaps (only when
            enable=True). Default 30s.
        downtime_seconds: Time peers stay DOWN between flaps (only when
            enable=True). Default 30s.
        description: Custom description for the step. If omitted, a
            sensible default is generated from the args.

    Returns:
        A `Step` with `step_name=StepName.INVOKE_IXIA_API_STEP` calling
        `configure_bgp_peers_flap`.
    """
    if description is None:
        if enable:
            description = (
                f"Enable BGP flapping: {uptime_seconds}s up, {downtime_seconds}s down"
            )
        else:
            description = f"Disable BGP flapping for {peer_regex}"

    if enable:
        args_dict = {
            "regex": peer_regex,
            "enable": enable,
            "uptime_in_sec": uptime_seconds,
            "downtime_in_sec": downtime_seconds,
        }
    else:
        args_dict = {
            "regex": peer_regex,
            "enable": enable,
        }

    return create_ixia_api_step(
        api_name="configure_bgp_peers_flap",
        args_dict=args_dict,
        description=description,
    )


def create_start_stop_bgp_peers_step(
    peer_regex: str,
    start: bool,
    start_idx: int,
    end_idx: int,
    expected_peer_count: t.Optional[int] = None,
    validate_session_range: bool = False,
    description: t.Optional[str] = None,
) -> Step:
    """Start or stop a contiguous range of IXIA BGP peer sessions.

    Wraps the IXIA `start_bgp_peers` API. Useful when a test wants to
    bring up only a subset of configured peers (e.g. to scale up traffic
    in waves, or to repeatedly bounce a specific session block to drive
    targeted churn) rather than toggling an entire device-group.

    Args:
        peer_regex: Regex matching the IXIA BGP peer (group) name.
        start: True to start sessions, False to stop them.
        start_idx: Index of the first session in the range (inclusive,
            1-based). Must be >= 1; see the index-base note below.
        end_idx: Index of the last session in the range (inclusive, 1-based).
        expected_peer_count: Optional exact number of peer objects the regex
            must match before mutation.
        validate_session_range: Reject ranges outside each matched peer's Count.
        description: Custom description for the step. If omitted, a
            default is generated counting the affected sessions.

    Index base: IXIA ``SessionIndices`` are 1-based. Passing a 0-based range
    wedges the IxNetwork session (later 504 Gateway Timeout on
    ``operations/select``), so ``start_bgp_peers`` rejects ``start_idx < 1``.

    Returns:
        A `Step` with `step_name=StepName.INVOKE_IXIA_API_STEP` calling
        `start_bgp_peers`.
    """
    if description is None:
        action = "Start" if start else "Stop"
        session_count = end_idx - start_idx + 1
        description = (
            f"{action} sessions {start_idx}-{end_idx} ({session_count} sessions)"
        )

    args_dict: t.Dict[str, t.Any] = {
        "start": start,
        "regex": peer_regex,
        "session_start_idx": start_idx,
        "session_end_idx": end_idx,
    }
    if expected_peer_count is not None:
        args_dict["expected_peer_count"] = expected_peer_count
    if validate_session_range:
        args_dict["validate_session_range"] = True

    return create_ixia_api_step(
        api_name="start_bgp_peers",
        args_dict=args_dict,
        description=description,
    )


def create_restore_bgp_peer_ranges_step(
    peer_ranges: t.Sequence[t.Mapping[str, t.Any]],
    description: t.Optional[str] = None,
) -> Step:
    """Restore peer Active vectors, apply/read back, then start the ranges."""
    return create_ixia_api_step(
        api_name="restore_bgp_peer_ranges",
        args_dict={"peer_ranges": list(peer_ranges)},
        description=description or "Restore all configured BGP peer ranges",
    )


def create_validated_bgp_session_oscillation_step(
    device_name: str,
    session_groups: t.Sequence[t.Mapping[str, t.Any]],
    cycle_schedule: t.Sequence[t.Sequence[str]],
    expected_established_sessions: int,
    test_duration_seconds: int,
    uptime_seconds: int,
    downtime_seconds: int,
    parent_prefixes_to_ignore: t.Sequence[str] = (),
    description: t.Optional[str] = None,
    ixia_restore_timeout_floor_seconds: float | None = None,
) -> Step:
    """Create a blocking session-oscillation workload with per-trigger checks."""
    params_dict: dict[str, t.Any] = {
        "custom_step_name": "bgp_session_oscillation",
        "hostname": device_name,
        "session_groups": list(session_groups),
        "cycle_schedule": [list(groups) for groups in cycle_schedule],
        "expected_established_sessions": expected_established_sessions,
        "test_duration_seconds": test_duration_seconds,
        "uptime_seconds": uptime_seconds,
        "downtime_seconds": downtime_seconds,
        "parent_prefixes_to_ignore": list(parent_prefixes_to_ignore),
    }
    if ixia_restore_timeout_floor_seconds is not None:
        params_dict["ixia_restore_timeout_floor_seconds"] = (
            ixia_restore_timeout_floor_seconds
        )
    return create_custom_step(
        params_dict=params_dict,
        description=description or "Run validated BGP session oscillations",
    )


def create_session_churn_step(
    *,
    hostname: str,
    session_churn: SessionChurn,
    description: str | None = None,
) -> Step:
    """Lower typed session-churn intent to the established CustomStep boundary."""
    if not hostname:
        raise ValueError("hostname must be non-empty")
    return create_custom_step(
        params_dict={
            "custom_step_name": "bgp_session_oscillation",
            "hostname": hostname,
            **session_churn.to_step_params(),
        },
        description=description or "Run validated BGP session oscillations",
    )


def create_stop_bgp_keepalive_step(
    peer_regex: str,
    session_index: t.Optional[int] = None,
    ignore_case: bool = False,
    description: t.Optional[str] = None,
) -> Step:
    """Stop KeepAlive on one (or all) IXIA BGP peer session(s).

    Wraps the IXIA ``stop_bgp_keepalive`` API: the peer goes silent while the
    session stays materialized, so the DUT hits hold-timer expiry on that
    neighbor and originates a Hold-Timer-Expired NOTIFICATION (the 2.9.3
    trigger). Pass ``session_index`` (1-based) to isolate ONE session; omit it to
    silence every session of the matched peer(s). A combined ``v4|v6`` regex
    hits the same session on both AFIs.

    Args:
        peer_regex: Regex matched against the IXIA BGP peer (group) .Name.
        session_index: 1-based session to silence; ``None`` -> all sessions.
        ignore_case: Case-insensitive name match.
        description: Custom description; a default is generated if omitted.
    """
    if description is None:
        _which = (
            f"session {session_index}" if session_index is not None else "all sessions"
        )
        description = f"Stop BGP KeepAlive on {_which} of ~{peer_regex!r}"
    args_dict: t.Dict[str, t.Any] = {"regex": peer_regex}
    if session_index is not None:
        args_dict["session_index"] = session_index
    if ignore_case:
        args_dict["ignore_case"] = True
    return create_ixia_api_step(
        api_name="stop_bgp_keepalive",
        args_dict=args_dict,
        description=description,
    )


def create_resume_bgp_keepalive_step(
    peer_regex: str,
    session_index: t.Optional[int] = None,
    ignore_case: bool = False,
    description: t.Optional[str] = None,
) -> Step:
    """Resume KeepAlive on one (or all) IXIA BGP peer session(s).

    Recovery counterpart to ``create_stop_bgp_keepalive_step``: the peer resumes
    sending KeepAlive so the DUT re-establishes the session and the update group
    re-syncs (2.9.3 recovery). Same ``peer_regex`` / ``session_index`` grammar.
    """
    if description is None:
        _which = (
            f"session {session_index}" if session_index is not None else "all sessions"
        )
        description = f"Resume BGP KeepAlive on {_which} of ~{peer_regex!r}"
    args_dict: t.Dict[str, t.Any] = {"regex": peer_regex}
    if session_index is not None:
        args_dict["session_index"] = session_index
    if ignore_case:
        args_dict["ignore_case"] = True
    return create_ixia_api_step(
        api_name="resume_bgp_keepalive",
        args_dict=args_dict,
        description=description,
    )


def create_tcpdump_step(
    device_name: str,
    mode: str,
    interface: str = "any",
    capture_file_path: str = "/tmp/bgp_capture.txt",
    description: t.Optional[str] = None,
    message_type: str = "Update",
) -> Step:
    """
    Create a step to start or stop tcpdump capture.

    Args:
        device_name: Name of the device to run tcpdump on
        mode: Either "start_capture" or "stop_capture"
        interface: Network interface to capture on (default: "any")
        capture_file_path: Path where to save the capture file
        description: Custom description for the step
        message_type: Message type to capture (default: "Update")
    Returns:
        Step object for tcpdump operation
    """
    if description is None:
        action = "Start" if mode == "start_capture" else "Stop"
        description = f"{action} tcpdump capture on {device_name}"

    return create_run_task_step(
        task_name="bgp_tcpdump",
        params_dict={
            "hostname": device_name,
            "mode": mode,
            "interface": interface,
            "capture_file_path": capture_file_path,
            "message_type": message_type,
        },
        description=description,
    )


def create_advertise_withdraw_prefixes_step(
    device_name: str,
    advertise: bool,
    prefix_pool_regex: str,
    prefix_start_index: int,
    prefix_end_index: t.Optional[int] = None,
    description: t.Optional[str] = None,
    expected_prefix_pool_count: t.Optional[int] = None,
    expected_number_of_addresses: t.Optional[int] = None,
    runtime_route_operation: bool = False,
    expected_prefix_pool_names: t.Optional[t.Sequence[str]] = None,
    strict_range: bool = False,
    verify_readback: bool = False,
    evidence_label: t.Optional[str] = None,
    peer_prefix_exclusion_blocks: t.Optional[
        t.Sequence[t.Mapping[str, object]]
    ] = None,
) -> Step:
    """
    Create a step to advertise or withdraw BGP prefixes from matching prefix pools.

    Args:
        advertise: True to advertise prefixes, False to withdraw them
        prefix_pool_regex: Regex pattern to match prefix pool names
        prefix_start_index: Starting index (inclusive) in the prefix range
        prefix_end_index: Ending index in the prefix range. If None, uses the network group multiplier value (all remaining prefixes).
        description: Custom description for the step
        expected_prefix_pool_count: Exact number of matching IXIA prefix pools.
        expected_number_of_addresses: Exact compact-pool route capacity.
        runtime_route_operation: Stop/start the selected physical route-property
            rows around the Active mutation. Requires exactly one matched pool.
        expected_prefix_pool_names: Exact names of matching IXIA prefix pools.
        strict_range: Reject invalid, truncated, or empty logical ranges.
        verify_readback: Require exact fresh IXIA readback verification.
        evidence_label: Stable phase label for append-only trigger evidence.
        peer_prefix_exclusion_blocks: Sparse topology-authored blocks that stay
            inactive while the selected prefix slice is advertised.

    Returns:
        Step object for BGP prefix advertisement/withdrawal
    """
    if description is None:
        action = "Advertise" if advertise else "withdraw"
        description = f"{action} prefixes"

    params_dicts: t.Dict[str, t.Any] = {
        "hostname": device_name,
        "enable": advertise,
        "prefix_pool_regex": prefix_pool_regex,
        "prefix_start_index": prefix_start_index,
    }
    if prefix_end_index is not None:
        params_dicts["prefix_end_index"] = prefix_end_index
    if expected_prefix_pool_count is not None:
        params_dicts["expected_prefix_pool_count"] = expected_prefix_pool_count
    if expected_number_of_addresses is not None:
        params_dicts["expected_number_of_addresses"] = expected_number_of_addresses
    if runtime_route_operation:
        params_dicts["runtime_route_operation"] = True
    if expected_prefix_pool_names is not None:
        params_dicts["expected_prefix_pool_names"] = list(expected_prefix_pool_names)
    if strict_range:
        params_dicts["strict_range"] = True
    if verify_readback:
        params_dicts["verify_readback"] = True
    if evidence_label is not None:
        params_dicts["evidence_label"] = evidence_label
    if peer_prefix_exclusion_blocks is not None:
        params_dicts["peer_prefix_exclusion_blocks"] = [
            dict(block) for block in peer_prefix_exclusion_blocks
        ]

    return create_run_task_step(
        task_name="ixia_enable_disable_bgp_prefixes",
        params_dict=params_dicts,
        description=description,
        ixia_needed=True,
    )


def create_route_registry_cleanup_step(
    device_name: str,
    prefix_pool_names: t.Sequence[str],
    prefix_start_index: int,
    prefix_end_index: int,
    expanded_policy_path: str,
    expected_route_count: int | None,
    ebgp_peer_description: str,
    expected_established_sessions: int | None,
    parent_prefixes_to_ignore: t.Sequence[str],
    expanded_policy_prefix_sources: t.Mapping[str, t.Mapping[str, object]]
    | None = None,
    exact_peer_group_names: t.Sequence[str] | None = None,
    convergence_soft_threshold_seconds: float = 60,
    convergence_hard_timeout_seconds: float = 300,
    convergence_poll_interval_seconds: float = 5,
    expected_route_count_histogram_by_afi: t.Mapping[
        str, t.Mapping[int, int]
    ]
    | None = None,
    peer_prefix_exclusion_blocks_by_pool: t.Mapping[
        str, t.Sequence[t.Mapping[str, object]]
    ]
    | None = None,
    description: str = "Restore and validate CICD-EBB-12 state",
) -> Step:
    """Create failure-safe D12 cleanup that attempts every restore operation."""
    if (expected_route_count is None) == (
        expected_route_count_histogram_by_afi is None
    ):
        raise ValueError(
            "exactly one of expected_route_count or "
            "expected_route_count_histogram_by_afi is required"
        )
    if peer_prefix_exclusion_blocks_by_pool is not None and set(
        peer_prefix_exclusion_blocks_by_pool
    ) != set(prefix_pool_names):
        raise ValueError(
            "peer_prefix_exclusion_blocks_by_pool must exactly match "
            "prefix_pool_names"
        )
    params_dict: t.Dict[str, t.Any] = {
        "hostname": device_name,
        "prefix_pool_names": list(prefix_pool_names),
        "prefix_start_index": prefix_start_index,
        "prefix_end_index": prefix_end_index,
        "expanded_policy_path": expanded_policy_path,
    }
    if expected_route_count is not None:
        params_dict["expected_route_count"] = expected_route_count
    if expected_route_count_histogram_by_afi is not None:
        params_dict["expected_route_count_histogram_by_afi"] = {
            afi: dict(histogram)
            for afi, histogram in expected_route_count_histogram_by_afi.items()
        }
    params_dict.update(
        {
            "ebgp_peer_description": ebgp_peer_description,
            "expected_established_sessions": expected_established_sessions,
            "parent_prefixes_to_ignore": list(parent_prefixes_to_ignore),
            "convergence_soft_threshold_seconds": convergence_soft_threshold_seconds,
            "convergence_hard_timeout_seconds": convergence_hard_timeout_seconds,
            "convergence_poll_interval_seconds": convergence_poll_interval_seconds,
            "session_hard_timeout_seconds": convergence_hard_timeout_seconds,
            "session_poll_interval_seconds": convergence_poll_interval_seconds,
        }
    )
    if expanded_policy_prefix_sources is not None:
        params_dict["expanded_policy_prefix_sources"] = {
            statement: dict(prefix_source)
            for statement, prefix_source in expanded_policy_prefix_sources.items()
        }
    if peer_prefix_exclusion_blocks_by_pool is not None:
        params_dict["peer_prefix_exclusion_blocks_by_pool"] = {
            pool_name: [dict(block) for block in blocks]
            for pool_name, blocks in peer_prefix_exclusion_blocks_by_pool.items()
        }
    if exact_peer_group_names is not None:
        params_dict["exact_peer_group_names"] = list(exact_peer_group_names)
    return create_run_task_step(
        task_name="bgp_route_registry_cleanup",
        params_dict=params_dict,
        description=description,
        ixia_needed=True,
    )


def create_validated_bgp_route_oscillation_step(
    device_name: str,
    prefix_pool_regex: str,
    expected_prefix_pool_names: t.Sequence[str],
    expected_established_sessions: int,
    prefix_start_index: int,
    prefix_end_index: int,
    withdraw_time: int,
    readvertise_time: int,
    test_duration_seconds: int,
    parent_prefixes_to_ignore: t.Sequence[str] = (),
    transition_soft_threshold_seconds: t.Optional[float] = None,
    advertise_transition_soft_threshold_seconds: t.Optional[float] = None,
    fail_on_session_flap: t.Optional[bool] = None,
    description: t.Optional[str] = None,
) -> Step:
    """Create route oscillations with IXIA, source, and exact-RIB verdicts.

    ``transition_soft_threshold_seconds`` is a HARD gate despite the name:
    ``_wait_transition`` waits until the route state converges or hits the hard
    timeout. ``_require_transition_within_sla`` then raises ``TestCaseFailure``
    unless the outcome is ``ConvergenceOutcome.WITHIN_SLA``, preserving detailed
    evidence for a transition that converged late. The runtime default is 60s
    and applies to both transitions unless
    ``advertise_transition_soft_threshold_seconds`` overrides only the
    readvertisement. Omitted values preserve the existing payload and defaults.
    """
    return create_custom_step(
        params_dict={
            "custom_step_name": "bgp_route_oscillation",
            "hostname": device_name,
            "prefix_pool_regex": prefix_pool_regex,
            "expected_prefix_pool_names": list(expected_prefix_pool_names),
            "expected_established_sessions": expected_established_sessions,
            "prefix_start_index": prefix_start_index,
            "prefix_end_index": prefix_end_index,
            "withdraw_time": withdraw_time,
            "readvertise_time": readvertise_time,
            "test_duration_seconds": test_duration_seconds,
            "parent_prefixes_to_ignore": list(parent_prefixes_to_ignore),
            **(
                {
                    "transition_soft_threshold_seconds": (
                        transition_soft_threshold_seconds
                    )
                }
                if transition_soft_threshold_seconds is not None
                else {}
            ),
            **(
                {
                    "advertise_transition_soft_threshold_seconds": (
                        advertise_transition_soft_threshold_seconds
                    )
                }
                if advertise_transition_soft_threshold_seconds is not None
                else {}
            ),
            # Emitted only when set, so existing callers stay byte-identical.
            **(
                {"fail_on_session_flap": fail_on_session_flap}
                if fail_on_session_flap is not None
                else {}
            ),
        },
        description=description or "Run validated dual-stack BGP route oscillations",
    )


def create_route_churn_step(
    *,
    hostname: str,
    route_churn: RouteChurn,
    description: str | None = None,
) -> Step:
    """Lower a typed route-churn specification to the CustomStep boundary."""
    if not hostname:
        raise ValueError("hostname must be non-empty")
    return create_custom_step(
        params_dict={
            "custom_step_name": "bgp_route_oscillation",
            "hostname": hostname,
            **route_churn.to_step_params(),
        },
        description=description or "Run validated dual-stack BGP route oscillations",
    )


def create_validated_igp_pnh_metric_oscillation_step(
    device_name: str,
    start_ipv4s: t.Sequence[str],
    start_ipv6s: t.Sequence[str],
    local_link: t.Mapping[str, t.Any],
    other_link: t.Mapping[str, t.Any],
    count: int,
    step: int,
    duration: int,
    frequency: int,
) -> Step:
    """Create acknowledged Open/R-to-BGP PNH metric oscillations."""
    return create_custom_step(
        params_dict={
            "custom_step_name": "bgp_igp_pnh_metric_oscillation",
            "hostname": device_name,
            "start_ipv4s": list(start_ipv4s),
            "start_ipv6s": list(start_ipv6s),
            "local_link": dict(local_link),
            "other_link": dict(other_link),
            "count": count,
            "step": step,
            "duration": duration,
            "frequency": frequency,
        },
        description="Run acknowledged Open/R PNH metric oscillations",
    )


def create_igp_metric_churn_step(churn: IgpMetricChurn) -> Step:
    """Lower typed IGP metric-churn intent to the CustomStep boundary."""
    return create_custom_step(
        params_dict={
            "custom_step_name": "bgp_igp_pnh_metric_oscillation",
            **churn.to_step_params(),
        },
        description="Run acknowledged Open/R PNH metric oscillations",
    )


def create_validated_igp_unresolvable_pnh_step(
    device_name: str,
    start_ipv4s: t.Sequence[str],
    start_ipv6s: t.Sequence[str],
    restore_start_ipv4s: t.Sequence[str],
    restore_start_ipv6s: t.Sequence[str],
    local_link: t.Mapping[str, t.Any],
    other_link: t.Mapping[str, t.Any],
    count: int,
    step: int,
    delete_count: int,
    update_timeout_seconds: int,
    stability_duration_seconds: int,
    expected_in_scope_sessions: int,
    parent_prefixes_to_ignore: t.Sequence[str] = (),
    convergence_stability_polls: int = 0,
    convergence_stability_max_seconds: int = 300,
) -> Step:
    """Create a failure-safe, acknowledged unresolvable-PNH workflow.

    Args:
        convergence_stability_polls: Consecutive unchanged sent-UPDATE reads
            required before the convergence window closes. 0 keeps the legacy
            fixed-timer behaviour, where the baseline is whatever the counter
            reads when ``update_timeout_seconds`` expires.
        convergence_stability_max_seconds: Cap on waiting for that stability.
    """
    if expected_in_scope_sessions <= 0:
        raise ValueError("expected_in_scope_sessions must be positive")
    return create_custom_step(
        params_dict={
            "custom_step_name": "bgp_igp_unresolvable_pnh",
            "hostname": device_name,
            "start_ipv4s": list(start_ipv4s),
            "start_ipv6s": list(start_ipv6s),
            "restore_start_ipv4s": list(restore_start_ipv4s),
            "restore_start_ipv6s": list(restore_start_ipv6s),
            "local_link": dict(local_link),
            "other_link": dict(other_link),
            "count": count,
            "step": step,
            "delete_count": delete_count,
            "update_timeout_seconds": update_timeout_seconds,
            "stability_duration_seconds": stability_duration_seconds,
            "expected_in_scope_sessions": expected_in_scope_sessions,
            "parent_prefixes_to_ignore": list(parent_prefixes_to_ignore),
            "convergence_stability_polls": convergence_stability_polls,
            "convergence_stability_max_seconds": (convergence_stability_max_seconds),
        },
        description="Run validated unresolvable Open/R PNH workflow",
    )


def create_igp_unresolvable_churn_step(churn: IgpUnresolvableChurn) -> Step:
    """Lower typed unresolvable-PNH intent to the CustomStep boundary."""
    return create_custom_step(
        params_dict={
            "custom_step_name": "bgp_igp_unresolvable_pnh",
            **churn.to_step_params(),
        },
        description="Run validated unresolvable Open/R PNH workflow",
    )


def create_prepare_compact_bgp_prefix_pool_step(
    *,
    device_name: str,
    prefix_pool_regex: str,
    target_number_of_addresses: int,
    allowed_current_number_of_addresses: t.Sequence[int],
    safe_number_of_addresses: int,
    description: t.Optional[str] = None,
) -> Step:
    """Withdraw, resize, and freshly verify one compact BGP prefix pool."""
    return create_run_task_step(
        task_name="ixia_enable_disable_bgp_prefixes",
        params_dict={
            "hostname": device_name,
            "enable": False,
            "prefix_pool_regex": prefix_pool_regex,
            "prefix_start_index": 0,
            "expected_prefix_pool_count": 1,
            "target_number_of_addresses": target_number_of_addresses,
            "allowed_current_number_of_addresses": list(
                allowed_current_number_of_addresses
            ),
            "safe_number_of_addresses": safe_number_of_addresses,
            "runtime_route_operation": True,
        },
        description=description or "Prepare compact BGP prefix pool",
        ixia_needed=True,
    )


def create_randomize_prefix_local_preference_step(
    prefix_pool_regex: str,
    prefix_start_index: int,
    prefix_end_index: t.Optional[int] = None,
    start_value: int = 10,
    end_value: int = 101,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to randomize BGP prefix local preference values for prefixes within a specified range.

    Args:
        prefix_pool_regex: Regex pattern to match prefix pool names
        prefix_start_index: Starting index (inclusive) in the prefix range
        prefix_end_index: Ending index in the prefix range
        start_value: Minimum local preference value (inclusive)
        end_value: Maximum local preference value (exclusive)
        description: Custom description for the step

    Returns:
        Step object for randomizing
    """
    if description is None:
        description = (
            f"Randomize BGP prefix local preference on pool regex {prefix_pool_regex}"
        )
    params_dicts: t.Dict[str, t.Any] = {
        "prefix_pool_regex": prefix_pool_regex,
        "prefix_start_index": prefix_start_index,
        "start_value": start_value,
        "end_value": end_value,
    }
    if prefix_end_index is not None:
        params_dicts["prefix_end_index"] = prefix_end_index

    return create_run_task_step(
        task_name="ixia_randomize_bgp_prefix_local_preference",
        params_dict=params_dicts,
        description=description,
        ixia_needed=True,
    )


def create_openr_route_action_step(
    device_name: str,
    start_ipv4s: t.List[str],
    start_ipv6s: t.List[str],
    local_link: t.Dict[str, t.Any],
    other_link: t.Dict[str, t.Any],
    action: str = OpenRRouteAction.INJECT.value,
    count: int = 63,
    step: int = 2,
    mask: int = -1,
    delete_count: int = 0,
    duration: t.Optional[int] = None,
    frequency: t.Optional[int] = None,
    sequential: t.Optional[bool] = None,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a configurable Open/R route action step (inject, delete, metric_oscillation).

    Args:
        device_name: Name of the device to perform Open/R route actions on
        start_ipv4s: List of starting IPv4 addresses for Open/R routes
        start_ipv6s: List of starting IPv6 addresses for Open/R routes
        local_link: Information about the local link.
        other_link: Informaiton about the other side of the link.
        action: Open/R route action (OpenRRouteAction.INJECT.value, OpenRRouteAction.DELETE.value, OpenRRouteAction.METRIC_OSCILLATION.value)
        count: Number of IPs to create per start_ip (default: 63)
        step: The step size to increment the IP address by (default: 2)
        mask: The mask/prefix length of the IP address (default: -1)
        duration: Duration in seconds for metric_oscillation actions (optional)
        frequency: Frequency in seconds for metric_oscillation actions (optional)
        sequential: Sequential thrift calls for deleting actions (optional)
        description: Custom description for the step

    Returns:
        Step object for the specified Open/R route action
    """
    if description is None:
        if action == OpenRRouteAction.METRIC_OSCILLATION.value:
            desc_duration = duration or 3600
            desc_frequency = frequency or 60
            description = f"Open/R metric oscillation on {device_name} for {desc_duration}s (every {desc_frequency}s)"
        elif action == OpenRRouteAction.INJECT.value:
            description = f"Inject Open/R routes on {device_name}"
        elif action == OpenRRouteAction.DELETE.value:
            description = f"Delete Open/R routes on {device_name}"
        else:
            description = f"Open/R route action '{action}' on {device_name}"

    params = {
        "hostname": device_name,
        "start_ipv4s": start_ipv4s,
        "start_ipv6s": start_ipv6s,
        "count": count,
        "step": step,
        "local_link": local_link,
        "other_link": other_link,
        "mask": mask,
        "action": action,
    }

    if action == OpenRRouteAction.METRIC_OSCILLATION.value:
        if duration is not None:
            params["duration"] = duration
        if frequency is not None:
            params["frequency"] = frequency
    if action == OpenRRouteAction.DELETE.value:
        if sequential is not None:
            params["sequential"] = sequential
        params["delete_count"] = delete_count

    return Step(
        name=StepName.INJECT_ROUTES_STEP,
        description=description,
        step_params=Params(json_params=json.dumps(params)),
    )


def create_drain_convergence_verification_step(
    pcap_filename: t.Optional[str],
    max_convergence_time_seconds: int = 600,
    expected_as_path_asn: t.Optional[int] = None,
    phase: str = "drain",
    description: t.Optional[str] = None,
    use_pcap_analysis: bool = False,
    quiescence_window_seconds: int = 30,
    poll_interval_seconds: int = 5,
    convergence_signal: str = "global_table_version",
    peer_scope: t.Optional[t.Dict[str, t.Any]] = None,
    expected_min_peers: int = 1,
    require_updates: bool = True,
    expected_origin: t.Optional[str] = None,
    expected_local_pref: t.Optional[int] = None,
    expected_attribute_prefixes: t.Optional[t.Sequence[t.Mapping[str, t.Any]]] = None,
) -> Step:
    """
    Create a step to verify drain/undrain convergence from PCAP analysis.

    Two mechanisms are available:

    - Counter-based (default, ``use_pcap_analysis=False``): poll bgpcpp live on
      the DUT and declare convergence at quiescence. ``convergence_signal``
      selects what is polled:
        - "global_table_version" (default): the global ``bgpcpp.rib.tableVersion``
          counter stops advancing for ``quiescence_window_seconds``.
        - "per_peer_rib_version": each in-scope peer's ``rib_version`` (from
          getBgpSessions) stops advancing for the window. ``peer_scope`` selects
          the drained peer-group; ``expected_min_peers`` guards against a vacuous
          empty-scope pass. More robust than the global counter, which is noisy
          (advances per emitted prefix incl. no-op resyncs, across all peers).
      No IXIA capture or tshark dependency either way.
    - PCAP-based (``use_pcap_analysis=True``): download the IXIA capture and run
      tshark over BGP UPDATE timestamps. Kept behind the flag for A/B comparison;
      requires the capture steps to have run and saved ``pcap_filename``.

    Args:
        pcap_filename: Name of PCAP file on IXIA server, or None for a
            counter-based step that has no capture behind it at all. None is
            not the same as "": an empty name would look like a capture whose
            filename was lost, and the playbook contract tests reject it.
        max_convergence_time_seconds: Counter-based path only: how long the
            rib_version / table-version poll may run before failing (default:
            600s/10min). The PCAP path does not time convergence and ignores it.
        expected_as_path_asn: Reserved; the AS_PATH check is not implemented.
        phase: "drain" or "undrain", used in log and verdict messages
        description: Custom description for the step
        use_pcap_analysis: When True use the legacy PCAP+tshark path; when False
            (default) use the counter-based path
        quiescence_window_seconds: Counter-based mode: signal must be stable
            for this long to declare convergence (default: 30s)
        poll_interval_seconds: Counter-based mode: seconds between polls
        convergence_signal: "global_table_version" (default) or
            "per_peer_rib_version" (see above)
        peer_scope: per_peer_rib_version mode: dict selecting the drained peers,
            e.g. {"remote_as": [65334]} (fauu eBGP) or
            {"egress_policy_names": ["EB-FA-OUT", "EB-FA-OUT-DRAIN", ...]} (plane).
            A peer matches if it satisfies ANY provided key; empty means all peers.
        expected_min_peers: per_peer_rib_version mode: fail unless at least this
            many in-scope established peers with rib_version>0 were seen.
        require_updates: PCAP mode: fail when the capture holds no BGP UPDATE at
            all (default True). The drain/undrain captures sit on the interfaces
            the churn must cross, so an empty one means the stimulus never
            propagated; only a capture allowed to be silent should clear this.
        expected_origin: PCAP mode: "igp", "egp" or "incomplete". Every route
            advertisement in the capture must carry it, proving the attribute
            the stage set is the attribute that reached the peer. Omit to skip.
            An expectation set against a capture holding no advertisement fails
            rather than passing vacuously.
        expected_local_pref: PCAP mode: LOCAL_PREF the drained prefixes must
            carry. Same semantics as expected_origin, except that the correct
            value depends on which leg the capture sits on. LOCAL_PREF is not
            transitive across an eBGP boundary: RFC 4271 5.1.5 requires a
            speaker to ignore a LOCAL_PREF received from an external peer and to
            originate its own toward internal peers. On a capture of the tester
            advertising over eBGP, expect the value the tester set; on a capture
            of the DUT advertising over iBGP, expect the DUT's own value (its
            default, typically 100), not the tester's. Omit to skip.
        expected_attribute_prefixes: PCAP mode: formulaic descriptors for the
            prefixes the stage actually drained, each with start_prefix,
            prefix_step, prefix_length, start_index and end_index. Required
            whenever an attribute expectation is set: a drain touches only part
            of a pool, so an unscoped assertion would flag the untouched
            majority as wrong.

    Returns:
        Step object for drain convergence verification
    """
    if description is None:
        if use_pcap_analysis:
            # The pcap path verifies the capture and its attributes; it does
            # not time convergence, so no threshold belongs in the label.
            checked = ", ".join(
                label
                for label, value in (
                    (f"ORIGIN={expected_origin}", expected_origin),
                    (f"LOCAL_PREF={expected_local_pref}", expected_local_pref),
                )
                if value is not None
            )
            description = f"Verify {phase} capture via pcap" + (
                f" ({checked})" if checked else ""
            )
        else:
            mode = (
                "per-peer-rib"
                if convergence_signal == "per_peer_rib_version"
                else "counters"
            )
            description = (
                f"Verify {phase} convergence via {mode} "
                f"(max {max_convergence_time_seconds}s)"
            )

    params = {
        "custom_step_name": "verify_drain_convergence",
        "pcap_filename": pcap_filename,
        "max_convergence_time_seconds": max_convergence_time_seconds,
        "expected_as_path_asn": expected_as_path_asn,
        "phase": phase,
        "use_pcap_analysis": use_pcap_analysis,
        "quiescence_window_seconds": quiescence_window_seconds,
        "poll_interval_seconds": poll_interval_seconds,
        "convergence_signal": convergence_signal,
        "peer_scope": peer_scope or {},
        "expected_min_peers": expected_min_peers,
        "require_updates": require_updates,
        "expected_origin": expected_origin,
        "expected_local_pref": expected_local_pref,
        "expected_attribute_prefixes": [
            dict(descriptor) for descriptor in (expected_attribute_prefixes or [])
        ],
    }

    return Step(
        name=StepName.CUSTOM_STEP,
        step_params=Params(json_params=json.dumps(params)),
        description=description,
    )


def create_bgp_restoration_baseline_step(
    snapshot_key: str,
    peer_scope: t.Optional[t.Dict[str, t.Any]] = None,
    expected_min_peers: int = 1,
    compare_route_count: bool = True,
    require_stable_baseline: bool = False,
    expected_peer_count: int | None = None,
    expected_peer_addresses: t.Optional[t.Sequence[str]] = None,
    stability_window_seconds: int = 30,
    stability_timeout_seconds: int | None = None,
    poll_interval_seconds: int = 10,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step that captures the pre-drain state an undrain must restore.

    Pairs with ``create_bgp_restoration_verification_step``. Place this before
    the first drain step of the stage and the verify step after the undrain.

    Args:
        snapshot_key: Name tying this baseline to its verify step, e.g. "fauu".
        peer_scope: Optional {"remote_as": [...]} and/or
            {"egress_policy_names": [...]} filter; empty means all peers. Must
            match the verify step's scope.
        expected_min_peers: Fail unless the baseline holds at least this many
            peers. A baseline of zero peers would let the verify step match
            trivially, so this is the anti-vacuousness floor.
        compare_route_count: Also record the BGP++ RIB entry count (default
            True). Must match the verify step's value.
        require_stable_baseline: Poll the raw peer view until it remains unchanged
            before recording the complete baseline.
        expected_peer_count: Exact peer inventory size required by the stable
            path when explicit identities are unavailable.
        expected_peer_addresses: Exact topology-derived identities required by
            the stable path; when set, their size must match expected_peer_count.
        stability_window_seconds: Required unchanged interval.
        stability_timeout_seconds: Optional bounded wait; when omitted, scales
            from the expected peer count with a 300-second floor.
        poll_interval_seconds: Delay between peer-view samples.
        description: Custom description for the step.

    Returns:
        Step object for the pre-drain restoration baseline
    """
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "snapshot_bgp_restoration_baseline",
        "snapshot_key": snapshot_key,
        "peer_scope": peer_scope or {},
        "expected_min_peers": expected_min_peers,
        "compare_route_count": compare_route_count,
    }
    if require_stable_baseline:
        try:
            normalized_peer_addresses = tuple(
                sorted(
                    str(ipaddress.ip_address(peer.split("/", 1)[0]))
                    for peer in (str(value) for value in (expected_peer_addresses or ()))
                )
            )
        except ValueError as error:
            raise ValueError(
                "stable BGP restoration peer identities must be IP addresses"
            ) from error
        if len(set(normalized_peer_addresses)) != len(normalized_peer_addresses):
            raise ValueError("stable BGP restoration peer identities must be unique")
        if normalized_peer_addresses:
            if (
                expected_peer_count is not None
                and expected_peer_count != len(normalized_peer_addresses)
            ):
                raise ValueError(
                    "stable BGP restoration peer count must match the exact "
                    "peer identities"
                )
            expected_peer_count = len(normalized_peer_addresses)
        if expected_peer_count is None or expected_peer_count <= 0:
            raise ValueError(
                "stable BGP restoration baseline requires exact peer identities "
                "or a positive expected_peer_count"
            )
        if stability_window_seconds <= 0 or poll_interval_seconds <= 0:
            raise ValueError(
                "baseline stability window and poll interval must be positive"
            )
        derived_timeout = max(300, 60 * math.ceil(expected_peer_count / 250))
        timeout = (
            derived_timeout
            if stability_timeout_seconds is None
            else stability_timeout_seconds
        )
        if timeout < stability_window_seconds:
            raise ValueError(
                "baseline stability timeout must cover the stability window"
            )
        params.update(
            {
                "require_stable_baseline": True,
                "expected_peer_count": expected_peer_count,
                "stability_timeout_seconds": timeout,
            }
        )
        if normalized_peer_addresses:
            params["expected_peer_addresses"] = list(normalized_peer_addresses)
        if stability_window_seconds != 30:
            params["stability_window_seconds"] = stability_window_seconds
        if poll_interval_seconds != 10:
            params["poll_interval_seconds"] = poll_interval_seconds
    return Step(
        name=StepName.CUSTOM_STEP,
        step_params=Params(json_params=json.dumps(params)),
        description=description
        or f"Snapshot pre-drain {snapshot_key} peer views, policies and route count",
    )


def create_bgp_restoration_verification_step(
    snapshot_key: str,
    peer_scope: t.Optional[t.Dict[str, t.Any]] = None,
    compare_route_count: bool = True,
    route_count_tolerance: int = 0,
    settle_timeout_seconds: int = 300,
    poll_interval_seconds: int = 10,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step that requires the post-undrain state to match the baseline.

    The drain/undrain postchecks assert sessions are up and that RIB, FIB Agent
    and hardware FIB agree with each other; all three stay self-consistent when
    an undrain restores the wrong state. This step compares absolute values
    against ``create_bgp_restoration_baseline_step``: per-peer ingress/egress
    policy names, per-peer pre/post-policy received and sent prefix counts, the
    peer set, and the total RIB route count.

    Args:
        snapshot_key: The key used by the matching baseline step.
        peer_scope: Must match the baseline step's scope.
        compare_route_count: Must match the baseline step's value.
        route_count_tolerance: Allowed absolute RIB route-count drift
            (default 0, i.e. exact restoration).
        settle_timeout_seconds: Keep re-reading for this long before failing;
            the last peers can still be draining their AdjRibOut when the step
            starts (default: 300s).
        poll_interval_seconds: Gap between re-reads (default: 10s).
        description: Custom description for the step.

    Returns:
        Step object for the post-undrain restoration check
    """
    params = {
        "custom_step_name": "verify_bgp_restoration_against_baseline",
        "snapshot_key": snapshot_key,
        "peer_scope": peer_scope or {},
        "compare_route_count": compare_route_count,
        "route_count_tolerance": route_count_tolerance,
        "settle_timeout_seconds": settle_timeout_seconds,
        "poll_interval_seconds": poll_interval_seconds,
        "report_only": False,
    }
    return Step(
        name=StepName.CUSTOM_STEP,
        step_params=Params(json_params=json.dumps(params)),
        description=description
        or (
            f"Verify post-undrain {snapshot_key} peer views, policies and route "
            f"count match the pre-drain baseline exactly"
        ),
    )


def create_bgp_restoration_probe_step(
    snapshot_key: str,
    peer_scope: t.Optional[t.Dict[str, t.Any]] = None,
    compare_route_count: bool = True,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a report-only mid-stage sample of the restoration comparison.

    The gate at the end of the undrain says the final state is wrong; it cannot
    say which half of the stage made it wrong, because both the drain and the
    undrain sit between the baseline and the comparison. Placing one of these at
    the end of the drain phase splits that window: the same comparison against
    the same baseline, taken at the same relative position in its own phase.

    Never fails the stage. A differing sample publishes SKIP, a matching one
    PASS, and the message says it is not a verdict. Takes exactly one sample
    (no settle window) because it is measuring a moment, not waiting for one.

    Args:
        snapshot_key: The key used by the matching baseline step.
        peer_scope: Must match the baseline step's scope.
        compare_route_count: Also compare the BGP++ RIB entry count. Costs one
            full-table read; worth it because "did the RIB move during the
            drain" is the other half of the question.
        description: Custom description for the step.

    Returns:
        Step object for the report-only mid-stage sample
    """
    params = {
        "custom_step_name": "verify_bgp_restoration_against_baseline",
        "snapshot_key": snapshot_key,
        "peer_scope": peer_scope or {},
        "compare_route_count": compare_route_count,
        "route_count_tolerance": 0,
        "settle_timeout_seconds": 0,
        "poll_interval_seconds": 0,
        "report_only": True,
        "check_name": f"probe_{snapshot_key}_post_drain_drift",
    }
    return Step(
        name=StepName.CUSTOM_STEP,
        step_params=Params(json_params=json.dumps(params)),
        description=description
        or (
            f"Sample post-drain {snapshot_key} peer views, policies and route "
            f"count against the pre-drain baseline (report-only)"
        ),
    )


def create_consolidated_convergence_report_step(
    phase: str = "drain",
    pcap_files: t.Optional[t.Dict[str, str]] = None,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to generate a consolidated convergence report across all interfaces.

    This step collects convergence data from all three interfaces (iBGP SOURCE,
    BGP Monitor, eBGP to FA-UU) and generates a unified report showing:
    - Timeline comparison across interfaces
    - Latency calculations (SOURCE→Monitor, SOURCE→eBGP, Monitor→eBGP)
    - UPDATE message counts at each interface

    Args:
        phase: "drain" or "undrain" for the report title
        pcap_files: Dict mapping interface name to PCAP filename, e.g.:
            {
                "ibgp_source": "bgp_plane_drain_ibgp_source.pcap",
                "bgp_monitor": "bgp_plane_drain_bgpmon.pcap",
                "ebgp": "bgp_plane_drain_ebgp.pcap"
            }
        description: Custom description for the step

    Returns:
        Step object for consolidated convergence report
    """
    if description is None:
        description = (
            f"Generate consolidated {phase} convergence report across all interfaces"
        )

    if pcap_files is None:
        pcap_files = {}

    params = {
        "custom_step_name": "generate_consolidated_convergence_report",
        "phase": phase,
        "pcap_files": pcap_files,
    }

    return Step(
        name=StepName.CUSTOM_STEP,
        step_params=Params(json_params=json.dumps(params)),
        description=description,
    )


def create_ixia_packet_capture_step(
    device_name: str,
    interface: str,
    mode: str,
    capture_filter: str = "tcp port 179",
    pcap_filename: t.Optional[str] = None,
    capture_id: t.Optional[str] = None,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to start/stop/save packet capture on IXIA port.

    This captures BGP messages at the IXIA BGP monitor (receiver side),
    providing accurate convergence time measurements as per test spec.

    Args:
        device_name: Name of the device under test (for port lookup)
        interface: Interface name on device (e.g., "Ethernet3/1/1")
        mode: "start", "stop", or "save"
        capture_filter: BPF filter for capture (default: "tcp port 179" for BGP)
        pcap_filename: Filename for saved PCAP (required for save mode)
        capture_id: Unique ID to track capture across steps (default: device:interface)
        description: Custom description for the step

    Returns:
        Step object for IXIA packet capture operation

    Example:
        # Start capture
        create_ixia_packet_capture_step(
            device_name="eb04.lab.ash6",
            interface="Ethernet3/1/1",
            mode="start",
            capture_id="drain_phase",
        )

        # Save and stop capture
        create_ixia_packet_capture_step(
            device_name="eb04.lab.ash6",
            interface="Ethernet3/1/1",
            mode="save",
            pcap_filename="bgp_drain.pcap",
            capture_id="drain_phase",
        )
    """
    if description is None:
        if mode == "start":
            description = f"Start IXIA packet capture on {interface} (BGP monitor)"
        elif mode == "stop":
            description = f"Stop IXIA packet capture on {interface}"
        elif mode == "save":
            description = f"Save IXIA packet capture to {pcap_filename}"
        else:
            description = f"IXIA packet capture operation: {mode}"

    params_dict: t.Dict[str, t.Any] = {
        "hostname": device_name,
        "interface": interface,
        "mode": mode,
        "capture_filter": capture_filter,
    }

    if pcap_filename is not None:
        params_dict["pcap_filename"] = pcap_filename

    if capture_id is not None:
        params_dict["capture_id"] = capture_id

    return create_run_task_step(
        task_name="ixia_packet_capture",
        params_dict=params_dict,
        description=description,
        ixia_needed=True,
    )


def create_multipath_nexthop_count_health_check_step(
    prefix_subnets: t.Optional[t.List[str]] = None,
    expected_nexthop_count: t.Optional[int] = None,
    min_nexthop_count: t.Optional[int] = None,
    max_nexthop_count: t.Optional[int] = None,
    discover_baseline: bool = False,
    baseline_nexthop_count: t.Optional[int] = None,
    expected_min_baseline_width: t.Optional[int] = None,
    expected_max_baseline_width: t.Optional[int] = None,
    min_multipath_width: t.Optional[int] = None,
    required_address_families: t.Optional[t.List[str]] = None,
    use_discovered_prefixes: bool = False,
    use_discovered_width: bool = False,
    peers_stopped_delta: t.Optional[int] = None,
    convergence_hard_timeout_seconds: t.Optional[float] = None,
    convergence_poll_interval_seconds: t.Optional[float] = None,
    convergence_stability_window_seconds: t.Optional[float] = None,
    convergence_predicate_timeout_seconds: t.Optional[float] = None,
    stage: t.Optional[taac_types.ValidationStage] = None,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a health check step to verify BGP multipath group (next-hop count) for prefixes.

    This step runs the BgpMultipathNextHopCountHealthCheck to validate that prefixes
    have the expected number of next-hops in their multipath group. This is essential
    for verifying that BGP session oscillations correctly affect the multipath group size.

    Supports two modes:
        1. Discovery mode (discover_baseline=True): Measures the modal eBGP NH-count
           distribution and stores the prefix set + width as the baseline. Optional
           sanity bounds (expected_min/max_baseline_width) fail loudly if the
           measurement is implausible for the testbed.
        2. Validation mode (default): Validates that prefixes have the expected
           number of next-hops. With ``use_discovered_width=True``, the expected
           count is derived from the stored width minus ``peers_stopped_delta``.

    Args:
        prefix_subnets: Optional list of prefix subnets to check (e.g., ["10.0.0.0/8", "2001:db8::/32"])
        expected_nexthop_count: Optional exact number of next-hops expected
        min_nexthop_count: Optional minimum number of next-hops expected
        max_nexthop_count: Optional maximum number of next-hops expected
        discover_baseline: If True, run in discovery mode (measure baseline width)
        baseline_nexthop_count: DEPRECATED legacy exact-match selector. If supplied,
            measured width must match (sanity bound). Prefer the *_baseline_width args.
        expected_min_baseline_width: Optional lower bound for the measured width
        expected_max_baseline_width: Optional upper bound for the measured width
        min_multipath_width: Floor for distribution scan (default 2)
        required_address_families: Address families required during discovery.
        use_discovered_prefixes: If True, validate against discovered baseline prefixes
        use_discovered_width: If True, derive expected_nexthop_count from the
            stored baseline width minus peers_stopped_delta
        peers_stopped_delta: Peers currently stopped (default 0 / restore phase)
        convergence_hard_timeout_seconds: Discovery-only. When set, the step
            POLLS until the measured width satisfies the sanity bounds and
            holds, rather than reading once after a fixed settle. Omitted =
            today's single read.
        convergence_poll_interval_seconds: Upper bound between polls.
        convergence_stability_window_seconds: How long the measurement must
            hold before it is accepted.
        convergence_predicate_timeout_seconds: Per-read cap.
        stage: Validation stage. This decides whether a FAILING check aborts
            the run: ``ValidationStep.run`` maps PRE_TEST to ``TestbedError``
            and POST_TEST to ``TestCaseFailure``, and everything else --
            INCLUDING MID_TEST and the default of None -- to no exception at
            all, so the step logs its failure and the playbook continues.
            ``fail_fast=True`` does not change that; it is gated on the same
            mapping. Leave unset for today's non-blocking behaviour; pass
            POST_TEST when a failure here must stop the test.
        description: Custom description for the step

    Returns:
        Step object for running the BGP multipath next-hop count health check

    Example:
        # Step 1: Discover the live ECMP baseline width — testbed-portable
        discovery_step = create_multipath_nexthop_count_health_check_step(
            discover_baseline=True,
            expected_min_baseline_width=2,    # sanity: must be multipath
            expected_max_baseline_width=200,  # sanity: not an unbounded leak
            description="Discover baseline multipath group width",
        )

        # Step 2: After stopping 3 sessions, verify width drops by 3
        validation_step = create_multipath_nexthop_count_health_check_step(
            use_discovered_prefixes=True,
            use_discovered_width=True,
            peers_stopped_delta=3,
            description="Verify multipath group reduced by 3",
        )
    """
    if description is None:
        if discover_baseline:
            description = "Discover baseline multipath group width"
        elif use_discovered_width:
            if peers_stopped_delta:
                description = (
                    f"Verify multipath group reduced by {peers_stopped_delta} "
                    "(width-relative)"
                )
            else:
                description = "Verify multipath group restored to baseline width"
        elif expected_nexthop_count is not None:
            description = (
                f"Verify multipath group has exactly {expected_nexthop_count} next-hops"
            )
        elif min_nexthop_count is not None and max_nexthop_count is not None:
            description = (
                f"Verify multipath group has {min_nexthop_count}-{max_nexthop_count} "
                "next-hops"
            )
        elif min_nexthop_count is not None:
            description = (
                f"Verify multipath group has at least {min_nexthop_count} next-hops"
            )
        elif max_nexthop_count is not None:
            description = (
                f"Verify multipath group has at most {max_nexthop_count} next-hops"
            )
        else:
            description = "Verify BGP multipath group next-hop count"

    return Step(
        name=StepName.VALIDATION_STEP,
        description=description,
        input_json=thrift_to_json(
            ValidationInput(
                point_in_time_checks=[
                    create_next_hop_count_check(
                        discover_baseline=discover_baseline,
                        baseline_nexthop_count=baseline_nexthop_count,
                        expected_min_baseline_width=expected_min_baseline_width,
                        expected_max_baseline_width=expected_max_baseline_width,
                        min_multipath_width=min_multipath_width,
                        required_address_families=required_address_families,
                        use_discovered_prefixes=use_discovered_prefixes,
                        use_discovered_width=use_discovered_width,
                        peers_stopped_delta=peers_stopped_delta,
                        prefix_subnets=prefix_subnets,
                        expected_nexthop_count=expected_nexthop_count,
                        min_nexthop_count=min_nexthop_count,
                        max_nexthop_count=max_nexthop_count,
                        convergence_hard_timeout_seconds=convergence_hard_timeout_seconds,
                        convergence_poll_interval_seconds=convergence_poll_interval_seconds,
                        convergence_stability_window_seconds=convergence_stability_window_seconds,
                        convergence_predicate_timeout_seconds=convergence_predicate_timeout_seconds,
                    )
                ],
                fail_fast=True,
                stage=stage,
            )
        ),
    )


def create_performance_scaling_convergence_step(
    device_name: str,
    prefix_counts: t.List[int],
    prefix_pool_regex_v6: str = "PREFIX_POOL_IPV6_EBGP",
    prefix_pool_regex_v4: str = "PREFIX_POOL_IPV4_EBGP",
    address_families: t.Optional[t.List[str]] = None,
    total_peer_count: int = 0,
    ibgp_peer_count: int = 0,
    ebgp_peer_count: int = 0,
    convergence_wait_seconds: int = 600,
    advertisement_settle_seconds: t.Optional[int] = None,
    soak_seconds: int = 120,
    test_name: str = "BGP_PLUS_PLUS_PERFORMANCE_SCALING_CONVERGENCE",
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a custom step that measures peak/stable CPU and RSS while iterating
    prefix counts for a fixed peer count.

    This replaces separate per-prefix-count playbooks with a single step that
    sequentially tests each prefix count and generates consolidated results.

    Args:
        device_name: Name of the device under test
        prefix_counts: List of prefix counts to test (e.g., [5000, 10000, 15000, 20000, 25000])
        prefix_pool_regex_v6: Regex for IPv6 prefix pool (default: "PREFIX_POOL_IPV6_EBGP")
        prefix_pool_regex_v4: Regex for IPv4 prefix pool (default: "PREFIX_POOL_IPV4_EBGP")
        address_families: Address families to advertise prefixes on. Accepts
            ["ipv4"], ["ipv6"], or ["ipv4", "ipv6"] (default).
            - ["ipv6"]:        IPv6 only — only the v6 prefix pool is touched
                               and ``total_prefixes == prefix_count`` (no x2
                               doubling). Use for IPv6-only conveyor setups
                               (e.g. bag012).
            - ["ipv4"]:        IPv4 only — only the v4 prefix pool is touched.
            - ["ipv4","ipv6"]: both AFs (legacy default) — both pools are
                               enabled and ``total_prefixes == prefix_count*2``.
        total_peer_count: Total peer count for labeling/Scuba
        ibgp_peer_count: IBGP peer count for Scuba logging
        ebgp_peer_count: EBGP peer count for Scuba logging
        convergence_wait_seconds: Legacy serialized parameter retained for
            compatibility; convergence timing is not measured by this step.
        advertisement_settle_seconds: Burst observation window before the soak.
            When omitted, the custom step uses its default.
        soak_seconds: Soak period after convergence per iteration (default: 120)
        test_name: Scuba logging label
        description: Custom description for the step

    Returns:
        Step object for the performance-scaling resource measurement.
    """
    if description is None:
        description = (
            f"Measure peak/stable CPU and RSS across prefix counts "
            f"{prefix_counts} with {total_peer_count} peers"
        )

    step_params: t.Dict[str, t.Any] = {
        "custom_step_name": "measure_performance_scaling_convergence",
        "hostname": device_name,
        "prefix_counts": prefix_counts,
        "prefix_pool_regex_v6": prefix_pool_regex_v6,
        "prefix_pool_regex_v4": prefix_pool_regex_v4,
        "total_peer_count": total_peer_count,
        "ibgp_peer_count": ibgp_peer_count,
        "ebgp_peer_count": ebgp_peer_count,
        "convergence_wait_seconds": convergence_wait_seconds,
        "soak_seconds": soak_seconds,
        "test_name": test_name,
    }
    if address_families is not None:
        step_params["address_families"] = address_families
    if advertisement_settle_seconds is not None:
        step_params["advertisement_settle_seconds"] = advertisement_settle_seconds

    return Step(
        name=StepName.CUSTOM_STEP,
        description=description,
        step_params=Params(json_params=json.dumps(step_params)),
    )


def create_performance_scaling_egress_sweep_aggregator_step(
    test_name: str = "BGP_PLUS_PLUS_PERFORMANCE_SCALING_CONVERGENCE",
    prefix_count: t.Optional[int] = None,
    apply_sc1_gates: bool = False,
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a custom step that aggregates per-stage resource measurements from
    a peer sweep and produces one consolidated resource-scaling plot.

    The companion ``aggregate_performance_scaling_egress_sweep_plot`` custom
    step reads every ``performance_scaling_<N>_peers`` entry from
    ``CustomStep._convergence_data_storage`` (populated by each per-Stage
    ``measure_performance_scaling_convergence`` run) and renders one chart
    with N data points (one per egress peer-count Stage).

    Args:
        test_name: Scuba logging label (matches the per-stage convergence
            step's ``test_name`` for cross-referencing).
        prefix_count: When the per-Stage convergence step iterated multiple
            prefix counts, pick which one to plot. When ``None`` (default)
            and only one prefix count was tested per Stage, that single
            value is used automatically.
        apply_sc1_gates: Apply the SC1 egress-sweep gates to the aggregated
            measurements. The shared ingress-sweep caller leaves this false.
        description: Custom description for the step.

    Returns:
        Step object for the egress-sweep aggregator custom step.
    """
    if description is None:
        description = "Aggregate peak/stable CPU and RSS across the peer-count sweep"
    step_params: t.Dict[str, t.Any] = {
        "custom_step_name": "aggregate_performance_scaling_egress_sweep_plot",
        "test_name": test_name,
    }
    if prefix_count is not None:
        step_params["prefix_count"] = prefix_count
    if apply_sc1_gates:
        step_params["apply_sc1_gates"] = True
    return Step(
        name=StepName.CUSTOM_STEP,
        description=description,
        step_params=Params(json_params=json.dumps(step_params)),
    )


# =============================================================================
# EBB BGP++ TEST SETUP STEP HELPERS
# =============================================================================


def create_standard_setup_steps(
    device_name: str,
    disable_all_device_groups: bool = True,
    enable_all_device_groups: bool = False,
    enable_bgp_daemon: bool = True,
    daemon_name: str = "Bgpcpp",
    validate_device_group_toggle: bool = False,
) -> t.List[Step]:
    """
    Create standard setup steps for BGP tests.

    Args:
        device_name: Name of the device
        disable_all_device_groups: Whether to disable all Ixia device groups
        enable_all_device_groups: Whether to enable all Ixia device groups (takes precedence over disable)
        enable_bgp_daemon: Whether to enable BGP daemon
        daemon_name: Name of the daemon to enable
        validate_device_group_toggle: Require a nonempty device-group match and
            verify the Enabled readback after each IXIA toggle.

    Returns:
        List of standard setup steps
    """
    steps = []

    if enable_all_device_groups:
        steps.append(
            create_ixia_device_group_toggle_step(
                enable=True,
                device_group_name_regex=".*",
                description="Enable all device groups for established sessions",
                require_match=validate_device_group_toggle,
                verify_readback=validate_device_group_toggle,
            )
        )
    elif disable_all_device_groups:
        steps.append(
            create_ixia_device_group_toggle_step(
                enable=False,
                device_group_name_regex=".*",
                description="Disable all device groups",
                require_match=validate_device_group_toggle,
                verify_readback=validate_device_group_toggle,
            )
        )

    if enable_bgp_daemon:
        steps.append(
            create_daemon_control_step(
                device_name=device_name,
                daemon_name=daemon_name,
                action="enable",
                description=f"Enable {daemon_name} daemon",
            )
        )

    return steps


def create_bgp_restart_setup_steps(
    device_name: str,
    *,
    start_with_active_peers: bool = False,
    expected_established_sessions: int | None = None,
    parent_prefixes_to_ignore: t.Sequence[str] = (),
    readiness_hard_timeout_seconds: float = 600,
    readiness_poll_interval_seconds: float = 5,
    validate_device_group_toggle: bool = False,
) -> t.List[Step]:
    """
    Create setup steps specifically for BGP restart tests.

    Args:
        device_name: Name of the device
        start_with_active_peers: Enable all IXIA device groups and wait for BGP
            readiness instead of beginning with device groups disabled.
        expected_established_sessions: Exact established-session count required
            when ``start_with_active_peers`` is enabled.
        parent_prefixes_to_ignore: Parent prefixes excluded from BGP readiness
            validation.
        readiness_hard_timeout_seconds: Maximum time to wait for BGP readiness.
        readiness_poll_interval_seconds: Interval between readiness checks.
        validate_device_group_toggle: Require a nonempty device-group match and
            verify the Enabled readback after each IXIA toggle.

    Returns:
        List of setup steps for BGP restart tests
    """
    steps = create_standard_setup_steps(
        device_name=device_name,
        disable_all_device_groups=not start_with_active_peers,
        enable_all_device_groups=start_with_active_peers,
        enable_bgp_daemon=True,
        validate_device_group_toggle=validate_device_group_toggle,
    )
    if start_with_active_peers:
        if expected_established_sessions is None:
            raise ValueError(
                "expected_established_sessions is required for active-peer setup"
            )
        steps.append(
            create_bgp_lifecycle_convergence_step(
                device_name=device_name,
                expected_established_sessions=expected_established_sessions,
                parent_prefixes_to_ignore=parent_prefixes_to_ignore,
                require_initialized=True,
                convergence_hard_timeout_seconds=readiness_hard_timeout_seconds,
                convergence_poll_interval_seconds=readiness_poll_interval_seconds,
                description="Wait for exact steady-state BGP readiness",
            )
        )
    return steps


def create_bgp_instability_setup_steps(
    device_name: str,
    convergence_wait_seconds: int = 300,
    start_device_groups_after_enable: bool = False,
) -> t.List[Step]:
    """
    Create setup steps for BGP instability tests where sessions should be pre-established.

    This setup ensures BGP daemon is enabled and device groups are active,
    then waits for full BGP convergence before the instability test begins.

    Args:
        device_name: Name of the device
        convergence_wait_seconds: Time to wait for BGP convergence (default: 5 minutes)
        start_device_groups_after_enable: Start newly enabled IXIA device groups
            and resolve their next-hops. Required when the declarative IXIA
            config initializes the groups disabled.

    Returns:
        List of setup steps for BGP instability tests
    """
    steps = create_standard_setup_steps(
        device_name=device_name,
        enable_all_device_groups=True,
        enable_bgp_daemon=True,
    )
    if start_device_groups_after_enable:
        steps.insert(
            1,
            create_ixia_api_step(
                api_name="start_device_groups",
                args_dict={"device_group_name_regex": ".*"},
                description="Start all device groups and resolve next-hops",
            ),
        )

    steps.append(
        create_longevity_step(
            duration=convergence_wait_seconds,
            description=f"Wait for BGP session establishment and convergence ({convergence_wait_seconds}s)",
        )
    )

    return steps


def create_route_registry_prefix_list_setup_steps(
    device_name: str,
    convergence_wait_seconds: int = 300,
    prefix_start_index: int = 0,
    prefix_end_index: int = 100,
    baseline_policy_path: str = "taac/test_bgp_policies/ebb_route_registry_prefix_list_650.json",
    baseline_policy_prefix_sources: t.Mapping[str, t.Mapping[str, object]]
    | None = None,
    expected_route_count: int | None = None,
    expected_route_count_histogram_by_afi: t.Optional[
        t.Mapping[str, t.Mapping[int, int]]
    ] = None,
    convergence_soft_threshold_seconds: float | None = None,
    convergence_hard_timeout_seconds: float | None = None,
    convergence_poll_interval_seconds: float | None = None,
    exact_peer_group_names: t.Optional[t.List[str]] = None,
    prefix_pool_regex: str = ".*EBGP.*",
    expected_prefix_pool_names: t.Optional[t.Sequence[str]] = None,
    verify_trigger_readback: bool = False,
    verify_policy_readback: bool = False,
) -> t.List[Step]:
    """
    Create setup steps for BGP route registry prefix list runtime update testing.

    These setup steps establish the baseline state before runtime policy updates.
    The adaptive path disables the test slice and loads the baseline policy
    before peer startup, then polls the exact baseline count. Legacy callers
    retain the original startup, fixed wait, withdrawal, and policy order.

    Args:
        device_name: Name of the device
        exact_peer_group_names: Exact BGP peer-group names for route verification
        convergence_wait_seconds: Time to wait for BGP convergence (default: 5 minutes)
        prefix_start_index: First runtime-update prefix index (inclusive)
        prefix_end_index: Last runtime-update prefix index (exclusive)
        baseline_policy_path: Route-filter policy that excludes the test slice
        expected_route_count: Optional exact baseline count to observe
        expected_route_count_histogram_by_afi: Optional exact baseline route-count
            distributions by address family across selected peers
        convergence_soft_threshold_seconds: Optional exact-count SLA
        convergence_hard_timeout_seconds: Optional observation timeout
        convergence_poll_interval_seconds: Optional polling interval

    Returns:
        List of setup steps for route registry prefix list runtime update tests
    """
    convergence_params = (
        convergence_soft_threshold_seconds,
        convergence_hard_timeout_seconds,
        convergence_poll_interval_seconds,
    )
    convergence_enabled = any(value is not None for value in convergence_params)
    if convergence_enabled and (
        (expected_route_count is None)
        == (expected_route_count_histogram_by_afi is None)
        or not all(value is not None for value in convergence_params)
    ):
        raise ValueError(
            "exactly one of expected_route_count or "
            "expected_route_count_histogram_by_afi and all convergence parameters "
            "must be provided together"
        )
    standard_steps = create_standard_setup_steps(
        device_name=device_name,
        enable_all_device_groups=True,
        enable_bgp_daemon=True,
    )
    default_policy_path = (
        "taac/test_bgp_policies/ebb_route_registry_prefix_list_650.json"
    )
    withdraw_description = (
        "Withdraw 100 prefixes (0-100) that will be tested for runtime updates"
        if prefix_start_index == 0 and prefix_end_index == 100
        else f"Withdraw {prefix_end_index - prefix_start_index} prefixes "
        f"({prefix_start_index}-{prefix_end_index}) that will be tested for runtime updates"
    )
    policy_description = (
        "Load baseline route filter policy without test prefixes "
        "(RP state file 650.json)"
        if baseline_policy_path == default_policy_path
        else f"Load baseline route filter policy without test prefixes ({baseline_policy_path})"
    )

    if expected_prefix_pool_names is None:
        withdraw_steps = [
            create_advertise_withdraw_prefixes_step(
                device_name=device_name,
                advertise=False,
                prefix_pool_regex=prefix_pool_regex,
                prefix_start_index=prefix_start_index,
                prefix_end_index=prefix_end_index,
                strict_range=verify_trigger_readback,
                verify_readback=verify_trigger_readback,
                evidence_label="setup_withdraw",
                description=withdraw_description,
            )
        ]
    else:
        withdraw_steps = [
            create_advertise_withdraw_prefixes_step(
                device_name=device_name,
                advertise=False,
                prefix_pool_regex=rf"^{re.escape(pool_name)}$",
                prefix_start_index=prefix_start_index,
                prefix_end_index=prefix_end_index,
                expected_prefix_pool_names=(pool_name,),
                strict_range=verify_trigger_readback,
                verify_readback=verify_trigger_readback,
                evidence_label=f"setup_withdraw:{pool_name}",
                description=f"{withdraw_description} ({pool_name})",
            )
            for pool_name in expected_prefix_pool_names
        ]
    baseline_policy_step = create_set_route_filter_step(
        device_name=device_name,
        config_path=baseline_policy_path,
        formulaic_prefix_sources=baseline_policy_prefix_sources,
        verify_readback=verify_policy_readback,
        description=policy_description,
    )

    if convergence_enabled:
        steps = [*withdraw_steps, baseline_policy_step, *standard_steps]
        steps.append(
            create_verify_received_routes_step(
                device_name=device_name,
                descriptions_to_check=(None if exact_peer_group_names else ["EBGP"]),
                exact_peer_group_names=exact_peer_group_names,
                expected_count=expected_route_count,
                expected_count_histogram_by_afi=(
                    expected_route_count_histogram_by_afi
                ),
                convergence_soft_threshold_seconds=(convergence_soft_threshold_seconds),
                convergence_hard_timeout_seconds=(convergence_hard_timeout_seconds),
                convergence_poll_interval_seconds=(convergence_poll_interval_seconds),
                description=(
                    "Observe exact baseline route-count convergence to "
                    f"{expected_route_count_histogram_by_afi or expected_route_count}"
                ),
            )
        )
    else:
        steps = [
            *standard_steps,
            create_longevity_step(
                duration=convergence_wait_seconds,
                description=f"Wait for BGP session establishment and convergence ({convergence_wait_seconds}s)",
            ),
            *withdraw_steps,
            baseline_policy_step,
        ]

    return steps


def create_sc_8_setup_steps(
    device_name: str,
    configerator_path: str = "taac/arista_performance_scaling_test_bgpcpp_configs/bgpcpp_config_test_case8_eb_fa_in_no_prefix",
) -> t.List[Step]:
    """
    Create setup steps for SC8 BGP tests that load config and restart BGP.

    Args:
        device_name: Name of the device
        configerator_path: Path to configerator file for BGP config

    Returns:
        List of setup steps for loading config and restarting BGP
    """
    daemon_name = "BGP"
    steps = []

    steps.append(
        create_daemon_control_step(
            device_name=device_name,
            daemon_name=daemon_name,
            action="disable",
            description=f"Disable {daemon_name} daemon",
        )
    )

    steps.append(
        create_advertise_withdraw_prefixes_step(
            device_name=device_name,
            advertise=False,
            prefix_pool_regex="PREFIX_POOL_IPV4_EBGP",
            prefix_start_index=0,
        )
    )
    steps.append(
        create_advertise_withdraw_prefixes_step(
            device_name=device_name,
            advertise=False,
            prefix_pool_regex="PREFIX_POOL_IPV6_EBGP",
            prefix_start_index=0,
        )
    )

    steps.append(
        create_file_from_config_step(
            device_name=device_name,
            configerator_path=configerator_path,
            file_path="/mnt/flash/new_config.json",
            description="Load BGP config from configerator",
        )
    )

    steps.append(
        create_run_commands_on_shell_step(
            device_name=device_name,
            cmds=["bash sudo cp /mnt/flash/new_config.json /mnt/flash/bgpcpp_config"],
            description="Copy BGP config to bgpcpp_config location",
        )
    )

    steps.append(
        create_daemon_control_step(
            device_name=device_name,
            daemon_name=daemon_name,
            action="enable",
            description=f"Enable {daemon_name} daemon",
        )
    )

    steps.append(
        create_longevity_step(
            duration=300,
            description="Wait for BGP session establishment and convergence",
        )
    )

    return steps


def create_policy_evaluation_sweep_control_step(
    *,
    action: str,
    state_key: str,
    prefix_counts: t.Sequence[int] | None = None,
    max_absolute_overhead_us: float | None = None,
    max_slope_overhead_us_per_10k: float | None = None,
    check_name: str = "policy_evaluation_overhead",
    description: str | None = None,
) -> Step:
    """Create the initialize or final paired policy-verdict step."""
    if action not in {"initialize", "evaluate"}:
        raise ValueError("policy-evaluation control action must be initialize or evaluate")
    params: dict[str, t.Any] = {
        "custom_step_name": "policy_evaluation_sweep",
        "action": action,
        "state_key": state_key,
    }
    if action == "evaluate":
        if (
            prefix_counts is None
            or max_absolute_overhead_us is None
            or max_slope_overhead_us_per_10k is None
        ):
            raise ValueError("policy-evaluation evaluate action requires all gate inputs")
        if not check_name.strip():
            raise ValueError("policy-evaluation check_name must be non-empty")
        params.update(
            {
                "prefix_counts": list(prefix_counts),
                "max_absolute_overhead_us": max_absolute_overhead_us,
                "max_slope_overhead_us_per_10k": (
                    max_slope_overhead_us_per_10k
                ),
                "check_name": check_name,
            }
        )
    return create_custom_step(params_dict=params, description=description)


def create_policy_evaluation_point_steps(
    *,
    device_name: str,
    arm: str,
    policy_name: str,
    policy_configerator_path: str,
    prefix_count: int,
    prefix_capacity: int,
    prefix_pool_names_by_afi: t.Mapping[str, str],
    peer_group_names_by_afi: t.Mapping[str, str],
    peer_counts_by_afi: t.Mapping[str, int],
    expected_peers: t.Sequence[t.Mapping[str, t.Any]],
    expected_local_as_4_byte: int,
    expect_update_group_enabled: bool,
    allowed_prefix_counts: t.Sequence[int],
    state_key: str,
    evidence_label_prefix: str = "policy-evaluation",
) -> t.List[Step]:
    """Create one fresh, exact-route policy measurement point."""
    if arm not in {"baseline", "candidate"}:
        raise ValueError("policy-evaluation arm must be baseline or candidate")
    if not 0 < prefix_count <= prefix_capacity:
        raise ValueError("policy-evaluation prefix_count exceeds pool capacity")
    required_afis = ("ipv4", "ipv6")
    for label, handles in (
        ("prefix_pool_names_by_afi", prefix_pool_names_by_afi),
        ("peer_group_names_by_afi", peer_group_names_by_afi),
        ("peer_counts_by_afi", peer_counts_by_afi),
    ):
        if set(handles) != set(required_afis):
            raise ValueError(
                f"policy-evaluation {label} must contain exactly {required_afis}"
            )
    if any(
        not prefix_pool_names_by_afi[afi] or not peer_group_names_by_afi[afi]
        for afi in required_afis
    ):
        raise ValueError("policy-evaluation runtime handles must be non-empty")
    if len({prefix_pool_names_by_afi[afi] for afi in required_afis}) != 2 or len(
        {peer_group_names_by_afi[afi] for afi in required_afis}
    ) != 2:
        raise ValueError("policy-evaluation runtime handles must be distinct by AFI")
    if any(peer_counts_by_afi[afi] <= 0 for afi in required_afis):
        raise ValueError("policy-evaluation peer counts must be positive")
    if not evidence_label_prefix.strip():
        raise ValueError("policy-evaluation evidence_label_prefix must be non-empty")
    normalized_allowed_counts = tuple(dict.fromkeys(allowed_prefix_counts))
    if (
        prefix_capacity not in normalized_allowed_counts
        or prefix_count not in normalized_allowed_counts
        or any(
            isinstance(count, bool)
            or not isinstance(count, int)
            or not 0 < count <= prefix_capacity
            for count in normalized_allowed_counts
        )
    ):
        raise ValueError(
            "policy-evaluation allowed_prefix_counts must contain the point and "
            "capacity and consist of positive counts within capacity"
        )

    steps: list[Step] = [
        create_daemon_control_step(
            device_name=device_name,
            daemon_name="Bgpcpp",
            action="disable",
            description=f"Reset BGP policy counters for {arm} {prefix_count:,}",
        )
    ]
    for afi in required_afis:
        pool_name = prefix_pool_names_by_afi[afi]
        steps.append(
            create_prepare_compact_bgp_prefix_pool_step(
                device_name=device_name,
                prefix_pool_regex=rf"^{re.escape(pool_name)}$",
                target_number_of_addresses=prefix_count,
                allowed_current_number_of_addresses=normalized_allowed_counts,
                safe_number_of_addresses=prefix_capacity,
                description=(
                    f"Withdraw and resize {afi} pool to {prefix_count:,}"
                ),
            )
        )

    steps.extend(
        [
            create_file_from_config_step(
                device_name=device_name,
                configerator_path=policy_configerator_path,
                file_path=POLICY_EVALUATION_SOURCE_CONFIG_PATH,
                description=f"Stage {arm} BGP policy source",
            ),
            create_run_commands_on_shell_step(
                device_name=device_name,
                cmds=[
                    build_bgpcpp_policy_overlay_cmd(
                        source_config_path=POLICY_EVALUATION_SOURCE_CONFIG_PATH,
                        policy_name=policy_name,
                        peer_group_names=tuple(
                            peer_group_names_by_afi[afi] for afi in required_afis
                        ),
                        expected_peers=expected_peers,
                        expected_local_as_4_byte=expected_local_as_4_byte,
                        expect_update_group_enabled=expect_update_group_enabled,
                    )
                ],
                description=f"Apply {arm} policy-only BGP config overlay",
                validate_output=True,
            ),
            create_validate_bgpcpp_config_step(
                device_name=device_name,
                description=f"Validate {arm} policy-only BGP config",
            ),
        ]
    )
    for afi in required_afis:
        pool_name = prefix_pool_names_by_afi[afi]
        steps.append(
            create_advertise_withdraw_prefixes_step(
                device_name=device_name,
                advertise=True,
                prefix_pool_regex=rf"^{re.escape(pool_name)}$",
                prefix_start_index=0,
                prefix_end_index=prefix_count,
                expected_prefix_pool_count=1,
                expected_number_of_addresses=prefix_count,
                expected_prefix_pool_names=[pool_name],
                strict_range=True,
                verify_readback=True,
                evidence_label=(
                    f"{evidence_label_prefix}-{arm}-{prefix_count}-{afi}-advertise"
                ),
                description=f"Advertise {prefix_count:,} {afi} routes",
            )
        )
    steps.extend(
        [
            create_daemon_control_step(
                device_name=device_name,
                daemon_name="Bgpcpp",
                action="enable",
                description=f"Start BGP for {arm} {prefix_count:,} measurement",
            ),
            create_validate_bgpcpp_update_group_state_step(
                device_name=device_name,
                expect_enabled=expect_update_group_enabled,
                description=(
                    f"Verify {arm} update-group state after policy overlay"
                ),
            ),
            create_verify_received_routes_step(
                device_name=device_name,
                expected_count_histogram_by_afi={
                    afi: {prefix_count: peer_counts_by_afi[afi]}
                    for afi in required_afis
                },
                exact_peer_group_names=[
                    peer_group_names_by_afi[afi] for afi in required_afis
                ],
                convergence_soft_threshold_seconds=300,
                convergence_hard_timeout_seconds=600,
                convergence_poll_interval_seconds=10,
                description=(
                    f"Prove exact dual-stack {prefix_count:,}-route {arm} workload"
                ),
            ),
            create_custom_step(
                params_dict={
                    "custom_step_name": "policy_evaluation_sweep",
                    "action": "collect",
                    "state_key": state_key,
                    "hostname": device_name,
                    "arm": arm,
                    "policy_name": policy_name,
                    "prefix_count": prefix_count,
                },
                description=(
                    f"Collect {arm} policy cost at {prefix_count:,} routes per AFI"
                ),
            ),
        ]
    )
    return steps


def create_sc_8_steps(
    device_name: str,
    prefix_count: int = 10000,
    policy_name: str = "EB-FA-IN",
    plot_policy_stats: bool = False,
) -> t.List[Step]:
    """
    Create test steps for SC8 BGP tests (excluding setup steps).

    This includes advertising prefixes, waiting for convergence,
    verifying routes, and printing policy statistics.

    Args:
        device_name: Name of the device
        prefix_count: Number of prefixes to advertise
        policy_name: Name of policy to look at
        plot_policy_stats: Whether to generate a plot of policy stats (default: False)

    Returns:
        List of test steps
    """
    steps = []
    daemon_name = "Bgpcpp"

    steps.append(
        create_daemon_control_step(
            device_name=device_name,
            daemon_name=daemon_name,
            action="disable",
            description=f"Enable {daemon_name} daemon",
        )
    )

    steps.append(
        create_advertise_withdraw_prefixes_step(
            device_name=device_name,
            advertise=True,
            prefix_pool_regex="PREFIX_POOL_IPV4_EBGP",
            prefix_start_index=0,
            prefix_end_index=prefix_count,
            description=f"Advertise {prefix_count} v4 prefixes to EBGP peers",
        ),
    )

    steps.append(
        create_advertise_withdraw_prefixes_step(
            device_name=device_name,
            advertise=True,
            prefix_pool_regex="PREFIX_POOL_IPV6_EBGP",
            prefix_start_index=0,
            prefix_end_index=prefix_count,
            description=f"Advertise {prefix_count} v6 prefixes to EBGP peers",
        ),
    )

    steps.append(
        create_daemon_control_step(
            device_name=device_name,
            daemon_name=daemon_name,
            action="enable",
            description=f"Enable {daemon_name} daemon",
        )
    )

    steps.append(
        create_longevity_step(
            duration=300,
            description="Wait for BGP session establishment and convergence",
        )
    )

    steps.append(
        create_verify_received_routes_step(
            device_name=device_name,
            expected_count=prefix_count,
            direction="received",
            policy_type="post_policy",
            description=f"Verify received post-policy routes count is {prefix_count}",
        ),
    )

    steps.append(
        Step(
            name=StepName.CUSTOM_STEP,
            description="Print policy statistics for EB-FA-IN policies",
            step_params=Params(
                json_params=json.dumps(
                    {
                        "custom_step_name": "print_policy_stats",
                        "name": policy_name,
                        "prefix_count": prefix_count,
                        "plot": plot_policy_stats,
                    }
                ),
            ),
        )
    )

    return steps


# =============================================================================
# GENERIC PATCHER STEPS
# =============================================================================


def create_unregister_patcher_step(
    patcher_name: str,
    config_name: str = "agent",
    description: t.Optional[str] = None,
    device_regexes: t.Optional[t.List[str]] = None,
) -> Step:
    """
    Create a step to unregister a COOP patcher.

    Args:
        patcher_name: Name of the patcher to unregister
        config_name: Config the patcher is registered against (default: "agent")
        description: Custom description for the step

    Returns:
        Step object that unregisters the patcher
    """
    return Step(
        name=StepName.REGISTER_PATCHER_STEP,
        input_json=thrift_to_json(
            taac_types.RegisterPatcherInput(
                register_patcher=False,
                name=patcher_name,
                config_name=config_name,
            )
        ),
        device_regexes=device_regexes,
        description=description or f"Unregister patcher '{patcher_name}'",
    )


def create_register_patcher_step(
    patcher_name: str,
    py_func_name: str,
    kwargs: dict[str, str],
    config_name: str = "agent",
    description: t.Optional[str] = None,
    device_regexes: t.Optional[t.List[str]] = None,
) -> Step:
    """
    Create a step to register a COOP patcher.
    """
    return Step(
        name=StepName.REGISTER_PATCHER_STEP,
        input_json=thrift_to_json(
            taac_types.RegisterPatcherInput(
                register_patcher=True,
                name=patcher_name,
                py_func_name=py_func_name,
                kwargs=kwargs,
                config_name=config_name,
            )
        ),
        device_regexes=device_regexes,
        description=description or f"Register patcher '{patcher_name}'",
    )


# =============================================================================
# LOOPBACK SHUTDOWN STEPS
# =============================================================================


def create_shutdown_loopback_step(
    register_patcher: bool = True,
    loopback_name: str = "fbossLoopback0",
    patcher_name: str = "shutdown_loopback_test",
    description: t.Optional[str] = None,
) -> Step:
    """
    Create a step to shut or unshut a loopback interface via the COOP
    shutdown_loopback patcher. Used for NHT convergence testing.

    When register_patcher=True (shut): removes all IP addresses from the
    loopback in the FBOSS agent config, making it unreachable.

    When register_patcher=False (unshut): unregisters the patcher so COOP
    regenerates the original config with loopback IPs restored.

    Args:
        register_patcher: True to shut loopback, False to restore it
        loopback_name: Name of the loopback interface (default: fbossLoopback0)
        patcher_name: Name to register/unregister the patcher as
        description: Custom description for the step

    Returns:
        Step object that registers or unregisters the shutdown_loopback patcher
    """
    if register_patcher:
        return Step(
            name=StepName.REGISTER_PATCHER_STEP,
            input_json=thrift_to_json(
                taac_types.RegisterPatcherInput(
                    register_patcher=True,
                    config_name="agent",
                    name=patcher_name,
                    py_func_name="shutdown_loopback",
                    kwargs={"loopback_name": loopback_name},
                    description=description or f"Shutdown loopback {loopback_name}",
                )
            ),
            description=description or f"Shutdown loopback {loopback_name}",
        )
    else:
        return Step(
            name=StepName.REGISTER_PATCHER_STEP,
            input_json=thrift_to_json(
                taac_types.RegisterPatcherInput(
                    register_patcher=False,
                    config_name="agent",
                    name=patcher_name,
                )
            ),
            description=description or "Restore loopback (unregister patcher)",
        )


def create_interface_permanent_flap_step(
    interfaces: list[str],
    register_patcher: bool = True,
    enable: bool = True,
    patcher_name: str = "permanently_disable_interface_patcher",
    description: t.Optional[str] = "Permanently disable interface",
) -> Step:
    """
    Create a step to shut or unshut a interface via the COOP
    change_port_admin_state patcher.

    Args:
        register_patcher: True to shut interface, False to restore it
        interfaces: Name of the interface
        patcher_name: Name to register/unregister the patcher as (default: permanently_disable_interface_patcher)
        description: Custom description for the step

    returns:
        Step object that registers or unregisters the permanently_disable_interface_patcher patcher
    """
    kwargs = {}
    for interface in interfaces:
        kwargs[interface] = "enable" if enable else "disable"

    if register_patcher:
        return Step(
            name=StepName.REGISTER_PATCHER_STEP,
            input_json=thrift_to_json(
                taac_types.RegisterPatcherInput(
                    register_patcher=True,
                    config_name="agent",
                    name=patcher_name,
                    py_func_name="change_port_admin_state",
                    kwargs=kwargs,
                    description=description,
                )
            ),
        )
    else:
        return Step(
            name=StepName.REGISTER_PATCHER_STEP,
            input_json=thrift_to_json(
                taac_types.RegisterPatcherInput(
                    register_patcher=False,
                    config_name="agent",
                    name=patcher_name,
                )
            ),
        )


# =============================================================================
# OPENR PATCHER STEPS
# =============================================================================


def _create_openr_patcher_step(
    py_func_name: str,
    kwargs: t.Dict[str, str],
    patcher_name: t.Optional[str],
    description: t.Optional[str],
    register_patcher: bool = True,
) -> Step:
    if patcher_name is None:
        patcher_name = f"{py_func_name}_config"

    if not register_patcher:
        return Step(
            name=StepName.REGISTER_PATCHER_STEP,
            input_json=thrift_to_json(
                taac_types.RegisterPatcherInput(
                    register_patcher=False,
                    config_name="openr",
                    name=patcher_name,
                )
            ),
        )

    return Step(
        name=StepName.REGISTER_PATCHER_STEP,
        input_json=thrift_to_json(
            taac_types.RegisterPatcherInput(
                register_patcher=True,
                config_name="openr",
                name=patcher_name,
                py_func_name=py_func_name,
                kwargs=kwargs,
                description=description,
            )
        ),
    )


def create_update_openr_area_id_step(
    area_updates: t.List[t.Dict[str, str]],
    register_patcher: bool = True,
    patcher_name: str = "update_openr_area_id_config",
    description: t.Optional[str] = "Update OpenR area IDs",
) -> Step:
    """
    Create a step to update OpenR area IDs via the COOP update_openr_area_id
    patcher. Used for OpenR Qualification.

    When register_patcher=True (update): registers the patcher with the given
    area updates, which will be applied to the OpenR config.

    When register_patcher=False (restore): unregisters the patcher so COOP
    regenerates the original config with the original area IDs.

    Args:
        area_updates: List of area updates to apply
            Format:
                area_updates = [
                    {
                        "old_area_id": "area1",
                        "new_area_id": "area2",
                    },
                    {
                        "old_area_id": "area3",
                        "new_area_id": "area4",
                    },
                ]
        register_patcher: True to update area IDs, False to restore them
        patcher_name: Name to register/unregister the patcher as
        description: Custom description for the step

    Returns:
        Step object that registers or unregisters the update_openr_area_id patcher


    Patcher takes input in the form of comma-separated key-value pairs.
    Example:
        Above area_updates would be passed as:
        "area_map": "area1:area2,area3:area4"
    """
    if register_patcher:
        if area_updates is None or len(area_updates) == 0:
            raise ValueError(
                "No area updates provided for update_openr_area_id patcher. Provide the input as a list of dictionaries with keys 'old_area_id' and 'new_area_id' for each area update. Example: [{'old_area_id': 'area1', 'new_area_id': 'area2'}, {'old_area_id': 'area3', 'new_area_id': 'area4'}]"
            )

        area_map = []
        for update in area_updates:
            if "old_area_id" not in update or "new_area_id" not in update:
                raise ValueError(
                    "Invalid area update provided. Each update must have keys 'old_area_id' and 'new_area_id'. Example: [{'old_area_id': 'area1', 'new_area_id': 'area2'}, {'old_area_id': 'area3', 'new_area_id': 'area4'}]"
                )
            area_map.append(f"{update['old_area_id']}:{update['new_area_id']}")
        kwargs = {"area_map": ",".join(area_map)}
    else:
        kwargs = {}

    return _create_openr_patcher_step(
        py_func_name="update_openr_area_id",
        kwargs=kwargs,
        register_patcher=register_patcher,
        patcher_name=patcher_name,
        description=description,
    )


def create_update_openr_watchdog_step(
    register_patcher: bool = True,
    interval_s: t.Optional[str] = None,
    thread_timeout_s: t.Optional[str] = None,
    max_memory_mb: t.Optional[str] = None,
    patcher_name: str = "update_openr_watchdog_config",
    description: t.Optional[str] = "Update OpenR watchdog config",
) -> Step:
    """
    Create a step to update OpenR watchdog config via the COOP
    update_openr_watchdog patcher.

    Only updates fields that are explicitly provided; others are left unchanged.
    Always enables watchdog.

    Args:
        register_patcher: True to update watchdog, False to restore
        interval_s: Watchdog check interval in seconds
        thread_timeout_s: Thread timeout in seconds
        max_memory_mb: Max memory in MB
        patcher_name: Name to register/unregister the patcher as
        description: Custom description for the step
    """
    kwargs = {}
    if interval_s is not None:
        kwargs["interval_s"] = interval_s
    if thread_timeout_s is not None:
        kwargs["thread_timeout_s"] = thread_timeout_s
    if max_memory_mb is not None:
        kwargs["max_memory_mb"] = max_memory_mb

    if register_patcher and not kwargs:
        raise ValueError(
            "At least one of 'interval_s', 'thread_timeout_s', or 'max_memory_mb' "
            "must be provided for update_openr_watchdog patcher."
        )

    return _create_openr_patcher_step(
        py_func_name="update_openr_watchdog",
        kwargs=kwargs,
        register_patcher=register_patcher,
        patcher_name=patcher_name,
        description=description,
    )


def create_update_openr_kvstore_key_ttl_step(
    register_patcher: bool = True,
    key_ttl_ms: t.Optional[str] = None,
    patcher_name: str = "update_openr_kvstore_key_ttl_config",
    description: t.Optional[str] = "Update OpenR kvstore key TTL",
) -> Step:
    """
    Create a step to update OpenR kvstore key TTL via the COOP
    update_openr_kvstore_key_ttl patcher.

    Args:
        register_patcher: True to update key TTL, False to restore
        key_ttl_ms: Key TTL in milliseconds
        patcher_name: Name to register/unregister the patcher as
        description: Custom description for the step
    """
    if register_patcher and not key_ttl_ms:
        raise ValueError(
            "'key_ttl_ms' must be provided for update_openr_kvstore_key_ttl patcher."
        )

    return _create_openr_patcher_step(
        py_func_name="update_openr_kvstore_key_ttl",
        kwargs={"key_ttl_ms": key_ttl_ms} if key_ttl_ms else {},
        register_patcher=register_patcher,
        patcher_name=patcher_name,
        description=description,
    )


def create_update_openr_spark_gr_timer_step(
    register_patcher: bool = True,
    graceful_restart_time_s: t.Optional[str] = None,
    patcher_name: str = "update_openr_spark_gr_timer_config",
    description: t.Optional[str] = "Update OpenR spark GR timer",
) -> Step:
    """
    Create a step to update OpenR spark graceful restart timer via the COOP
    update_openr_spark_gr_timer patcher.

    Args:
        register_patcher: True to update GR timer, False to restore
        graceful_restart_time_s: Graceful restart time in seconds
        patcher_name: Name to register/unregister the patcher as
        description: Custom description for the step
    """
    if register_patcher and not graceful_restart_time_s:
        raise ValueError(
            "'graceful_restart_time_s' must be provided for "
            "update_openr_spark_gr_timer patcher."
        )

    return _create_openr_patcher_step(
        py_func_name="update_openr_spark_gr_timer",
        kwargs=(
            {"graceful_restart_time_s": graceful_restart_time_s}
            if graceful_restart_time_s
            else {}
        ),
        register_patcher=register_patcher,
        patcher_name=patcher_name,
        description=description,
    )


def create_update_openr_decision_debounce_step(
    register_patcher: bool = True,
    debounce_min_ms: t.Optional[str] = None,
    debounce_max_ms: t.Optional[str] = None,
    patcher_name: str = "update_openr_decision_debounce_config",
    description: t.Optional[str] = "Update OpenR decision debounce timers",
) -> Step:
    """
    Create a step to update OpenR decision debounce timers via the COOP
    update_openr_decision_debounce patcher.

    Only updates fields that are explicitly provided; others are left unchanged.

    Args:
        register_patcher: True to update debounce timers, False to restore
        debounce_min_ms: Minimum debounce time in milliseconds
        debounce_max_ms: Maximum debounce time in milliseconds
        patcher_name: Name to register/unregister the patcher as
        description: Custom description for the step
    """
    kwargs = {}
    if debounce_min_ms is not None:
        kwargs["debounce_min_ms"] = debounce_min_ms
    if debounce_max_ms is not None:
        kwargs["debounce_max_ms"] = debounce_max_ms

    if register_patcher and not kwargs:
        raise ValueError(
            "At least one of 'debounce_min_ms' or 'debounce_max_ms' "
            "must be provided for update_openr_decision_debounce patcher."
        )

    return _create_openr_patcher_step(
        py_func_name="update_openr_decision_debounce",
        kwargs=kwargs,
        register_patcher=register_patcher,
        patcher_name=patcher_name,
        description=description,
    )


def create_update_openr_link_monitor_config_step(
    register_patcher: bool = True,
    linkflap_initial_backoff_ms: t.Optional[str] = None,
    linkflap_max_backoff_ms: t.Optional[str] = None,
    use_rtt_metric: t.Optional[str] = None,
    enable_perf_measurement: t.Optional[str] = None,
    enable_link_status_measurement: t.Optional[str] = None,
    patcher_name: str = "update_openr_link_monitor_config_config",
    description: t.Optional[str] = "Update OpenR link monitor config",
) -> Step:
    """
    Create a step to update OpenR link_monitor_config fields via the COOP
    update_openr_link_monitor_config patcher.

    Only updates fields that are explicitly provided; others are left unchanged.

    Args:
        register_patcher: True to update link monitor config, False to restore
        linkflap_initial_backoff_ms: Initial backoff time in milliseconds
        linkflap_max_backoff_ms: Maximum backoff time in milliseconds
        use_rtt_metric: Whether to use RTT as a link metric ("true"/"false")
        enable_perf_measurement: Enable convergence perf measurement ("true"/"false")
        enable_link_status_measurement: Enable link status measurement ("true"/"false")
        patcher_name: Name to register/unregister the patcher as
        description: Custom description for the step
    """
    field_map: t.Dict[str, t.Optional[str]] = {
        "linkflap_initial_backoff_ms": linkflap_initial_backoff_ms,
        "linkflap_max_backoff_ms": linkflap_max_backoff_ms,
        "use_rtt_metric": use_rtt_metric,
        "enable_perf_measurement": enable_perf_measurement,
        "enable_link_status_measurement": enable_link_status_measurement,
    }
    kwargs = {k: v for k, v in field_map.items() if v is not None}

    if register_patcher and not kwargs:
        raise ValueError(
            "At least one link_monitor_config field must be provided. "
            f"Valid fields: {sorted(field_map.keys())}"
        )

    return _create_openr_patcher_step(
        py_func_name="update_openr_link_monitor_config",
        kwargs=kwargs,
        register_patcher=register_patcher,
        patcher_name=patcher_name,
        description=description,
    )


# =============================================================================
# CTE UCMP STEPS (migrated from routing/cte_ucmp_test_configs/cte_ucmp_common_steps.py)
# Helper factories for CTE UCMP DC bring-up scenarios — wrap the generic
# factories above with CTE UCMP-specific defaults / descriptions.
# =============================================================================


def create_enable_dc_vip_step(dc_number: int) -> Step:
    """Enable the IXIA advertiser device group for one DC.

    Activates the device group named `.*DC{N}_ADVERTISER`, which causes
    the IXIA to begin advertising both VIP and non-VIP prefixes for that
    DC. Used by CTE UCMP DC bring-up scenarios to script a controlled
    multi-DC convergence sequence.

    Args:
        dc_number: DC index (1, 2, 3) corresponding to the
            `DC{N}_ADVERTISER` device-group naming convention.

    Returns:
        A `Step` with `step_name=StepName.INVOKE_IXIA_API_STEP` calling
        `toggle_device_groups` with `enable=True`.
    """
    return create_ixia_api_step(
        api_name="toggle_device_groups",
        args_dict={
            "device_group_name_regex": f".*DC{dc_number}_ADVERTISER",
            "enable": True,
        },
        description=f"Enable DC{dc_number} device group for VIP and non-VIP advertisements",
    )


def create_enable_dc_all_step(dc_number: int) -> Step:
    """Enable every IXIA advertiser device group belonging to one DC.

    Broader-match variant of `create_enable_dc_vip_step`: matches
    `.*DC{N}.*ADVERTISER.*` so it activates all advertiser groups
    associated with the DC, including any subgroups beyond the primary
    `_ADVERTISER` group. Used in CTE UCMP DC bring-up.

    Args:
        dc_number: DC index (1, 2, 3) used to build the regex.

    Returns:
        A `Step` with `step_name=StepName.INVOKE_IXIA_API_STEP` calling
        `toggle_device_groups` with `enable=True`.
    """
    return create_ixia_api_step(
        api_name="toggle_device_groups",
        args_dict={
            "device_group_name_regex": f".*DC{dc_number}.*ADVERTISER.*",
            "enable": True,
        },
        description=f"Enable DC{dc_number} all device groups (VIP + non-VIP)",
    )


def create_disable_dc_vip_step(dc_number: int) -> Step:
    """Disable the IXIA advertiser device group for one DC.

    Inverse of `create_enable_dc_vip_step`: deactivates `.*DC{N}_ADVERTISER`
    so the IXIA withdraws both VIP and non-VIP advertisements for that
    DC, simulating a DC drain. Used in CTE UCMP DC drain/undrain
    scenarios to drive the DUT through controlled convergence events.

    Args:
        dc_number: DC index (1, 2, 3) used to build the regex.

    Returns:
        A `Step` with `step_name=StepName.INVOKE_IXIA_API_STEP` calling
        `toggle_device_groups` with `enable=False`.
    """
    return create_ixia_api_step(
        api_name="toggle_device_groups",
        args_dict={
            "device_group_name_regex": f".*DC{dc_number}_ADVERTISER",
            "enable": False,
        },
        description=f"Disable DC{dc_number} device group (withdraw all advertisements)",
    )


def create_toggle_dc_vip_prefixes_step(dc_number: int, enable: bool) -> Step:
    """Advertise or withdraw the IXIA VIP prefixes of one DC.

    Sets the Active flag of the `VIP_V6_DC{N}` prefix pool. Unlike
    `create_disable_dc_vip_step`, the BGP sessions stay up, so the DUT gets
    BGP WITHDRAW and UPDATE messages and no graceful restart keeps the
    routes as stale.

    Args:
        dc_number: DC index (1, 2, 3) used to build the prefix pool name.
        enable: True to advertise, False to withdraw.

    Returns:
        A `Step` with `step_name=StepName.INVOKE_IXIA_API_STEP` calling
        `activate_deactivate_bgp_prefix`.
    """
    return create_ixia_api_step(
        api_name="activate_deactivate_bgp_prefix",
        args_dict={
            "active": enable,
            "prefix_pool_name_regex": f"^VIP_V6_DC{dc_number}$",
            "require_match": True,
        },
        description=(
            f"{'Advertise' if enable else 'Withdraw'} DC{dc_number} VIP prefixes"
        ),
    )


def create_record_agent_state_step(service: str = "wedge_agent") -> Step:
    """Snapshot the FBOSS agent's PID/uptime/status into the jq context.

    Captures the current state of the named agent (default: `wedge_agent`)
    so a follow-up `create_verify_agent_restarted_step` can compare and
    confirm the process restarted. FBOSS-only — relies on the
    RecordAgentStateStepImpl custom step which queries systemd. Typically
    paired with a warmboot/coldboot trigger between record and verify.

    Args:
        service: Name of the systemd service to snapshot. Default
            `wedge_agent`.

    Returns:
        A `Step` with `step_name=StepName.CUSTOM_STEP` dispatching to
        `RecordAgentStateStepImpl`.
    """
    return create_custom_step(
        params_dict={
            "custom_step_name": "RecordAgentStateStepImpl",
            "service_name": service,
        },
        description=f"Record {service} state (PID, uptime, status)",
    )


def create_verify_bgp_uptime_stable_step(tolerance_seconds: int = 30) -> Step:
    """Assert BGP session uptimes did not regress within a tolerance window.

    Compares current BGP session uptimes against a previously-recorded
    snapshot and fails if any session's uptime dropped (which would
    indicate it flapped). Used to confirm that a disruptive operation
    (e.g. warmboot) did not unexpectedly cause BGP sessions to re-establish.

    Args:
        tolerance_seconds: Allowed slack in the uptime comparison
            (default 30s). Sessions whose uptime regressed by more than
            this margin trigger a failure.

    Returns:
        A `Step` with `step_name=StepName.CUSTOM_STEP` dispatching to
        `VerifyBgpUptimeStableStepImpl`.
    """
    return create_custom_step(
        params_dict={
            "custom_step_name": "VerifyBgpUptimeStableStepImpl",
            "tolerance_seconds": tolerance_seconds,
        },
        description=f"Verify BGP session uptimes stable (tolerance: {tolerance_seconds}s)",
    )


def create_verify_agent_restarted_step(
    max_uptime_seconds: int = 300,
    service: str = "wedge_agent",
) -> Step:
    """Assert the FBOSS agent restarted recently (uptime below threshold).

    Pairs with `create_record_agent_state_step` to confirm a warmboot or
    coldboot trigger actually caused the agent process to restart.
    Failure indicates the trigger did not take effect (e.g. systemd
    declined the restart, or the wrong service was hit). FBOSS-only.

    Args:
        max_uptime_seconds: Maximum acceptable agent uptime (in seconds)
            for the assertion to pass. Default 300s.
        service: Name of the systemd service to check. Default
            `wedge_agent`.

    Returns:
        A `Step` with `step_name=StepName.CUSTOM_STEP` dispatching to
        `VerifyAgentRestartedStepImpl`.
    """
    return create_custom_step(
        params_dict={
            "custom_step_name": "VerifyAgentRestartedStepImpl",
            "max_uptime_seconds": max_uptime_seconds,
            "service_name": service,
        },
        description=f"Verify {service} restarted (uptime < {max_uptime_seconds}s)",
    )


def create_service_interption_step(service: str = "SYSTEMCTL_RESTART") -> Step:
    """Trigger FBOSS agent warmboot/coldboot restart via service interruption.

    NOTE: name retains historical typo ("interption") for source compatibility.
    """
    if service == "COLD_BOOT":
        return create_service_interruption_step(
            service=taac_types.Service.AGENT,
            create_cold_boot_file=True,
        )
    return create_service_interruption_step(
        service=taac_types.Service.AGENT,
        description="Triggering the agent Warmboot",
    )


def create_bgp_convergence_wait_step(wait_seconds: int = 30) -> Step:
    """Sleep `wait_seconds` to let BGP reconverge after a topology change.

    Thin semantic wrapper over `create_longevity_step` that signals the
    pause's purpose in test logs. Use after operations that perturb BGP
    (interface flap, peer drain, route advertisement) and before
    downstream verification steps that assume steady state.

    Args:
        wait_seconds: Hold time in seconds. Default 30s.

    Returns:
        A `Step` with `step_name=StepName.LONGEVITY_STEP`.
    """
    return create_longevity_step(
        duration=wait_seconds,
        description=f"Wait for BGP convergence ({wait_seconds}s)",
    )


def create_traffic_duration_step(duration_seconds: int = 300) -> Step:
    """Hold the test for `duration_seconds` while traffic runs.

    Thin semantic wrapper over `create_longevity_step` used in IXIA
    traffic-driven tests to mark a steady-state window during which
    traffic counters accumulate before being sampled.

    Args:
        duration_seconds: Hold time in seconds. Default 300s.

    Returns:
        A `Step` with `step_name=StepName.LONGEVITY_STEP`.
    """
    return create_longevity_step(
        duration=duration_seconds,
        description=f"Run traffic for {duration_seconds}s",
    )


def create_clear_traffic_stats_step(*, start_traffic: bool = True) -> Step:
    """Zero out IXIA traffic counters before a measurement window.

    Wraps the IXIA `clear_traffic_stats` API. Run after a topology change
    or convergence event so the next packet-loss / throughput check
    measures only the post-change window rather than including pre-change
    transients. IXIA-required.

    Returns:
        A `Step` with `step_name=StepName.INVOKE_IXIA_API_STEP` calling
        `clear_traffic_stats`.
    """
    return create_ixia_api_step(
        api_name="clear_traffic_stats",
        args_dict={},
        description="Clear traffic statistics",
        start_traffic=start_traffic,
    )


def create_cte_ucmp_interface_flap_step(
    neighbor_hostname: str,
    num_interfaces: int,
    enable: bool,
    interface_flap_method: int = 1,
    cache_name: t.Optional[str] = None,
    use_cached_interfaces: bool = False,
) -> Step:
    """Flap a sample of DUT interfaces facing one specific neighbor.

    CTE UCMP variant of `create_interface_flap_step`: builds the jq /
    transform parameters that select `num_interfaces` random interfaces
    on the DUT facing `neighbor_hostname`. Used to bring down a partial
    set of links to a peer DC and validate UCMP weight redistribution.
    Caches the selected interface set under `cache_name` (if provided)
    so a follow-up call can flap the *same* interfaces back up via
    `use_cached_interfaces=True`.

    Args:
        neighbor_hostname: Hostname of the peer device whose facing
            interfaces are candidates for flapping.
        num_interfaces: Number of interfaces to sample.
        enable: True to bring interfaces UP, False to bring them DOWN.
        interface_flap_method: 1=Thrift API (default), 4=SSH.
        cache_name: jq cache key used to remember the selected interface
            set (so a later step can flap the same ones).
        use_cached_interfaces: If True, skips selection and reuses
            interfaces previously cached under `cache_name`. Requires
            `cache_name` to be set.

    Returns:
        A `Step` with `step_name=StepName.INTERFACE_FLAP_STEP`.
    """
    transform_params = None
    cache_params = None
    if use_cached_interfaces:
        if not cache_name:
            raise ValueError(
                "cache_name must be provided when use_cached_interfaces=True"
            )
        jq_params = {"interfaces": f".cached.{cache_name}"}
    else:
        jq_params = {"interfaces": '."{dut}".interfaces'}
        transform_params = {
            "interfaces": [
                taac_types.TransformFunction(
                    name="SELECT_INTERFACES_BY_NEIGHBORS",
                    json_params=json.dumps({"neighbors": [neighbor_hostname]}),
                ),
                taac_types.TransformFunction(
                    name="SELECT_SAMPLE",
                    json_params=json.dumps({"sample_size": num_interfaces}),
                ),
            ]
        }
        if cache_name:
            cache_params = {"interfaces": cache_name}

    return create_interface_flap_step(
        enable=enable,
        interface_flap_method=interface_flap_method,
        jq_params=jq_params,
        cache_params=cache_params,
        transform_params=transform_params,
        description=f"{'Enable' if enable else 'Disable'} {num_interfaces} interface(s) to {neighbor_hostname}",
    )


def create_ucmp_policy_config_step(
    vip_community: str,
    dc1_asn: int,
    dc2_asn: int,
    dc3_asn: int,
    dc1_weight: int,
    dc2_weight: int,
    dc3_weight: int,
    action: str = "set",
    fallback_to_ecmp: bool = False,
    auto_verify: bool = True,
    allow_zero_weight_pruning: t.Optional[bool] = None,
    divide_weights_by_matching_path_count: t.Optional[bool] = None,
    enable_hw_aware_ucmp: t.Optional[bool] = None,
) -> Step:
    """Install or remove a CTE UCMP routing policy on the DUT.

    Pushes an AS_PATH-based UCMP policy that assigns each DC's ASN a
    relative weight, applied only to routes carrying the target VIP
    community. When `action="set"`, weights are written; when `"clear"`,
    the policy is cleared. Optionally falls back to ECMP (equal weights)
    if any DC ASN is missing, and can auto-verify the policy was
    installed correctly. CTE UCMP-specific.

    Args:
        vip_community: BGP community whose tagged routes the policy
            should match.
        dc1_asn, dc2_asn, dc3_asn: ASNs for DC1/DC2/DC3.
        dc1_weight, dc2_weight, dc3_weight: Per-DC UCMP weights (only
            used when `action="set"`).
        action: `"set"` to install, `"clear"` to remove.
        fallback_to_ecmp: If True, missing DC ASNs fall back to equal
            ECMP weights instead of failing.
        auto_verify: If True, the step verifies the policy is in place
            after writing it.
        allow_zero_weight_pruning: If not None, written to the policy.
            True lets bgpd remove weight-0 DC paths before path selection.
        divide_weights_by_matching_path_count: If not None, written to the
            policy. True divides each DC weight by its path count, as
            production CTE does.
        enable_hw_aware_ucmp: If not None, written to the policy. True lets
            bgpd fit the weights to the hardware ECMP width.

    Returns:
        A `Step` with `step_name=StepName.CUSTOM_STEP` dispatching to
        `UcmpPolicyConfigCustomStep`.
    """
    params_dict: t.Dict[str, t.Any] = {
        "custom_step_name": "UcmpPolicyConfigCustomStep",
        "step_params": {
            "action": action,
            "target_community": vip_community,
            "fallback_to_ecmp": fallback_to_ecmp,
            "auto_verify": auto_verify,
        },
    }
    if action == "set":
        params_dict["step_params"]["as_path_weights"] = [
            {"asn": dc1_asn, "weight": dc1_weight},
            {"asn": dc2_asn, "weight": dc2_weight},
            {"asn": dc3_asn, "weight": dc3_weight},
        ]
        if allow_zero_weight_pruning is not None:
            params_dict["step_params"][
                "allow_zero_weight_pruning"
            ] = allow_zero_weight_pruning
        if divide_weights_by_matching_path_count is not None:
            params_dict["step_params"][
                "divide_weights_by_matching_path_count"
            ] = divide_weights_by_matching_path_count
        if enable_hw_aware_ucmp is not None:
            params_dict["step_params"]["enable_hw_aware_ucmp"] = enable_hw_aware_ucmp
    return create_custom_step(
        params_dict=params_dict,
        description=f"{'Configure' if action == 'set' else 'Remove'} UCMP policy for VIP community {vip_community}",
    )


def create_ucmp_validation_step(
    vip_community: str,
    vip_v6: str,
    expected_rib_weights: t.Dict[int, int],
    expected_as_weights: t.Dict[int, int],
    expected_fib_weights: t.Dict[int, int],
    tolerance_percent: int = 5,
    expected_traffic_distribution: t.Optional[t.Dict[str, float]] = None,
    require_ucmp: bool = True,
) -> Step:
    """Validate that UCMP weights propagated correctly from policy to FIB.

    Builds a `VALIDATION_STEP` that runs two health checks: (1) BGP RIB
    weight check confirming the per-DC weights are present in the RIB
    for the target prefix, and (2) FIB traffic-distribution check
    confirming the dataplane actually splits traffic in the expected
    ratio. Optionally requires UCMP (vs. ECMP fallback) to be active.
    CTE UCMP-specific. Run after `create_ucmp_policy_config_step` and
    a convergence wait.

    Args:
        vip_community: BGP community tagged on the VIP routes.
        vip_v6: Target IPv6 VIP prefix being validated.
        expected_rib_weights: Map of `dc_asn → weight` expected in the BGP RIB.
        expected_as_weights: Map of `dc_asn → AS-path weight` expected.
        expected_fib_weights: Map of `dc_asn → FIB weight` expected.
        tolerance_percent: Allowed deviation between observed and
            expected FIB weights / traffic distribution. Default 5%.
        expected_traffic_distribution: Optional `iface → fraction` map
            for IXIA-side traffic distribution validation.
        require_ucmp: If True, fails if UCMP fell back to ECMP.

    Returns:
        A `Step` with `step_name=StepName.VALIDATION_STEP`.
    """
    from taac.health_checks.healthcheck_definitions import (
        create_bgp_rib_weight_check,
        create_fib_traffic_distribution_check,
    )

    fib_check_params: t.Dict[str, t.Any] = {
        "target_prefix": vip_v6,
        "expected_fib_weights": expected_fib_weights,
        "tolerance_percent": tolerance_percent,
    }
    if expected_traffic_distribution:
        fib_check_params["expected_traffic_distribution"] = (
            expected_traffic_distribution
        )

    return create_validation_step(
        stage=taac_types.ValidationStage.MID_TEST,
        point_in_time_checks=[
            create_bgp_rib_weight_check(
                target_community=vip_community,
                target_prefix=vip_v6,
                expected_weights=expected_rib_weights,
                expected_as_weights=expected_as_weights,
                require_ucmp=require_ucmp,
            ),
            create_fib_traffic_distribution_check(**fib_check_params),
        ],
    )


def create_bgp_service_restart_step() -> Step:
    """Trigger a clean systemctl restart of the BGP daemon on the DUT.

    Thin wrapper over `create_service_interruption_step` for
    `Service.BGP` with `SYSTEMCTL_RESTART` trigger. Use to simulate the
    BGP-restart half of a software upgrade or planned reboot. Pair with
    `create_bgp_service_convergence_step` to wait for sessions to come
    back up.

    Returns:
        A `Step` with `step_name=StepName.SERVICE_INTERRUPTION_STEP`.
    """
    return create_service_interruption_step(
        service=taac_types.Service.BGP,
        description="Restart BGP service (simulates device reboot/software upgrade)",
    )


def create_bgp_service_crash_step() -> Step:
    """Crash the BGP daemon with SIGKILL to simulate an unexpected fault.

    Thin wrapper over `create_service_interruption_step` for
    `Service.BGP` with the `CRASH` trigger (SIGKILL — no graceful
    shutdown). Use to validate the recovery path when BGP dies abruptly
    (no goodbye/notification messages sent to peers). Pair with
    `create_bgp_service_convergence_step` to wait for re-establishment.

    Returns:
        A `Step` with `step_name=StepName.SERVICE_INTERRUPTION_STEP`.
    """
    return create_service_interruption_step(
        service=taac_types.Service.BGP,
        trigger=taac_types.ServiceInterruptionTrigger.CRASH,
        description="Crash BGP service with SIGKILL (simulates process crash)",
    )


def create_bgp_service_convergence_step(wait_seconds: int = 60) -> Step:
    """Wait for the BGP daemon to reconverge after a restart or crash.

    Thin wrapper over `create_service_convergence_step` scoped to
    `Service.BGP`. Polls until the BGP service reports healthy
    (sessions established, no pending messages) or `wait_seconds`
    elapses. Use after `create_bgp_service_restart_step` or
    `create_bgp_service_crash_step`.

    Args:
        wait_seconds: Maximum time to wait for convergence in seconds.
            Default 60s. (Note: this value is reflected in the step
            description but the underlying convergence step uses its
            own internal timeout policy.)

    Returns:
        A `Step` with `step_name=StepName.SERVICE_CONVERGENCE_STEP`.
    """
    return create_service_convergence_step(
        services=[taac_types.Service.BGP],
        description=f"Wait for BGP service convergence (up to {wait_seconds}s)",
    )


def create_cte_ucmp_drain_undrain_step(device_name: str, drain: bool) -> Step:
    """Drain or undrain a device using the LOCAL_DRAINER handler.

    CTE UCMP variant of `create_drain_undrain_step` that pins the drain
    handler to `LOCAL_DRAINER` (no external drainer service involved).
    Used in CTE UCMP DC-bring-up scenarios where each DC's RR is drained
    in turn to script convergence events.

    Args:
        device_name: Hostname of the device to drain/undrain (only used
            for the step description; the underlying drain action targets
            the playbook's DUT).
        drain: True to drain, False to undrain.

    Returns:
        A `Step` with `step_name=StepName.DRAIN_UNDRAIN_STEP`.
    """
    return create_drain_undrain_step(
        drain=drain,
        drain_handler=taac_types.DrainHandler.LOCAL_DRAINER,
        description=f"{'Drain' if drain else 'Undrain'} device {device_name}",
    )


def system_health_validation_step() -> Step:
    """Validate system health via SYSTEM_HEALTH_CHECK_STEP."""
    from taac.health_checks.healthcheck_definitions import (
        create_system_health_check,
    )

    return create_validation_step(
        point_in_time_checks=[
            *create_system_health_check(),
        ],
    )


def packetloss_validation_step() -> Step:
    """Validate packet loss via PACKETLOSS_HEALTH_CHECK."""
    from taac.health_checks.healthcheck_definitions import (
        create_packetloss_health_check,
    )

    return create_validation_step(
        point_in_time_checks=[
            create_packetloss_health_check(),
        ],
    )


# =============================================================================
# MP3N PREFIX PROFILING STEPS (migrated from ai_bb/dsf/mp3n_playbook_stages.py)
# Helper factories for MP3N (Massive Parallel 3-Node) prefix profiling tests.
# Uses .*PREFIX_STRESSER_{DISTRIBUTION_TYPE}.* network-group naming convention.
# =============================================================================


def create_toggle_device_group_step(
    distribution_type: str,
    enable: bool,
    description: t.Optional[str] = None,
    require_match: bool = False,
    expected_match_count: int | None = None,
) -> Step:
    """Toggle the IXIA `PREFIX_STRESSER_*` device group on or off.

    MP3N prefix-profiling helper. Targets device groups named
    `.*PREFIX_STRESSER_{distribution_type}.*` (matches the MP3N
    naming convention) and either enables or disables them, which
    starts/stops BGP session establishment for that group's peers.
    IXIA-required.

    Args:
        distribution_type: Distribution type (e.g. `CONTIGUOUS`,
            `HYBRID`, `NON_CONTIGUOUS`); embedded into the regex.
        enable: True to enable the device group, False to disable.
        description: Custom description for the step. If omitted, a
            default is generated from the args.
        require_match: Fail when no device group matches the distribution.
        expected_match_count: Exact number of matching device groups required.

    Returns:
        A `Step` with `step_name=StepName.INVOKE_IXIA_API_STEP` calling
        `toggle_device_groups`.
    """
    desc = (
        description
        or f"{'Enable' if enable else 'Disable'} {distribution_type} device group"
    )
    return create_ixia_device_group_toggle_step(
        enable=enable,
        device_group_name_regex=(
            f".*PREFIX_STRESSER_{distribution_type.upper()}.*"
        ),
        description=desc,
        require_match=require_match,
        expected_match_count=expected_match_count,
    )


def create_toggle_bgp_prefix_step(
    distribution_type: str,
    enable: bool,
    description: t.Optional[str] = None,
) -> Step:
    """Activate or deactivate BGP prefix advertisements for an MP3N network group.

    Wraps the IXIA `activate_deactivate_bgp_prefix` API. Unlike
    `create_toggle_device_group_step` (which controls peer
    establishment), this drives BGP UPDATE / WITHDRAW messages for the
    prefixes already configured under the matching network group while
    keeping the BGP session itself up. Used in MP3N prefix-profiling
    tests to drive route churn without session churn.

    Args:
        distribution_type: Distribution type used to build the
            `.*PREFIX_STRESSER_{TYPE}.*` regex.
        enable: True to advertise (UPDATE), False to withdraw.
        description: Custom description for the step. If omitted, a
            default is generated from the args.

    Returns:
        A `Step` with `step_name=StepName.INVOKE_IXIA_API_STEP` calling
        `activate_deactivate_bgp_prefix`.
    """
    desc = (
        description
        or f"{'Activate' if enable else 'Deactivate'} {distribution_type} BGP prefixes"
    )
    return create_ixia_api_step(
        api_name="activate_deactivate_bgp_prefix",
        args_dict={
            "active": enable,
            "network_group_name_regex": f".*PREFIX_STRESSER_{distribution_type.upper()}.*",
        },
        description=desc,
    )


def create_update_prefix_count_step(
    device_name: str,
    interface: str,
    prefix_count: int,
    distribution_type: str,
    network_group_multiplier: t.Optional[int] = None,
) -> Step:
    """Resize the prefix block advertised by an IXIA port for one device.

    Wraps the IXIA `update_prefix_counts_by_port` API. Used in MP3N
    prefix-profiling tests to scale the announced prefix count up or
    down on a per-port basis while traffic is running, exercising the
    DUT's RIB scaling behavior.

    Args:
        device_name: Hostname of the IXIA-attached device.
        interface: Interface name on `device_name` to target.
        prefix_count: Target prefix count to advertise (per network group,
            i.e. the pool's NumberOfAddresses).
        distribution_type: Distribution-type label used for the step
            description (does not affect the API call).

    Returns:
        A `Step` with `step_name=StepName.INVOKE_IXIA_API_STEP` calling
        `update_prefix_counts_by_port`.
    """
    return create_ixia_api_step(
        api_name="update_prefix_counts_by_port",
        args_dict={
            "hostname": device_name,
            "interface": interface,
            "prefix_count": prefix_count,
            "network_group_multiplier": network_group_multiplier,
        },
        description=f"Update prefix count={prefix_count} for {distribution_type} network group",
    )


def create_configure_random_mask_step(
    network_group_regex: str,
    fixed_prefix: str,
    random_mask: str,
    seed: int,
    count: int,
    distribution_type: str,
    prefix_length: t.Optional[int] = None,
) -> Step:
    """Configure pseudo-random masked prefixes for HYBRID/NON_CONTIGUOUS dists.

    Wraps the IXIA `configure_random_mask_prefixes` API. The IXIA
    generates `count` prefixes of `prefix_length` by combining the
    `fixed_prefix` (preserved bits) with random bits sampled per the
    `random_mask` and the deterministic `seed`. Used in MP3N
    prefix-profiling tests to produce a reproducible non-contiguous
    prefix set.

    Args:
        network_group_regex: Regex matching the IXIA network groups to
            reconfigure.
        fixed_prefix: Address whose bits marked by 1 in `random_mask`
            are preserved verbatim.
        random_mask: Bitmask defining which bits of `fixed_prefix` are
            randomized.
        seed: PRNG seed for reproducibility.
        count: Number of prefixes to generate.
        distribution_type: Label for the step description (`HYBRID`
            or `NON_CONTIGUOUS`).
        prefix_length: Optional explicit prefix length; if omitted, the
            IXIA's default for this group applies.

    Returns:
        A `Step` with `step_name=StepName.INVOKE_IXIA_API_STEP` calling
        `configure_random_mask_prefixes`.
    """
    args: t.Dict[str, t.Any] = {
        "network_group_regex": network_group_regex,
        "fixed_value": fixed_prefix,
        "mask_value": random_mask,
        "seed": seed,
        "prefix_count": count,
    }
    if prefix_length is not None:
        args["prefix_length"] = prefix_length
    return create_ixia_api_step(
        api_name="configure_random_mask_prefixes",
        args_dict=args,
        description=f"Configure RANDOM_MASK pattern for {distribution_type} (/{prefix_length})",
    )


def create_configure_prefix_length_step(
    network_group_regex: str,
    prefix_length: int,
    distribution_type: str,
    starting_ip: str | None = None,
    increment_ip: str | None = None,
) -> Step:
    """Set the advertised address pattern for a CONTIGUOUS-distribution group.

    Wraps the IXIA `configure_advertised_prefixes` API, used in MP3N
    prefix-profiling tests with the INCREMENT pattern. Adjusting the
    prefix length resizes the address space the IXIA walks when
    incrementing through prefixes. Pair with `create_update_prefix_count_step`
    to scale both length and count.

    Args:
        network_group_regex: Regex matching the IXIA network groups to
            reconfigure.
        prefix_length: New prefix length (e.g. 24, 32, 48, 64, 128).
        distribution_type: Label for the step description (typically
            `CONTIGUOUS`).
        starting_ip: First advertised prefix for the selected mask.
        increment_ip: Address increment between consecutive prefixes.

    Returns:
        A `Step` with `step_name=StepName.INVOKE_IXIA_API_STEP` calling
        `configure_advertised_prefixes`.
    """
    args: dict[str, t.Any] = {
        "network_group_regex": network_group_regex,
        "prefix_length": prefix_length,
    }
    if starting_ip is not None:
        args["starting_ip"] = starting_ip
    if increment_ip is not None:
        args["increment_ip"] = increment_ip

    return create_ixia_api_step(
        api_name="configure_advertised_prefixes",
        args_dict=args,
        description=f"Configure prefix length for {distribution_type} (/{prefix_length})",
    )


def create_start_traffic_step() -> Step:
    """Begin IXIA traffic generation across all configured traffic items.

    Wraps the IXIA `start_traffic` API. Run after sessions are
    established and any pre-traffic configuration is applied. Pair with
    `create_stop_traffic_step` at the end of the measurement window.
    IXIA-required.

    Returns:
        A `Step` with `step_name=StepName.INVOKE_IXIA_API_STEP` calling
        `start_traffic`.
    """
    return create_ixia_api_step(api_name="start_traffic", args_dict={})


def create_regenerate_traffic_step() -> Step:
    """Regenerate IXIA traffic items so destinations match the current config.

    Wraps the IXIA `regenerate_traffic_items` API, which stops traffic (if
    running), calls `Generate()` on each traffic item, then restarts it —
    re-expanding the traffic endpoints from the current state of the
    topology they are bound to (device groups, network groups, route
    ranges, etc.).

    Run this after any runtime change that alters what a traffic item
    should target, and before the measurement window, so traffic uses the
    updated endpoints instead of the stale ones the traffic item was last
    generated with.

    A dedicated step is required because the base `Step._run` pre-hook
    (`steps/step.py`) starts traffic before every step body. By the time
    the `start_traffic` step runs, traffic is already running, so
    `start_traffic` early-returns and silently skips its
    `regenerate_traffic_items` flag. Calling `regenerate_traffic_items`
    directly bypasses that early-return and forces the `Generate()`.
    IXIA-required.

    Returns:
        A `Step` with `step_name=StepName.INVOKE_IXIA_API_STEP` calling
        `regenerate_traffic_items`.
    """
    return create_ixia_api_step(api_name="regenerate_traffic_items", args_dict={})


def create_stop_traffic_step() -> Step:
    """Halt IXIA traffic generation across all configured traffic items.

    Wraps the IXIA `stop_traffic` API. Counterpart to
    `create_start_traffic_step`. Counters remain queryable after stop;
    use `create_clear_traffic_stats_step` to reset them. IXIA-required.

    Returns:
        A `Step` with `step_name=StepName.INVOKE_IXIA_API_STEP` calling
        `stop_traffic`.
    """
    return create_ixia_api_step(api_name="stop_traffic", args_dict={})


def create_weight_policy_setup_step(
    device_name: str,
    target_policy: str,
    weight_low: int,
    weight_high: int,
    weight_low_community: str,
    weight_high_community: str,
    ssh_user: str = "admin",
    ssh_password: str = "",
) -> Step:
    """Append community→weight mappings to an existing BGP policy on the DUT.

    Runs the `add_bgp_weight_policy` task over SSH to add two
    community-keyed weight entries (`weight_low_community→weight_low`,
    `weight_high_community→weight_high`) to the named policy and reload
    BGP. Used as a setup step in weighted-ECMP tests. Arista-only —
    relies on EOS routing-policy CLI.

    Args:
        device_name: Hostname of the DUT to configure.
        target_policy: Name of the existing BGP routing policy to
            append entries to.
        weight_low: Weight assigned to routes carrying
            `weight_low_community`.
        weight_high: Weight assigned to routes carrying
            `weight_high_community`.
        weight_low_community: BGP community string for the lower-weight
            class.
        weight_high_community: BGP community string for the
            higher-weight class.
        ssh_user: SSH username (default `admin`).
        ssh_password: SSH password (default empty — relies on key auth).

    Returns:
        A `Step` with `step_name=StepName.RUN_TASK_STEP` invoking
        `add_bgp_weight_policy`.
    """
    return create_run_task_step(
        task_name="add_bgp_weight_policy",
        params_dict={
            "hostname": device_name,
            "target_policy": target_policy,
            "community_weight_map": {
                weight_low_community: weight_low,
                weight_high_community: weight_high,
            },
            "ssh_user": ssh_user,
            "ssh_password": ssh_password,
            "reload_bgp": True,
        },
        description=f"Add weight policy entries to {target_policy}",
    )


def create_replace_peers_setup_step(
    device_name: str,
    ebgp_remote_as: int,
    ibgp_local_as: int,
    ixia_ebgp_ic_parent_network_v6: str,
    ixia_ebgp_ic_parent_network_v4: str,
    ixia_ibgp_ic_parent_network_v6: str,
    ixia_ibgp_ic_parent_network_v4: str,
    ebgp_peer_count: int,
    ibgp_peer_count: int,
    test_address_families: t.List[str],
    ssh_user: str = "admin",
    ssh_password: str = "",
) -> Step:
    """Replace production BGP peers with a minimal test peer set on the DUT.

    Setup step that wipes the DUT's existing BGP eBGP/iBGP peers and
    installs a small, deterministic set of test peers facing the IXIA
    ingress/egress networks for the requested address families. The
    `BGP-MON` peer group is intentionally preserved so monitoring
    pipelines stay alive. Arista-only — uses the SSH-based BGP config
    flow. Used as a setup step in EBB / scaling tests where production
    peer configs would be too noisy.

    Args:
        device_name: Hostname of the DUT to reconfigure.
        ebgp_remote_as: ASN to use for the synthetic eBGP peers.
        ibgp_local_as: Local ASN used for the iBGP peer block.
        ixia_ebgp_ic_parent_network_v6 / _v4: IPv6 / IPv4 parent
            networks the eBGP peer addresses are derived from.
        ixia_ibgp_ic_parent_network_v6 / _v4: IPv6 / IPv4 parent
            networks the iBGP peer addresses are derived from.
        ebgp_peer_count: Number of eBGP test peers to install per AF.
        ibgp_peer_count: Number of iBGP test peers to install per AF.
        test_address_families: Subset of `["ipv4", "ipv6"]` to
            configure; AFs not listed are skipped.
        ssh_user: SSH username (default `admin`).
        ssh_password: SSH password (default empty — relies on key auth).

    Returns:
        A `Step` with `step_name=StepName.RUN_TASK_STEP` invoking the
        peer-replacement task.
    """
    peer_groups: t.List[t.Dict[str, t.Any]] = []

    if "ipv6" in test_address_families:
        peer_groups.append(
            {
                "peer_group_name": "EB-FA-V6",
                "remote_as": ebgp_remote_as,
                "base_network": ixia_ebgp_ic_parent_network_v6,
                "is_v6": True,
                "peer_count": ebgp_peer_count,
                "description_prefix": "Test eBGP V6 Peer",
            }
        )
        peer_groups.append(
            {
                "peer_group_name": "EB-EB-V6",
                "remote_as": ibgp_local_as,
                "base_network": ixia_ibgp_ic_parent_network_v6,
                "is_v6": True,
                "peer_count": ibgp_peer_count,
                "description_prefix": "Test iBGP V6 Peer",
            }
        )

    if "ipv4" in test_address_families:
        peer_groups.append(
            {
                "peer_group_name": "EB-FA-V4",
                "remote_as": ebgp_remote_as,
                "base_network": ixia_ebgp_ic_parent_network_v4,
                "is_v6": False,
                "peer_count": ebgp_peer_count,
                "description_prefix": "Test eBGP V4 Peer",
            }
        )
        peer_groups.append(
            {
                "peer_group_name": "EB-EB-V4",
                "remote_as": ibgp_local_as,
                "base_network": ixia_ibgp_ic_parent_network_v4,
                "is_v6": False,
                "peer_count": ibgp_peer_count,
                "description_prefix": "Test iBGP V4 Peer",
            }
        )

    return create_run_task_step(
        task_name="replace_bgp_peers",
        params_dict={
            "hostname": device_name,
            "peer_groups": peer_groups,
            "start_offset": 16,
            "ssh_user": ssh_user,
            "ssh_password": ssh_password,
            "reload_bgp": True,
            "preserve_peer_groups": ["BGP-MON"],
        },
        description="Replace BGP peers with minimal test peers",
    )


# =============================================================================
# BGP DC SHARED STEP HELPERS (migrated from routing/dc_routing/bgp_dc/common.py)
# Duration scalars + step list sequences + the do_continuous_sequence utility.
# Stages and the SKIP_BGPD_MAIN_CORE_DUMP_CHECK constant remain in
# bgp_dc/common.py (domain-specific stage/HC composition).
# =============================================================================

# Duration constants - shared across BGP DC test playbooks.
duration_all_prefix_flaps_s = 1000
duration_all_session_flaps_s = 3600
duration_only_rogue_session_prefix_flaps_s = 1000
duration_no_prefix_session_flaps_s = 1000
wait_time_after_disable_churn_s = 30
bgp_restart_count = 25
duration_toggle_device_group_prefixes_s = 3600
duration_activate_deactivate_all_prefixes_s = 600
duration_frequent_best_path_computation_s = 3600
duration_cold_start_variants_s = 3600
local_pref_churn_interval_s = 10


def do_continuous_sequence(
    sequence,
    total_duration=None,
    sequence_duration=None,
    number_of_iterations=None,
):
    """Repeat a sequence of steps continuously for a duration or N iterations."""
    mode1 = total_duration is not None and sequence_duration is not None
    mode2 = number_of_iterations is not None
    assert mode1 ^ mode2, (
        "Provide either (total_duration and sequence_duration) or "
        "(number_of_iterations), but not both."
    )
    if mode1:
        number_of_iterations = total_duration // sequence_duration
    return [step for _ in range(number_of_iterations) for step in sequence]


# One cycle: disable all prefix groups (v4+v6) → wait 120s → enable all → wait 120s.
ACTIVE_DEACTIVE_PREFIX_GROUPS_SINGLE_SEQUENCE = [
    create_toggle_ixia_prefix_session_flap_churn_step(
        churn_mode="activate_deactivate_prefix",
        enable_prefix_flap=False,
        is_all_prefix_groups=True,
        churn_duration_s=wait_time_after_disable_churn_s,
    ),
    create_longevity_step(duration=120),
    create_toggle_ixia_prefix_session_flap_churn_step(
        churn_mode="activate_deactivate_prefix",
        enable_prefix_flap=True,
        is_all_prefix_groups=True,
        churn_duration_s=wait_time_after_disable_churn_s,
    ),
    create_longevity_step(duration=120),
]

# IPv4-only prefix oscillation for cold-start variants.
ACTIVATE_DEACTIVATE_IPV4_PREFIX_GROUPS_SINGLE_SEQUENCE = [
    create_toggle_ixia_prefix_session_flap_churn_step(
        churn_mode="activate_deactivate_prefix",
        enable_prefix_flap=False,
        prefix_flap_tag_names=["PREFIX_FLAP_TRAFFIC_LOSS_EXPECTED"],
        churn_duration_s=wait_time_after_disable_churn_s,
    ),
    create_longevity_step(duration=120),
    create_toggle_ixia_prefix_session_flap_churn_step(
        churn_mode="activate_deactivate_prefix",
        enable_prefix_flap=True,
        prefix_flap_tag_names=["PREFIX_FLAP_TRAFFIC_LOSS_EXPECTED"],
        churn_duration_s=wait_time_after_disable_churn_s,
    ),
    create_longevity_step(duration=120),
]

# IPv6-only session oscillation for cold-start variants.
ACTIVATE_DEACTIVATE_IPV6_SESSION_GROUPS_SINGLE_SEQUENCE = [
    create_toggle_ixia_prefix_session_flap_churn_step(
        churn_mode="session_flap",
        enable_session_flap=False,
        session_flap_tag_names=["SESSION_FLAP_TRAFFIC_LOSS_EXPECTED"],
        churn_duration_s=wait_time_after_disable_churn_s,
    ),
    create_longevity_step(duration=120),
    create_toggle_ixia_prefix_session_flap_churn_step(
        churn_mode="session_flap",
        enable_session_flap=True,
        session_flap_tag_names=["SESSION_FLAP_TRAFFIC_LOSS_EXPECTED"],
        churn_duration_s=wait_time_after_disable_churn_s,
    ),
    create_longevity_step(duration=120),
]

# Toggle rogue device groups on/off every 2 minutes.
DISABLE_ROGUE_DEVICE_GROUPS_EVERY_2_MIN = [
    create_ixia_api_step(
        api_name="toggle_device_groups",
        args_dict={
            "enable": True,
            "device_group_name_regex": "ROGUE|NO_PACKET_LOSS_EXPECTED|ECMP_1|ARP|NDP",
        },
    ),
    create_longevity_step(duration=120),
    create_ixia_api_step(
        api_name="toggle_device_groups",
        args_dict={
            "enable": False,
            "device_group_name_regex": "ROGUE|NO_PACKET_LOSS_EXPECTED|ECMP_1|ARP|NDP",
        },
    ),
    create_longevity_step(duration=120),
]

# Re-enable rogue prefix and session flaps after a test (cleanup).
ROGUE_PREFIX_SESSION_FLAP_STEPS = [
    create_toggle_ixia_prefix_session_flap_churn_step(
        churn_mode="prefix_flap",
        enable_prefix_flap=True,
        prefix_flap_tag_names=["ROGUE_PREFIX_FLAP"],
        churn_duration_s=wait_time_after_disable_churn_s,
    ),
    create_toggle_ixia_prefix_session_flap_churn_step(
        churn_mode="session_flap",
        enable_session_flap=True,
        session_flap_tag_names=["ROGUE_SESSION_FLAP"],
        churn_duration_s=wait_time_after_disable_churn_s,
    ),
]

# Revert local preference to default (100) after best-path-computation tests.
REVERT_LOCAL_PREFERENCE_STEPS = [
    create_set_bgp_prefixes_local_preference_step(
        prefix_pool_regex=".*",
        local_pref_value=100,
        prefix_start_index=0,
        description="Revert local preference to default (100)",
    ),
]

# Pre-composed continuous sequences ready for use as Stage(steps=...).
TOGGLE_ROGUE_DEVICE_GROUP_STEPS_CONTIUOUSLY = do_continuous_sequence(
    sequence=DISABLE_ROGUE_DEVICE_GROUPS_EVERY_2_MIN,
    total_duration=duration_toggle_device_group_prefixes_s,
    sequence_duration=300,
)

CONTINUOUSLY_ACTIVATE_DEACTIVATE_ALL_PREFIXES = do_continuous_sequence(
    sequence=ACTIVE_DEACTIVE_PREFIX_GROUPS_SINGLE_SEQUENCE,
    total_duration=duration_activate_deactivate_all_prefixes_s,
    sequence_duration=300,
)

# Cold-start oscillation: 9 cycles alternating IPv4 prefix-flaps / IPv6 session-flaps.
COLD_START_PREFIX_OSCILLATIONS = [
    step
    for _ in range(9)
    for step in (
        ACTIVATE_DEACTIVATE_IPV4_PREFIX_GROUPS_SINGLE_SEQUENCE
        if _ % 2 == 0
        else ACTIVATE_DEACTIVATE_IPV6_SESSION_GROUPS_SINGLE_SEQUENCE
    )
]


def create_route_convergence_health_check_step(
    network_group_regex: str,
    iterations: int = 5,
    time_threshold: int = 35,
    wait_time_seconds: int = 60,
    expected_route_count: int | None = None,
    observation_timeout_seconds: int = 15,
    observation_poll_interval_seconds: float = 1,
) -> Step:
    """Run the Route Convergence health check N times to measure converge time.

    Builds a `VALIDATION_STEP` that wraps `create_route_convergence_time_check`,
    which repeatedly withdraws then re-advertises the routes belonging to
    the matching IXIA network groups and measures how long the DUT takes
    to install / remove them in the FIB. Fails if any iteration exceeds
    `time_threshold` seconds. IXIA-required.

    Args:
        network_group_regex: Regex matching the IXIA network groups
            whose routes are flapped.
        iterations: Number of DELETE→ADD iterations per check (default 5).
        time_threshold: Per-iteration convergence-time SLO in seconds
            (default 35s).
        wait_time_seconds: Pause between iterations (default 60s) so the
            DUT settles before the next round.

    Returns:
        A `Step` with `step_name=StepName.VALIDATION_STEP` running the
        Route Convergence health check at `MID_TEST` stage.
    """
    from taac.health_checks.healthcheck_definitions import (
        create_route_convergence_time_check,
    )

    return create_validation_step(
        point_in_time_checks=[
            create_route_convergence_time_check(
                network_group_regex=network_group_regex,
                iterations=iterations,
                time_threshold=time_threshold,
                wait_time_seconds=wait_time_seconds,
                expected_route_count=expected_route_count,
                observation_timeout_seconds=observation_timeout_seconds,
                observation_poll_interval_seconds=observation_poll_interval_seconds,
            ),
        ],
        stage=taac_types.ValidationStage.MID_TEST,
        description=f"Route Convergence Check ({iterations} iterations of DELETE→ADD) - threshold: {time_threshold}s",
    )


# =============================================================================
# CONCRETE STEP RUNTIME CLASSES
# =============================================================================
# Phase 7-B23+: Concrete `Step[Input]` ABC subclasses are migrated here from
# their per-file homes in `taac/steps/*_step.py`. They co-locate with the
# factory functions above so test authors and framework maintainers can find
# both the declarative (factory) and runtime (class) sides of a step in one
# file. The ABC base class still lives in `taac/steps/step.py` and is imported
# above as `StepBase`.
# =============================================================================


class DummyStep(StepBase[taac_types.BaseInput]):
    STEP_NAME = taac_types.StepName.DUMMY_STEP

    async def run(
        self,
        input: taac_types.BaseInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        self.logger.info("Executing dummy step")


class LongevityStep(StepBase[taac_types.BaseInput]):
    STEP_NAME = taac_types.StepName.LONGEVITY_STEP

    async def run(
        self,
        input: taac_types.BaseInput,
        params: t.Dict[str, t.Any],
    ):
        duration = params["duration"]
        label = params.get("description", "LONGEVITY_STEP")
        if params.get("collect_port_state"):
            await self._run_with_port_state_collection(duration, label, params)
        else:
            await self._sleep_longevity(duration, label)

    async def _sleep_longevity(self, duration: int, label: str) -> None:
        total_min = duration // 60
        total_sec = duration % 60
        total_str = f"{total_min}m {total_sec}s" if total_min else f"{total_sec}s"
        self.logger.info(f"[Wait] {label} — waiting {total_str}")
        start_time = time.time()
        seconds_passed = 0
        while seconds_passed < duration:
            sleep_time = min(60, duration - seconds_passed)
            await asyncio.sleep(sleep_time)
            seconds_passed = int(time.time() - start_time)
            seconds_remaining = max(0, duration - seconds_passed)
            elapsed_min = seconds_passed // 60
            remaining_min = seconds_remaining // 60
            remaining_sec = seconds_remaining % 60
            self.logger.info(
                f"[Wait] {label} — {elapsed_min}m elapsed, "
                f"{remaining_min}m {remaining_sec}s remaining"
            )
        elapsed = time.time() - start_time
        self.logger.info(f"[Wait] {label} — complete ({elapsed:.1f}s)")

    async def _run_with_port_state_collection(
        self,
        duration: int,
        label: str,
        params: t.Dict[str, t.Any],
    ) -> None:
        """Hold for `duration` while polling every port's operational state.

        Same data source as PORT_STATE_CHECK
        (`driver.async_get_all_interfaces_operational_status()` ->
        `getAllPortInfo()` -> `operState`). Records a per-poll up/down snapshot
        + transitions, everpastes the full JSONL for offline analysis, and — for
        a steady-state hold where no port should ever bounce — fails the step if
        any monitored interface flaps (opt out with `fail_on_flap=False`). This
        surfaces spontaneous link flaps that a plain wait would silently ride
        through.
        """
        poll_interval = max(1, int(params.get("poll_interval", 5)))
        fail_on_flap = params.get("fail_on_flap", True)
        total_min = duration // 60
        self.logger.info(
            f"[PortStateCollector] {label} — holding {total_min}m "
            f"({duration}s), polling all ports every {poll_interval}s"
        )

        start_time = time.time()
        prev: t.Optional[t.Dict[str, bool]] = None
        master: t.List[str] = []
        rows: t.List[t.Dict[str, t.Any]] = []
        flap_counts: t.Dict[str, int] = {}
        ever_down: t.Set[str] = set()
        max_down = 0
        max_down_ts = ""
        poll_errors = 0

        while True:
            elapsed = time.time() - start_time
            if elapsed >= duration:
                break
            ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            try:
                oper = await self.driver.async_get_all_interfaces_operational_status()
            except Exception as e:  # keep polling through transient agent errors
                poll_errors += 1
                self.logger.warning(f"[PortStateCollector] {ts} poll error: {e}")
                await asyncio.sleep(poll_interval)
                continue

            if not master:
                master = sorted(oper.keys())
                rows.append(
                    {
                        "header": True,
                        "device": self.hostname,
                        "interval_s": poll_interval,
                        "n_monitored": len(master),
                        "interfaces": master,
                        "started": ts,
                    }
                )

            cur = {intf: bool(oper.get(intf, False)) for intf in master}
            down = [intf for intf in master if not cur[intf]]
            changed = (
                []
                if prev is None
                else [
                    {"if": intf, "to": ("UP" if cur[intf] else "DOWN")}
                    for intf in master
                    if prev.get(intf) != cur[intf]
                ]
            )
            for c in changed:
                if c["to"] == "DOWN":
                    flap_counts[c["if"]] = flap_counts.get(c["if"], 0) + 1
                    ever_down.add(c["if"])
            if len(down) > max_down:
                max_down = len(down)
                max_down_ts = ts

            rows.append(
                {
                    "ts": ts,
                    "up_count": len(master) - len(down),
                    "down_count": len(down),
                    "down": down,
                    "blob": "".join("1" if cur[intf] else "0" for intf in master),
                    "changed": changed,
                }
            )
            if changed:
                chg = ", ".join(f"{c['if']}->{c['to']}" for c in changed)
                self.logger.info(
                    f"[PortStateCollector] {ts} up={len(master) - len(down)} "
                    f"down={len(down)} | changes: {chg}"
                )
            prev = cur
            await asyncio.sleep(
                min(poll_interval, max(0, duration - (time.time() - start_time)))
            )

        n_polls = sum(1 for r in rows if not r.get("header"))
        total_flaps = sum(flap_counts.values())
        self.logger.info(
            f"[PortStateCollector] {label} — complete: {n_polls} polls over "
            f"{time.time() - start_time:.0f}s, monitored {len(master)} ports, "
            f"{poll_errors} poll errors"
        )
        self.logger.info(
            f"[PortStateCollector] flap summary: {len(ever_down)} interface(s) "
            f"flapped, {total_flaps} total down-transitions, "
            f"max {max_down} down at once (at {max_down_ts or 'n/a'})"
        )
        if flap_counts:
            ranked = sorted(flap_counts.items(), key=lambda kv: (-kv[1], kv[0]))
            self.logger.info(
                "[PortStateCollector] per-interface flap counts (down-transitions): "
                + ", ".join(f"{intf}={cnt}" for intf, cnt in ranked)
            )
        try:
            blob = "\n".join(json.dumps(r, separators=(",", ":")) for r in rows)
            fburl = await async_get_fburl(await async_everpaste_str(blob))
            self.logger.info(f"[PortStateCollector] full JSONL: {fburl}")
        except Exception as e:
            self.logger.warning(f"[PortStateCollector] failed to everpaste JSONL: {e}")

        if fail_on_flap and ever_down:
            self.add_failure(
                f"{len(ever_down)} interface(s) flapped during '{label}' "
                f"({total_flaps} down-transitions): " + ", ".join(sorted(ever_down))
            )
            self.raise_failure_if_exists()


class RunSSHCmdStep(StepBase[taac_types.BaseInput]):
    STEP_NAME = taac_types.StepName.RUN_SSH_COMMAND_STEP

    async def run(
        self,
        input: taac_types.BaseInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        cmd = params["cmd"]
        log_output = params.get("log_output", False)
        output = await self.driver.async_run_cmd_on_shell(cmd)
        if log_output and output:
            self.logger.info(f"Command output:\n{output}")


class DrainUndrainStep(StepBase[taac_types.DrainUndrainInput]):
    STEP_NAME = taac_types.StepName.DRAIN_UNDRAIN_STEP
    LOCAL_DRAINER_READBACK_ATTEMPTS = 3
    LOCAL_DRAINER_READBACK_INTERVAL_SECONDS = 5
    LOCAL_DRAINER_READBACK_TIMEOUT_SECONDS = 30.0

    async def _read_local_drainer_interface_states(
        self,
        fboss_driver: t.Any,
        names: t.Sequence[str],
        expected_drained: bool,
    ) -> t.Tuple[t.Dict[str, object], BaseException | None]:
        try:
            all_ports = await fboss_driver.async_get_all_port_info()
        except Exception as error:
            observed = f"not read ({type(error).__name__}: {error})"
            return dict.fromkeys(names, observed), error

        ports_by_name = {
            port.name: port
            for port in all_ports.values()
            if getattr(port, "name", None)
        }
        mismatches = {}
        for name in names:
            port = ports_by_name.get(name)
            observed: object = "not present in Agent port map"
            if port is not None:
                observed = port.isDrained
            if observed is None or observed != expected_drained:
                mismatches[name] = observed
        return mismatches, None

    async def _wait_for_local_drainer_interface_state(
        self,
        fboss_driver: t.Any,
        interface_names: t.Sequence[str],
        expected_drained: bool,
    ) -> None:
        pending = set(interface_names)
        mismatched_interfaces: t.Dict[str, object] = dict.fromkeys(
            interface_names, "not read"
        )
        last_exception: BaseException | None = None

        async def poll() -> None:
            nonlocal last_exception, mismatched_interfaces
            for attempt in range(1, self.LOCAL_DRAINER_READBACK_ATTEMPTS + 1):
                names = sorted(pending)
                (
                    mismatched_interfaces,
                    read_error,
                ) = await self._read_local_drainer_interface_states(
                    fboss_driver, names, expected_drained
                )
                if read_error is not None:
                    last_exception = read_error
                    self.logger.warning(
                        "LOCAL_DRAINER readback incomplete for %s (attempt %s/%s)",
                        names,
                        attempt,
                        self.LOCAL_DRAINER_READBACK_ATTEMPTS,
                    )
                pending.clear()
                pending.update(mismatched_interfaces)
                if not pending:
                    return
                if attempt < self.LOCAL_DRAINER_READBACK_ATTEMPTS:
                    await asyncio.sleep(self.LOCAL_DRAINER_READBACK_INTERVAL_SECONDS)

        try:
            await asyncio.wait_for(
                poll(), timeout=self.LOCAL_DRAINER_READBACK_TIMEOUT_SECONDS
            )
        except asyncio.TimeoutError as error:
            last_exception = error

        if not pending:
            return

        expected = "drained" if expected_drained else "undrained"
        error = RuntimeError(
            f"LOCAL_DRAINER interface readback did not reach "
            f"{expected}: {mismatched_interfaces}"
        )
        if last_exception is not None:
            raise error from last_exception
        raise error

    async def run(
        self,
        input: taac_types.DrainUndrainInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        interfaces = params.get("interfaces", [])
        if interfaces:
            interfaces = [
                try_json_to_thrift(interface, taac_types.TestInterface)
                for interface in try_json_loads(interfaces)
            ]
        if input.drain_handler == taac_types.DrainHandler.LOCAL_DRAINER:
            # A local-drainer target need not be part of the testbed topology.
            # Preserve raw names so unrelated DUT uplinks remain valid targets.
            interface_names = [
                interface if isinstance(interface, str) else interface.interface_name
                for interface in interfaces
            ]
            if interface_names:
                # Use one bulk request so all link policies are applied before
                # the local drainer restarts BGP. Singular calls would trigger
                # one BGP restart per interface.
                fboss_driver = t.cast(t.Any, self.driver)
                hard_interface_operation = params.get("hard_drain_interfaces", False)
                hard_interface_drain = input.drain and hard_interface_operation
                if hard_interface_drain:
                    await fboss_driver.async_drain_interfaces(interface_names)
                elif input.drain:
                    await fboss_driver.async_softdrain_interfaces(interface_names)
                else:
                    await fboss_driver.async_undrain_interfaces(interface_names)
                # FBOSS hard drain is a routing-policy operation and does not
                # populate Agent PortInfo.isDrained (local_drainer explicitly
                # reports per-interface state as UNKNOWN).  That field is an
                # authoritative readback only for soft drain and undrain. The
                # OSS drain is BGP policy alone too, and the driver reads the
                # live config back itself.
                if not hard_interface_operation and not oss_config_patcher_enabled():
                    await self._wait_for_local_drainer_interface_state(
                        fboss_driver,
                        interface_names,
                        input.drain,
                    )
            elif input.drain:
                await self.driver.async_onbox_drain_device()
            else:
                await self.driver.async_onbox_undrain_device()
        elif input.drain_handler == taac_types.DrainHandler.NDS:
            # NDS requires topology-backed interfaces. Resolve and validate raw
            # names before constructing the external drainer request.
            interface_names = [
                (
                    self.device.get_interface_by_name(interface).interface_name
                    if isinstance(interface, str)
                    else interface.interface_name
                )
                for interface in interfaces
            ]
            await async_nds_drain(
                self.device.name,
                force_undrain=not input.drain,
                interfaces=interface_names,
            )
        else:
            raise


class ServiceConvergenceStep(StepBase[taac_types.ServiceConvergenceInput]):
    STEP_NAME = taac_types.StepName.SERVICE_CONVERGENCE_STEP

    async def _async_wait_for_systemd_active(
        self,
        driver: FbossSwitch,
        service: FbossSystemctlServiceName,
        timeout: int,
    ) -> None:
        deadline = time.monotonic() + timeout
        while True:
            status = await driver.async_get_service_status(service)
            if status == SystemctlServiceStatus.ACTIVE:
                return
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"{service.value} did not reach systemd ACTIVE within "
                    f"{timeout} seconds (last status: {status.name})"
                )
            await asyncio.sleep(2)

    async def _async_wait_for_bgp_established(
        self,
        start_time: float,
        timeout: int,
        check_params: t.Dict[str, t.Any],
        settle_until: float = 0.0,
    ) -> None:
        """Poll BgpSessionEstablishedHealthCheck until it passes or the timeout ends."""
        # After a restart, sessions stay Established until their hold timers expire.
        if settle_until > time.time():
            await asyncio.sleep(settle_until - time.time())
        check = BgpSessionEstablishedHealthCheck(self.logger)
        check.driver = self.driver
        params = {**check_params, "verbose": False}
        deadline = start_time + timeout
        while True:
            # Thrift is not up just after a restart, so retry on read errors.
            try:
                result = await check._run(
                    self.device, hc_types.BaseHealthCheckIn(), params
                )
                if result.status == hc_types.HealthCheckStatus.PASS:
                    return
                last = result.message or ""
            except Exception as e:
                self.logger.warning(f"BGP session read failed, will retry: {e!r}")
                last = f"last error: {e!r}"
            if time.time() >= deadline:
                raise Exception(
                    f"BGP sessions did not all establish within {timeout} seconds "
                    f"({last[:500]})"
                )
            await asyncio.sleep(5)

    async def run(
        self,
        input: taac_types.ServiceConvergenceInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        run_start = time.time()
        if any(
            agent in [taac_types.Service.AGENT, taac_types.Service.FBOSS_SW_AGENT]
            for agent in input.services
        ):
            timeout = (
                input.service_convergence_timeout.get(taac_types.Service.AGENT)
                or input.service_convergence_timeout.get(
                    taac_types.Service.FBOSS_SW_AGENT
                )
                or input.timeout
            )
            start_time = time.time()
            await self.driver.async_wait_for_agent_configured(timeout)
            end_time = time.time()
            self.logger.info(
                f"Agent reached configured state in {end_time - start_time} seconds"
            )
        if taac_types.Service.OPENR in input.services and self.is_fboss:
            fboss_driver = t.cast(FbossSwitch, self.driver)
            timeout = (
                input.service_convergence_timeout.get(taac_types.Service.OPENR)
                or input.timeout
            )
            start_time = time.time()
            if TAAC_OSS:
                # OpenR initialization events need the Meta-internal OpenR client.
                await self._async_wait_for_systemd_active(
                    fboss_driver, FbossSystemctlServiceName.OPENR, timeout
                )
                openr_state = "systemd active"
            else:
                await fboss_driver.async_wait_for_openr_initialized()
                await self._async_wait_for_systemd_active(
                    fboss_driver, FbossSystemctlServiceName.OPENR, timeout
                )
                openr_state = "initialized and systemd active"
            end_time = time.time()
            self.logger.info(
                f"OpenR reached {openr_state} state in {end_time - start_time} seconds"
            )
        if taac_types.Service.BGP in input.services:
            if self.ixia and "rsw" in self.hostname:
                self.ixia.restart_bgp_peers([self.hostname.upper()])
            timeout = (
                input.service_convergence_timeout.get(taac_types.Service.BGP)
                or input.timeout
            )
            start_time = time.time()
            await self.driver.async_wait_for_bgp_convergence(timeout)
            if params.get("wait_for_bgp_established"):
                # initializationConverged() is already true when bgpd stays up.
                await self._async_wait_for_bgp_established(
                    start_time,
                    timeout,
                    params.get("bgp_session_check_params") or {},
                    run_start + params.get("bgp_established_settle_s", 0),
                )
            end_time = time.time()
            self.logger.info(f"Bgpd converged in {end_time - start_time} seconds")
        if taac_types.Service.QSFP_SERVICE in input.services and self.is_fboss:
            timeout = (
                input.service_convergence_timeout.get(taac_types.Service.QSFP_SERVICE)
                or input.timeout
            )
            start_time = time.time()
            # pyre-ignore
            await self.driver.async_wait_for_qsfp_service_state_active(timeout)
            await self._async_wait_for_systemd_active(
                t.cast(FbossSwitch, self.driver),
                FbossSystemctlServiceName.QSFP,
                timeout,
            )
            end_time = time.time()
            self.logger.info(
                f"qsfp_service reached active state in {end_time - start_time} seconds"
            )
        if taac_types.Service.FSDB in input.services and self.is_fboss:
            timeout = (
                input.service_convergence_timeout.get(taac_types.Service.FSDB)
                or input.timeout
            )
            start_time = time.time()
            # pyre-ignore
            await self.driver.async_wait_for_fsdb_state_active(timeout)
            await self._async_wait_for_systemd_active(
                t.cast(FbossSwitch, self.driver),
                FbossSystemctlServiceName.FSDB,
                timeout,
            )
            end_time = time.time()
            self.logger.info(
                f"fsdb reached active state in {end_time - start_time} seconds"
            )

# Services whose start consumes the agent's cold-boot flag. qsfp_service owns a
# separate `cold_boot_once_qsfp_service` and is deliberately absent.
_COLD_BOOT_FLAG_SERVICES: t.FrozenSet[taac_types.Service] = frozenset(
    {
        taac_types.Service.AGENT,
        taac_types.Service.FBOSS_SW_AGENT,
        taac_types.Service.FBOSS_HW_AGENT_0,
        taac_types.Service.FBOSS_HW_AGENT_1,
    }
)


class ServiceInterruptionStep(StepBase[taac_types.ServiceInterruptionInput]):
    STEP_NAME = taac_types.StepName.SERVICE_INTERRUPTION_STEP

    def service_factory(self, service: taac_types.Service) -> DriverService:
        service_value = taac_types.SERVICE_NAME_MAP[service]
        arista_service_names = {
            member.value: member.name for member in AristaCriticalAgents
        }
        other_systemctl_service_names = {
            member.value: member.name for member in OtherSystemctlServiceName
        }
        fboss_systemctl_service_names = {
            member.value: member.name for member in FbossSystemctlServiceName
        }
        if service_value in fboss_systemctl_service_names:
            return FbossSystemctlServiceName[
                fboss_systemctl_service_names[service_value]
            ]
        elif service_value in other_systemctl_service_names:
            return OtherSystemctlServiceName[
                other_systemctl_service_names[service_value]
            ]
        elif service_value in arista_service_names:
            return AristaCriticalAgents[arista_service_names[service_value]]
        raise

    async def run(
        self,
        input: taac_types.ServiceInterruptionInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        service = self.service_factory(input.name)
        agents = list(input.agents) if input.agents is not None else None
        combined_services = (
            list(input.services) if input.services is not None else None
        )
        if combined_services:
            # Combined single-transaction interruption: SYSTEMCTL_RESTART
            # only (no per-service cold-boot flags).
            if input.create_cold_boot_file:
                raise ValueError(
                    "combined services interruption does not support "
                    "create_cold_boot_file"
                )
            if agents is not None:
                raise ValueError(
                    "combined services interruption does not support "
                    "per-agent service control"
                )
            if (
                input.trigger
                != taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART
            ):
                raise ValueError(
                    "combined services interruption supports only "
                    "SYSTEMCTL_RESTART in the prototype"
                )
            driver_services = [
                self.service_factory(service) for service in combined_services
            ]
            await self.driver.async_restart_services(driver_services)
            return

        if self.is_fboss and oss_agent_restart_paths_enabled():
            # Only the agent reads its cold-boot flags, so interrupting
            # qsfp_service or fsdb has no business touching them. Clear before
            # starting the agent so it is only ever as cold as this step asked
            # for -- the sw agent never deletes its flag once honoured.
            if input.name in _COLD_BOOT_FLAG_SERVICES:
                await self.driver.async_remove_cold_boot_file()
                if input.create_cold_boot_file:
                    await self.driver.async_create_cold_boot_file(service)
        elif self.is_fboss and input.create_cold_boot_file:
            await self.driver.async_run_cmd_on_shell(
                f"touch {FBOSS_COLD_BOOT_ONCE_FILE}"
            )
        match input.trigger:
            case taac_types.ServiceInterruptionTrigger.SYSTEMCTL_STOP:
                if params.get("intentional_stop", False):
                    if agents is not None:
                        raise ValueError(
                            "intentional_stop does not support per-agent service control"
                        )
                    if not self.is_fboss or not isinstance(self.driver, FbossSwitch):
                        raise ValueError(
                            "intentional_stop is supported only by the FBOSS driver"
                        )
                    await self.driver.async_stop_service(
                        service,
                        accept_failed_if_process_absent=True,
                    )
                else:
                    await self.driver.async_stop_service(service, agents)
            case taac_types.ServiceInterruptionTrigger.SYSTEMCTL_START:
                await self.driver.async_start_service(service, agents)
            case taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART:
                await self.driver.async_restart_service(service, agents)
            case taac_types.ServiceInterruptionTrigger.CRASH:
                await self.driver.async_crash_service(service, agents)


class InvokeIxiaApiStep(StepBase[taac_types.BaseInput]):
    STEP_NAME = taac_types.StepName.INVOKE_IXIA_API_STEP

    async def run(
        self,
        input: taac_types.BaseInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        ixia = none_throws(self.ixia)
        api_name = params["api_name"]
        api_func = getattr(ixia, api_name)
        if not api_func:
            raise ValueError(f"Invalid ixia API name: {api_name}")
        args = json.loads(params.get("args_json", "{}"))
        assert isinstance(args, dict), (
            f"Invalid args_json: {args}: {type(args)}. Args must be a dict"
        )
        api_func(**args)


class RunTaskStep(StepBase[taac_types.RunTaskInput]):
    STEP_NAME = taac_types.StepName.RUN_TASK_STEP

    async def run(
        self,
        input: taac_types.RunTaskInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        task = input.task
        dict_params = self.parameter_evaluator.evaluate(task.params)
        if input.blocking:
            await run_task(
                task,
                dict_params,
                self.ixia,
                self.logger,
                self.shared_data,
            )
        else:
            run_in_thread(
                run_task,
                task,
                dict_params,
                self.ixia,
                self.logger,
                self.shared_data,
            )


_PERCENT_ECMP_MEMBERS_VALID_BGP = 0.25
_ECMP_GROUP_USAGE_FOR_MEMBER_STRESS = 1300


class EcmpMemberStaticRouteStep(StepBase[taac_types.BaseInput]):
    STEP_NAME = taac_types.StepName.ECMP_MEMBER_STATIC_ROUTE

    async def run(
        self,
        input: taac_types.BaseInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        static_route_patcher_name = "ecmp_nh_stressor_patcher"
        dut_driver_class = self.driver
        delete_patcher_and_exit_step = params.get("delete_patcher_and_exit_step", False)
        await dut_driver_class.async_coop_unregister_patchers(static_route_patcher_name)
        if delete_patcher_and_exit_step:
            return

        nh_common_last_hextet = "a000"
        max_ecmp_group = params["max_ecmp_group"]
        max_ecmp_members = params["max_ecmp_members"]
        nh_prefix_1 = params["nh_prefix_1"]
        lb_prefix_agg = params["lb_prefix_agg"]
        device_group_count = params["device_group_count"]
        sleep_time_route_add_s = params.get("sleep_time_route_add_s", 60)
        dut_driver_class = self.driver

        current_ecmp_member = (
            await dut_driver_class.async_verify_ecmp_nexthop_group_member_count()
        )
        self.driver.logger.info(
            f"Intended ECMP member with current + static routes: {max_ecmp_members}"
        )
        self.driver.logger.info(f"Current ECMP member: {current_ecmp_member}")
        current_ecmp_group = len(
            await dut_driver_class.async_get_ecmp_groups_snapshot()
        )
        self.driver.logger.info(f"Current ECMP group: {current_ecmp_group}")
        static_based_ecmp_group = max_ecmp_group - current_ecmp_group
        self.driver.logger.info(
            f"Applying static route to additionally add {static_based_ecmp_group=} groups"
        )
        static_based_ecmp_member = max_ecmp_members - current_ecmp_member
        self.driver.logger.info(
            f"Applying static route to additionally add {static_based_ecmp_member=} members"
        )

        network_1 = ipaddress.IPv6Network(nh_prefix_1, strict=False)
        base_increment = int(nh_common_last_hextet, 16)
        nh_list = [
            str(network_1.network_address + base_increment + i)
            for i in range(device_group_count)
        ]
        lb_network = ipaddress.IPv6Network(lb_prefix_agg, strict=False)
        lb_prefix_len = 128
        lb_subnets_iterator = lb_network.subnets(new_prefix=lb_prefix_len)
        lb_subnets = list(
            itertools.islice(lb_subnets_iterator, static_based_ecmp_group)
        )
        lb_prefix_list = [
            f"{subnet.network_address}/{lb_prefix_len}" for subnet in lb_subnets
        ]
        ecmp_combinations_list = generate_prefix_nh_list_map(
            nh_list, static_based_ecmp_member, static_based_ecmp_group
        )
        prefix_to_nexthops = {
            prefix: list(combination)
            for prefix, combination in zip(lb_prefix_list, ecmp_combinations_list)
        }
        self.driver.logger.info(
            f"Number of unique ecmp combinations: {len(ecmp_combinations_list)}"
        )
        expected_ecmp_member_count = sum(
            len(nh_set) for nh_set in ecmp_combinations_list
        )
        self.driver.logger.info(f"Total ECMP members: {expected_ecmp_member_count}")

        await dut_driver_class.async_add_static_route_patcher(
            prefix_to_nexthops,
            static_route_patcher_name,
            is_patcher_name_uuid_needed=False,
        )
        self.driver.logger.info(
            f"Sleeping {sleep_time_route_add_s}s after addition of new static route patcher"
        )
        await asyncio.sleep(sleep_time_route_add_s)
        self.driver.logger.info(
            f"Current member count: {await dut_driver_class.async_verify_ecmp_nexthop_group_member_count()} "
            f"Current Group  count: {len(await dut_driver_class.async_get_ecmp_groups_snapshot())}"
        )


_SLEEP_TIME_AFTER_STABLIZING_S = 120


class MassBgpPeerToggle(StepBase[taac_types.BaseInput]):
    STEP_NAME = taac_types.StepName.MASS_BGP_PEER_TOGGLE

    async def run(
        self,
        input: taac_types.BaseInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        ixia = none_throws(self.ixia)
        device_group_name_regex = params["device_group_name_regex"]
        toggle_time_interval_s = int(params["toggle_time_interval_s"])
        total_step_time_hours = int(params["total_step_time_hours"])
        is_enable = False
        start_time = time.time()
        while True:
            ixia.toggle_device_groups(
                enable=is_enable, device_group_name_regex=device_group_name_regex
            )
            mode_str = "enable" if is_enable else "disable"
            ixia.logger.info(
                f"Waiting {toggle_time_interval_s}s before flipping rogue device groups to {mode_str}"
            )
            await asyncio.sleep(toggle_time_interval_s)
            is_enable = not is_enable
            elapsed_time = time.time() - start_time
            if elapsed_time >= total_step_time_hours * 3600:
                break
        ixia.toggle_device_groups(
            enable=True, device_group_name_regex=device_group_name_regex
        )
        ixia.logger.info(
            f"Waiting for the {_SLEEP_TIME_AFTER_STABLIZING_S}s after enabling device groups"
        )
        await asyncio.sleep(_SLEEP_TIME_AFTER_STABLIZING_S)


class ModulePowerToggleStep(StepBase[taac_types.BaseInput]):
    STEP_NAME = taac_types.StepName.MODULE_POWER_TOGGLE_STEP

    async def run(
        self,
        input: taac_types.BaseInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        modules = params["modules"]
        enable = params["enable"]
        sequential = params.get("sequential", False)
        delay = params.get("delay", 5)
        try:
            await self.async_toggle_modules(modules, enable, sequential)
        except Exception as e:
            self.logger.error(f"Failed to toggle modules: {e}")
            raise e
        if delay:
            self.logger.info(f"Sleeping for {delay} seconds...")
            await asyncio.sleep(delay)

    async def async_toggle_modules(
        self,
        modules: t.List[str],
        enable: bool,
        sequential: bool,
    ) -> None:
        # Lazy import to keep step_definitions.py BUCK target light.
        from taac.internal.driver.arista_switch import (
            AristaSwitch,
        )
        from taac.internal.driver.cisco_switch import CiscoSwitch

        if isinstance(self.driver, (AristaSwitch, CiscoSwitch)):
            driver = self.driver
        else:
            raise NotImplementedError(
                "Module power toggle only supported for Arista and Cisco switches"
            )

        coroutines = []
        for module in modules:
            if enable:
                coroutines.append(driver.enable_location(module))
            else:
                coroutines.append(driver.disable_location(module))

        if sequential:
            for coro in coroutines:
                await coro
        else:
            await asyncio.gather(*coroutines)

        action = "enabled" if enable else "disabled"
        self.logger.info(f"Successfully {action} modules: {modules}")


class VerifyFileModificationTimeStep(StepBase[taac_types.BaseInput]):
    STEP_NAME = taac_types.StepName.VERIFY_FILE_MODIFICATION_TIME_STEP
    OPERATING_SYSTEMS = ["EOS"]

    async def run(
        self, input: taac_types.BaseInput, params: t.Dict[str, t.Any]
    ) -> None:
        file_path = params["file_path"]
        expected_last_mod_time = params["expected_last_mod_time"]

        result = await verify_file_modification_time(
            driver=self.driver,
            file_path=file_path,
            expected_last_mod_time=expected_last_mod_time,
            logger=self.logger,
        )

        if not result.success:
            self.add_failure(result.message)

        self.raise_failure_if_exists()


class VerifyPortSpeedStep(StepBase[taac_types.BaseInput]):
    STEP_NAME = taac_types.StepName.VERIFY_PORT_SPEED

    async def run(
        self,
        input: taac_types.BaseInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        ports = params["ports"]
        speed_to_verify = params["speed_to_verify"]
        self.logger.info(
            f"Verifying that ports {ports} are running at {speed_to_verify}Gbps"
        )
        port_to_speed = await self.driver.async_get_interfaces_speed_in_Gbps(ports)
        for port, speed_in_gbps in port_to_speed.items():
            if speed_in_gbps != speed_to_verify:
                self.add_failure(
                    f"Speed verification failed for port {self.hostname}:{port}. Expected speed: {speed_to_verify}Gbps, Actual speed: {speed_in_gbps}Gbps"
                )
        self.raise_failure_if_exists()
        self.logger.info(
            f"Successfully verified that ports {ports} are operating at {speed_to_verify}Gbps"
        )


class VerifyPortOperationalStateStep(StepBase[taac_types.BaseInput]):
    """Verify the operational state (UP/DOWN) of network interfaces."""

    STEP_NAME = taac_types.StepName.VERIFY_PORT_OPERATIONAL_STATE

    async def run(
        self,
        input: taac_types.BaseInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        interfaces: t.List[str] = params["interfaces"]
        # pyrefly: ignore [bad-assignment]
        operational_state: bool = params.get("operational_state")
        operational_state_map: t.Dict[str, bool] = params.get(
            "operational_state_map", {}
        )
        allow_removed: bool = params.get("allow_removed", False)
        if allow_removed and (operational_state or any(operational_state_map.values())):
            raise ValueError("allow_removed is only valid when expecting ports down")
        await self.async_check_interfaces_operational_state(
            interfaces, operational_state, operational_state_map, allow_removed
        )
        self.logger.info("All interfaces are in the desired operational state")

    @async_retryable(retries=30, sleep_time=6, exceptions=(Exception,))
    async def async_check_interfaces_operational_state(
        self,
        interfaces: t.List[str],
        operational_state: t.Optional[bool],
        operational_state_map: t.Optional[t.Dict[str, bool]],
        allow_removed: bool = False,
    ) -> None:
        operational_state_map = operational_state_map or {}
        if allow_removed:
            # The driver raises on an interface the agent does not have, so
            # the removed ones (counted as down) are left out of the query.
            # pyre-fixme[16]: FBOSS-only driver method.
            existing = await self.driver.async_get_all_interfaces_info()
            removed = [interface for interface in interfaces if interface not in existing]
            if removed:
                self.logger.info(
                    f"Interfaces not in the agent config, counted as down: {removed}"
                )
            interfaces = [interface for interface in interfaces if interface in existing]
            if not interfaces:
                return
        actual_interface_state_map = await self.driver.async_get_interfaces_status(
            interfaces
        )
        missing_interfaces = [
            interface
            for interface in interfaces
            if interface not in actual_interface_state_map
        ]
        if missing_interfaces:
            raise TestCaseFailure(
                f"Failed to fetch operational state for interfaces not found: {missing_interfaces}"
            )
        mismatched_interface_state_map = {
            interface: actual_state
            for interface, actual_state in actual_interface_state_map.items()
            if actual_state
            != (operational_state_map.get(interface) or none_throws(operational_state))
        }
        if mismatched_interface_state_map:
            err_msg = f"Operational state mismatch for interfaces: {mismatched_interface_state_map}"
            self.logger.debug(err_msg)
            raise TestCaseFailure(err_msg)


class RegisterPatcherStep(StepBase[taac_types.RegisterPatcherInput]):
    STEP_NAME = taac_types.StepName.REGISTER_PATCHER_STEP
    OPERATING_SYSTEMS = ["FBOSS"]

    def __init__(self, *args, **kwargs) -> None:
        super(RegisterPatcherStep, self).__init__(*args, **kwargs)
        self.registered_patcher_name: t.Optional[str] = None

    async def run(
        self,
        input: taac_types.RegisterPatcherInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        if input.register_patcher:
            # pyre-fixme[16]
            await self.driver.async_register_python_patcher(
                input.config_name,
                patcher_name=input.name,
                py_func_name=input.py_func_name,
                patcher_args=dict(input.kwargs) if input.kwargs else {},
                patcher_desc=input.description,
            )
            self.registered_patcher_name = input.name
        else:
            # pyre-fixme[16]
            await self.driver.async_unregister_python_patcher(
                config_name=input.config_name,
                patcher_name=input.name,
            )
        await self._install_oss_configs()

    async def _install_oss_configs(self) -> None:
        """COOP renders a config on register and unregister, and a later step
        restarts the daemon onto it. The OSS patcher stages configs on the
        devserver, so install them now; activation is left to that step."""
        if oss_config_patcher_enabled():
            # pyre-fixme[16]
            await self.driver.async_apply_patchers(restart_services=False)

    async def cleanUp(
        self, input: taac_types.RegisterPatcherInput, params: t.Dict[str, t.Any]
    ) -> None:
        if not self.registered_patcher_name:
            return
        if oss_config_patcher_enabled():
            # The coop_utils helper is Meta-internal.
            # pyre-fixme[16]
            await self.driver.async_unregister_python_patcher(
                config_name=input.config_name,
                patcher_name=self.registered_patcher_name,
            )
            await self._install_oss_configs()
            return
        await async_unregister_patcher(
            self.hostname,
            input.config_name,
            self.registered_patcher_name,
        )


class AllocateCgroupSliceMemory(StepBase[taac_types.BaseInput]):
    STEP_NAME = taac_types.StepName.ALLOCATE_CGROUP_SLICE_MEMORY_STEP

    async def run(
        self,
        input: taac_types.BaseInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        executable_path = params.get("executable_path", "/opt/memory_pressure")
        slice_name = params["slice_name"]
        keep_alive = params.get("keep_alive", False)
        initial_memory_allocation = params.get("initial_memory_allocation")
        ods_query_duration = params.get("ods_query_duration", 300)
        duration = params.get("duration", 300)
        minimum_memory_allocation = params.get("minimum_memory_allocation", 0)
        oom_score_adj = params.get("oom_score_adj", 0)

        # pyre-ignore
        if not await self.driver.async_check_if_file_exists(executable_path):
            raise Exception(
                f"Memory pressure script does not exist at {executable_path} on {self.hostname}"
            )

        end_time = int(time.time())
        start_time = end_time - ods_query_duration
        get_memory_current = (
            async_get_memory_current_pct_summed
            if params.get("sum_memory_leaves")
            else async_get_memory_current_pct
        )
        p90_memory_current = await get_memory_current(
            self.hostname,
            slice_name,
            start_time,
            end_time,
        )

        if params.get("total_memory_pct_decimal") is not None:
            total_memory_pct = float(params["total_memory_pct_decimal"])
            memory_total = await self.driver.async_get_memory_total()  # pyre-ignore
            target_memory = total_memory_pct * memory_total
            self.driver.logger.info(
                f"Using total memory logic: total_memory_pct={total_memory_pct}, "
                f"memory_total={memory_total / (1024**3):.2f}GB, target_memory={target_memory / (1024**3):.2f}GB, "
                f"p90_memory_current={p90_memory_current / (1024**3):.2f}GB"
            )
            memory_to_allocate = max(
                int((target_memory - p90_memory_current) / 1024**2),
                minimum_memory_allocation,
            )
            self.driver.logger.info(
                f"Total memory logic result: memory_to_allocate={memory_to_allocate / (1024):.2f}GB"
            )
        elif params.get("workload_slice_based_total_memory_decimal") is not None:
            workload_slice_based_total_memory_decimal = float(
                params["workload_slice_based_total_memory_decimal"]
            )
            workload_max_mem = (
                await self.driver.async_get_workload_slice_max_allocated_memory()
            )
            target_memory = (
                workload_max_mem / 0.75
            ) * workload_slice_based_total_memory_decimal
            self.driver.logger.info(
                f"Using workload slice logic: workload_slice_based_total_memory_decimal={workload_slice_based_total_memory_decimal}, "
                f"workload_max_mem={workload_max_mem / (1024**3):.2f}GB, target_memory={target_memory / (1024**3):.2f}GB, "
                f"p90_memory_current={p90_memory_current / (1024**3):.2f}GB"
            )
            memory_to_allocate = max(
                int((target_memory - p90_memory_current) / 1024**2),
                minimum_memory_allocation,
            )
            self.driver.logger.info(
                f"Workload slice logic result: memory_to_allocate={memory_to_allocate / (1024):.2f}GB"
            )
        else:
            raise ValueError(
                "Either 'total_memory_pct_decimal' or 'workload_slice_based_total_memory_decimal' must be provided"
            )
        if memory_to_allocate <= 0:
            self.driver.logger.info(
                f"No memory allocation needed, calculated value: {memory_to_allocate}"
            )
            return
        allocate_memory_cmds = [
            shlex.quote(executable_path),
            "-c",
            f"{slice_name}.slice",
            "-m",
            memory_to_allocate,
            "-t",
            duration,
        ]
        if keep_alive:
            allocate_memory_cmds.append("-k")
        if initial_memory_allocation:
            allocate_memory_cmds.extend(["-i", initial_memory_allocation])
        if oom_score_adj:
            allocate_memory_cmds.extend(["-s", oom_score_adj])
        allocate_memory_cmds = [str(cmd) for cmd in allocate_memory_cmds]
        run_in_thread(
            self.driver.async_run_cmd_on_shell, cmd=" ".join(allocate_memory_cmds)
        )


class ChronosNode(StepBase[taac_types.BaseInput]):
    STEP_NAME = taac_types.StepName.TOGGLE_IXIA_PREFIX_SESSION_FLAP

    def get_bgp_peer_regex(self, tag_names: t.List[str]) -> str:
        ixia = none_throws(self.ixia)
        bgp_peer_name = []
        device_group_objs = self.get_device_group_obj_from_tags(tag_names=tag_names)
        for device_group in device_group_objs:
            for ethernet in device_group.Ethernet.find():
                for ipv6 in ethernet.Ipv6.find():
                    bgp_peer = ipv6.BgpIpv6Peer.find()
                    if not bgp_peer:
                        continue
                    bgp_peer_name.append(bgp_peer.Name)
                for ipv4 in ethernet.Ipv4.find():
                    bgp_peer = ipv4.BgpIpv4Peer.find()
                    if not bgp_peer:
                        continue
                    bgp_peer_name.append(bgp_peer.Name)
        ixia.logger.info(f"BGP peer names under purview: {bgp_peer_name}")
        return "|".join(bgp_peer_name)

    def _collect_all_device_groups(self, device_group, all_dgs):
        all_dgs.append(device_group)
        for child_dg in device_group.DeviceGroup.find():
            self._collect_all_device_groups(child_dg, all_dgs)

    def get_device_group_obj_from_tags(self, tag_names: t.List[str]):
        ignored_golden_tag_names = ["NO_V6_PACKET_LOSS_EXPECTED"]
        ixia = none_throws(self.ixia)
        topologies = ixia.ixnetwork.Topology.find()
        device_group_objs = []
        for topology in topologies:
            all_dgs = []
            for device_group in topology.DeviceGroup.find():
                self._collect_all_device_groups(device_group, all_dgs)
            if not tag_names:
                ixia.logger.info(
                    f"No tag names provided. Flapping all device groups except with tag_name {ignored_golden_tag_names}"
                )
                for device_group in all_dgs:
                    ignored = False
                    for ignored_golden_tag_name in ignored_golden_tag_names:
                        if ignored_golden_tag_name in device_group.Name:
                            ixia.logger.info(
                                f"Ignoring device group {device_group.Name} with tag {ignored_golden_tag_name}"
                            )
                            ignored = True
                            break
                    if not ignored:
                        device_group_objs.append(device_group)
            else:
                for tag_name in tag_names:
                    for device_group in all_dgs:
                        if tag_name in device_group.Name:
                            ixia.logger.info(
                                f"For tag {tag_name} found {device_group.Name}"
                            )
                            device_group_objs.append(device_group)
        return device_group_objs

    def _collect_network_groups_from_dg(self, device_group, network_groups):
        for network_group in device_group.NetworkGroup.find():
            network_groups.append(network_group)
        for child_dg in device_group.DeviceGroup.find():
            self._collect_network_groups_from_dg(child_dg, network_groups)

    def get_network_group_name_regex(self, tag_names: t.List[str]):
        network_group_names = []
        ixia = none_throws(self.ixia)
        device_group_objs = self.get_device_group_obj_from_tags(tag_names=tag_names)
        for device_group_obj in device_group_objs:
            network_groups = []
            self._collect_network_groups_from_dg(device_group_obj, network_groups)
            for network_group in network_groups:
                network_group_names.append(network_group.Name)
        ixia.logger.info(f"Network group names: {network_group_names}")
        return "|".join(network_group_names)

    def _resolve_prefix_regex(
        self,
        prefix_flap_tag_names: t.Optional[t.List[str]],
        is_all_prefix_groups: bool,
    ) -> str:
        regex = ""
        if prefix_flap_tag_names:
            regex += self.get_network_group_name_regex(tag_names=prefix_flap_tag_names)
        elif is_all_prefix_groups:
            regex = self.get_network_group_name_regex(tag_names=[])
        if not regex:
            raise ValueError(
                "No network groups found for prefix flap. "
                f"prefix_flap_tag_names={prefix_flap_tag_names}, "
                f"is_all_prefix_groups={is_all_prefix_groups}"
            )
        return regex

    def _resolve_session_regex(
        self,
        session_flap_tag_names: t.Optional[t.List[str]],
        is_all_session_groups: bool,
    ) -> str:
        regex = ""
        if session_flap_tag_names:
            regex += self.get_bgp_peer_regex(tag_names=session_flap_tag_names)
        if is_all_session_groups is True:
            regex += self.get_bgp_peer_regex(tag_names=[])
        if not regex:
            raise ValueError(
                "No BGP peers found for session flap. "
                f"session_flap_tag_names={session_flap_tag_names}, "
                f"is_all_session_groups={is_all_session_groups}"
            )
        return regex

    async def run(
        self,
        input: taac_types.BaseInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        ixia = none_throws(self.ixia)
        churn_mode = params["churn_mode"]
        enable_prefix_flap = params.get("enable_prefix_flap", False)
        enable_session_flap = params.get("enable_session_flap", False)
        is_all_prefix_groups = params.get("is_all_prefix_groups", False)
        is_all_session_groups = params.get("is_all_session_groups", False)
        session_flap_tag_names = params.get("session_flap_tag_names", None)
        prefix_flap_tag_names = params.get("prefix_flap_tag_names", None)
        churn_duration_s = params["churn_duration_s"]
        uptime_min_sec = params.get("uptime_min_sec", 15)
        uptime_max_sec = params.get("uptime_max_sec", 15)
        downtime_min_sec = params.get("downtime_min_sec", 15)
        downtime_max_sec = params.get("downtime_max_sec", 15)
        rerandomize_interval_s = params.get("rerandomize_interval_s", 0)
        uptime_sec, downtime_sec = pick_flap_timing(
            uptime_min_sec, uptime_max_sec, downtime_min_sec, downtime_max_sec
        )
        self.logger.info(
            f"Flap timing: uptime={uptime_sec}s, downtime={downtime_sec}s "
            f"(range [{uptime_min_sec}-{uptime_max_sec}] / [{downtime_min_sec}-{downtime_max_sec}])"
        )
        prefix_flap_network_group_regex = None
        session_flap_bgp_peer_regex_resolved = None
        if "prefix" in churn_mode:
            prefix_flap_network_group_regex = self._resolve_prefix_regex(
                prefix_flap_tag_names, is_all_prefix_groups
            )
        if "session" in churn_mode:
            session_flap_bgp_peer_regex_resolved = self._resolve_session_regex(
                session_flap_tag_names, is_all_session_groups
            )
        apply_flap_timing(
            ixia=ixia,
            churn_mode=churn_mode,
            uptime_sec=uptime_sec,
            downtime_sec=downtime_sec,
            enable_prefix_flap=enable_prefix_flap,
            prefix_flap_network_group_regex=prefix_flap_network_group_regex,
            enable_session_flap=enable_session_flap,
            session_flap_bgp_peer_regex=session_flap_bgp_peer_regex_resolved,
        )
        if churn_duration_s > 0 and rerandomize_interval_s > 0:
            start = time.time()
            while (time.time() - start) < churn_duration_s:
                sleep_time = min(
                    rerandomize_interval_s, churn_duration_s - (time.time() - start)
                )
                if sleep_time <= 0:
                    break
                await asyncio.sleep(sleep_time)
                uptime_sec, downtime_sec = pick_flap_timing(
                    uptime_min_sec,
                    uptime_max_sec,
                    downtime_min_sec,
                    downtime_max_sec,
                )
                self.logger.info(
                    f"Re-randomizing flap timing: uptime={uptime_sec}s, downtime={downtime_sec}s"
                )
                apply_flap_timing(
                    ixia=ixia,
                    churn_mode=churn_mode,
                    uptime_sec=uptime_sec,
                    downtime_sec=downtime_sec,
                    enable_prefix_flap=enable_prefix_flap,
                    prefix_flap_network_group_regex=prefix_flap_network_group_regex,
                    enable_session_flap=enable_session_flap,
                    session_flap_bgp_peer_regex=session_flap_bgp_peer_regex_resolved,
                )
        elif churn_duration_s > 0:
            self.logger.info(
                f"Flap operation completed. Sleeping for {churn_duration_s} seconds"
            )
            await asyncio.sleep(churn_duration_s)
        else:
            self.logger.info("Flap operation completed (non-blocking).")


def _is_eos_driver(driver: object) -> bool:
    # Lazy import of internal driver class (keeps the BUCK target light).
    # The EOS driver isn't shipped in the OSS slice, and no OSS driver can
    # be an AristaSwitch -- importing unconditionally would fail the step
    # with ModuleNotFoundError before it got a chance to run.
    if TAAC_OSS:
        return False
    from taac.internal.driver.arista_switch import (
        AristaSwitch,
    )

    return isinstance(driver, AristaSwitch)


# EOS shuts ports from its CLI, disables a transmitter with `transceiver
# transmitter disabled` (or a CMIS register write), enters transceiver low power
# by shutting ports with `transceiver interface shutdown action low-power` set,
# and resets a transceiver with `transceiver diag simulate removed`. It has no
# thrift path.
_EOS_INTERFACE_FLAP_METHODS: t.FrozenSet[taac_types.InterfaceFlapMethod] = frozenset(
    {
        taac_types.InterfaceFlapMethod.SSH_PORT_STATE_CHANGE,
        taac_types.InterfaceFlapMethod.FBOSS_WEDGE_QSFP_UTIL_TX,
        taac_types.InterfaceFlapMethod.FBOSS_WEDGE_QSFP_UTIL_POWER,
        taac_types.InterfaceFlapMethod.FBOSS_WEDGE_QSFP_RESET,
    }
)


def _percentile(sorted_values: t.Sequence[float], percent: float) -> float:
    """Nearest-rank percentile of an ascending, non-empty sequence."""
    rank = max(1, math.ceil(percent / 100 * len(sorted_values)))
    return sorted_values[rank - 1]


def _format_link_up_iteration(iteration: int, up_times: t.Dict[str, float]) -> str:
    seconds = sorted(up_times.values())
    slowest = max(up_times, key=lambda name: up_times[name])
    return (
        f"Iteration {iteration}: {len(seconds)} links UP {seconds[-1]:.1f}s after "
        f"enable (min {seconds[0]:.1f}s, median {_percentile(seconds, 50):.1f}s, "
        f"slowest {slowest})"
    )


class InterfaceFlapStep(StepBase[taac_types.BaseInput]):
    STEP_NAME = taac_types.StepName.INTERFACE_FLAP_STEP

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._port_id_cache: t.Optional[t.Dict[str, int]] = None
        # Set by the continuous flap to collect when each interface's enable
        # was applied; None otherwise.
        self._enable_issue_times: t.Optional[t.Dict[str, float]] = None

    async def run(
        self,
        input: taac_types.BaseInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        interfaces = params["interfaces"]
        device_name = params.get("device_name", self.device.name)
        self.driver = await async_get_device_driver(device_name)
        raw_interfaces = try_json_loads(interfaces)
        parsed_names = []
        for iface in raw_interfaces:
            parsed = try_json_to_thrift(iface, taac_types.TestInterface)
            if isinstance(parsed, taac_types.TestInterface):
                parsed_names.append(parsed.interface_name)
            elif isinstance(parsed, str):
                parsed_names.append(parsed)
            else:
                raise TypeError(
                    f"Cannot parse interface {iface!r} as TestInterface or string"
                )
        interfaces = parsed_names
        delay = params.get("delay", 5)
        enable = params["enable"]
        sequential = params.get("sequential", False)
        interface_flap_method = taac_types.InterfaceFlapMethod(
            params["interface_flap_method"]
        )
        # A thrift port-state change needs direct agent reachability, which a
        # run driven from a devserver does not have. Pin every flap to the SSH
        # path instead of threading the method through each playbook builder.
        if os.environ.get("TAAC_FORCE_SSH_FLAP") == "1":
            interface_flap_method = (
                taac_types.InterfaceFlapMethod.SSH_PORT_STATE_CHANGE
            )
        if params.get("continuous_flap_duration_s"):
            await self._async_continuous_flap(
                device_name, interfaces, interface_flap_method, params
            )
            return
        await self.async_flap_interfaces(
            device_name,
            interfaces,
            interface_flap_method,
            enable,
            sequential,
            params.get("tolerate_failures", False),
            params.get("eos_tx_disable_via_cmis", False),
        )
        if delay:
            self.logger.info(f"Sleeping for {delay} seconds...")
            await asyncio.sleep(delay)

    async def async_flap_interfaces(
        self,
        hostname: str,
        interface_names: t.List[str],
        interface_flap_method: taac_types.InterfaceFlapMethod,
        enable: bool,
        sequential: bool,
        tolerate_failures: bool = False,
        eos_tx_disable_via_cmis: bool = False,
    ) -> None:
        if (
            _is_eos_driver(self.driver)
            and interface_flap_method not in _EOS_INTERFACE_FLAP_METHODS
        ):
            raise NotImplementedError(
                f"Interface flap method {interface_flap_method} not supported for EOS devices. "
                f"Supported for EOS devices: {sorted(m.name for m in _EOS_INTERFACE_FLAP_METHODS)}"
            )
        try:
            await self._dispatch_flap(
                interface_names,
                interface_flap_method,
                enable,
                sequential,
                eos_tx_disable_via_cmis,
            )
        except NotImplementedError:
            raise
        except Exception as e:
            if not tolerate_failures:
                raise
            # A step running concurrently with an agent restart loses both thrift
            # and SSH for part of the window, so a blocked call is expected here
            # and must not abort the playbook.
            self.logger.warning(
                f"Tolerating interface flap failure on {hostname} via "
                f"{interface_flap_method.name}: {e}"
            )
            return
        action: str = "enabled" if enable else "disabled"
        self.logger.info(
            f"Successfully {action} interfaces {interface_names} via {interface_flap_method.name}"
        )

    async def _async_continuous_flap(
        self,
        hostname: str,
        interfaces: t.List[str],
        interface_flap_method: taac_types.InterfaceFlapMethod,
        params: t.Dict[str, t.Any],
    ) -> None:
        """Flap `interfaces` back to back until the duration runs out.

        Every iteration disables the links, holds them down, enables them and
        times each link until it is UP again. A new iteration starts only
        while time remains, so the run can overshoot by one iteration.
        """
        duration_s = params["continuous_flap_duration_s"]
        down_hold_s = params.get("down_hold_s", 30)
        up_hold_s = params.get("up_hold_s", 10)
        deadline = time.monotonic() + duration_s
        results: t.List[t.Dict[str, float]] = []
        links_disabled = False
        try:
            while time.monotonic() < deadline:
                iteration = len(results) + 1
                links_disabled = True
                await self.async_flap_interfaces(
                    hostname, interfaces, interface_flap_method, False, False
                )
                await asyncio.sleep(down_hold_s)
                await self._async_assert_links_down(interfaces, iteration)
                issued_at = await self._async_enable_and_note_issue_times(
                    hostname, interfaces, interface_flap_method
                )
                links_disabled = False
                up_times = await self._async_time_links_up(
                    interfaces,
                    issued_at,
                    iteration,
                    params.get("up_timeout_s", 300),
                    params.get("poll_interval_s", 1),
                )
                results.append(up_times)
                self.logger.info(_format_link_up_iteration(iteration, up_times))
                await asyncio.sleep(up_hold_s)
        finally:
            if links_disabled:
                await self._async_restore_links(
                    hostname, interfaces, interface_flap_method
                )
            await self._async_report_link_up_times(results)

    async def _async_restore_links(
        self,
        hostname: str,
        interfaces: t.List[str],
        interface_flap_method: taac_types.InterfaceFlapMethod,
    ) -> None:
        """Re-enable links the flap left disabled when it stopped early."""
        self.logger.warning(
            f"Continuous flap stopped with links disabled; re-enabling {interfaces}"
        )
        try:
            await self.async_flap_interfaces(
                hostname, interfaces, interface_flap_method, True, False
            )
        except Exception as e:
            # Must not replace the error that stopped the flap.
            self.logger.error(f"Failed to re-enable {interfaces} on {hostname}: {e}")

    async def _async_enable_and_note_issue_times(
        self,
        hostname: str,
        interfaces: t.List[str],
        interface_flap_method: taac_types.InterfaceFlapMethod,
    ) -> t.Dict[str, float]:
        """Enable `interfaces` and return when each enable was applied.

        Thrift writes are paced in batches, so each interface is stamped when
        its batch returns. Paths that apply the whole set at once (SSH, EOS
        CLI) stamp every interface when the command returns.
        """
        issued_at: t.Dict[str, float] = {}
        self._enable_issue_times = issued_at
        try:
            await self.async_flap_interfaces(
                hostname, interfaces, interface_flap_method, True, False
            )
        finally:
            self._enable_issue_times = None
        done = time.monotonic()
        for name in interfaces:
            issued_at.setdefault(name, done)
        return issued_at

    async def _async_assert_links_down(
        self, interfaces: t.List[str], iteration: int
    ) -> None:
        status = await self.driver.async_get_interfaces_status(
            interfaces, skip_logging=True
        )
        still_up = sorted(name for name, is_up in status.items() if is_up)
        if still_up:
            raise RuntimeError(
                f"Iteration {iteration}: {still_up} on {self.device.name} stayed "
                "UP after being disabled"
            )

    async def _async_time_links_up(
        self,
        interfaces: t.List[str],
        issued_at: t.Dict[str, float],
        iteration: int,
        up_timeout_s: float,
        poll_interval_s: float,
    ) -> t.Dict[str, float]:
        """Seconds from each interface's enable until it first reads UP."""
        start = min(issued_at.values())
        pending = set(interfaces)
        up_times: t.Dict[str, float] = {}
        while True:
            try:
                status = await self.driver.async_get_interfaces_status(
                    sorted(pending), skip_logging=True
                )
            except Exception as e:
                # A missed poll only coarsens the timing; the timeout still bounds it.
                self.logger.warning(f"Iteration {iteration}: link poll failed: {e}")
                status = {}
            now = time.monotonic()
            for name, is_up in status.items():
                if is_up and name in pending:
                    up_times[name] = max(0.0, now - issued_at[name])
                    pending.discard(name)
            if not pending:
                return up_times
            if now - start >= up_timeout_s:
                raise RuntimeError(
                    f"Iteration {iteration}: {sorted(pending)} on {self.device.name} "
                    f"not UP {up_timeout_s}s after being enabled"
                )
            await asyncio.sleep(poll_interval_s)

    async def _async_report_link_up_times(
        self, results: t.List[t.Dict[str, float]]
    ) -> None:
        if not results:
            return
        per_interface: t.Dict[str, t.List[float]] = defaultdict(list)
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["iteration", "interface", "seconds_to_up"])
        for iteration, up_times in enumerate(results, start=1):
            for name, seconds in sorted(up_times.items()):
                per_interface[name].append(seconds)
                writer.writerow([iteration, name, f"{seconds:.1f}"])
        url = await async_everpaste_str(buffer.getvalue())
        lines = [
            f"Link-up times on {self.device.name} over {len(results)} flap "
            f"iterations (CSV: {url})",
            f"{'interface':<24}{'min':>8}{'median':>8}{'p99':>8}{'max':>8}",
        ]
        for name in sorted(per_interface):
            seconds = sorted(per_interface[name])
            lines.append(
                f"{name:<24}{seconds[0]:>8.1f}{_percentile(seconds, 50):>8.1f}"
                f"{_percentile(seconds, 99):>8.1f}{seconds[-1]:>8.1f}"
            )
        self.logger.info("\n".join(lines))

    async def _dispatch_flap(
        self,
        interface_names: t.List[str],
        interface_flap_method: taac_types.InterfaceFlapMethod,
        enable: bool,
        sequential: bool,
        eos_tx_disable_via_cmis: bool = False,
    ) -> None:
        if (
            interface_flap_method
            == taac_types.InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE
        ):
            success: bool = await self.flap_with_thrift(
                interface_names, enable, sequential
            )
            if not success:
                await self.flap_with_ssh(interface_names, enable, sequential)
        elif (
            interface_flap_method
            == taac_types.InterfaceFlapMethod.FBOSS_WEDGE_QSFP_UTIL_TX
            and _is_eos_driver(self.driver)
        ):
            # pyre-ignore
            await self.driver.async_set_transceivers_tx_disabled(
                interface_names, disabled=not enable, use_cmis=eos_tx_disable_via_cmis
            )
        elif (
            interface_flap_method
            == taac_types.InterfaceFlapMethod.FBOSS_WEDGE_QSFP_UTIL_TX
        ):
            subcmd: str = "--tx_enable" if enable else "--tx_disable"
            await self.flap_with_shell_cmd(interface_names, subcmd, sequential)
        elif (
            interface_flap_method
            == taac_types.InterfaceFlapMethod.FBOSS_WEDGE_QSFP_UTIL_POWER
            and _is_eos_driver(self.driver)
        ):
            # pyre-ignore
            await self.driver.async_set_transceivers_low_power(
                interface_names, low_power=not enable
            )
        elif (
            interface_flap_method
            == taac_types.InterfaceFlapMethod.FBOSS_WEDGE_QSFP_UTIL_POWER
        ):
            subcmd: str = "--clear_low_power" if enable else "--set_low_power"
            await self.flap_with_shell_cmd(interface_names, subcmd, sequential)
        elif (
            interface_flap_method
            == taac_types.InterfaceFlapMethod.SSH_PORT_STATE_CHANGE
        ):
            await self.flap_with_ssh(interface_names, enable, sequential)
        elif (
            interface_flap_method
            == taac_types.InterfaceFlapMethod.FBOSS_WEDGE_QSFP_RESET
            and _is_eos_driver(self.driver)
        ):
            # pyre-ignore
            await self.driver.async_reseat_transceivers(interface_names)
        elif (
            interface_flap_method
            == taac_types.InterfaceFlapMethod.FBOSS_WEDGE_QSFP_RESET
        ):
            subcmd: str = "--qsfp-reset"
            await self.flap_with_shell_cmd(interface_names, subcmd, sequential)
        else:
            raise NotImplementedError(
                f"Interface flap method {interface_flap_method} not supported"
            )

    async def run_coroutines(
        self,
        coros: t.List[t.Coroutine],
        sequential: bool,
    ) -> None:
        if sequential:
            for coro in coros:
                try:
                    await coro
                except Exception as e:
                    self.logger.debug(f"Error during interface flap: {e}")
                    raise
        else:
            results = await asyncio.gather(*coros, return_exceptions=True)
            for result in results:
                if isinstance(result, Exception):
                    self.logger.debug(f"Error during interface flap: {result}")
                    raise result

    async def _async_port_ids(self, interface_names: t.List[str]) -> t.List[int]:
        """Resolve interface names to port ids, retrying past the QPS limit.

        `getAllPortInfo` is capped at 4 QPS on the agent and is also called by
        the health checks, so a flap that merely looks up its own port ids can
        be rejected with APP_OVERLOAD. The mapping does not change during a
        run, so it is resolved once per device and reused.
        """
        if self._port_id_cache is None:
            last: t.Optional[Exception] = None
            for attempt in range(_THRIFT_RATE_LIMIT_RETRIES):
                try:
                    # pyre-ignore
                    info = await self.driver.async_get_all_interfaces_info()
                    self._port_id_cache = {n: i.port_id for n, i in info.items()}
                    break
                except Exception as e:
                    if "APP_OVERLOAD" not in str(e):
                        raise
                    last = e
                    await asyncio.sleep(_THRIFT_RATE_LIMIT_BACKOFF_S * (attempt + 1))
            else:
                raise none_throws(last)
        cache = none_throws(self._port_id_cache)
        return [cache[name] for name in interface_names]

    async def flap_with_thrift(
        self,
        interface_names: t.List[str],
        enable: bool,
        sequential: bool,
    ) -> bool:
        try:
            port_ids = await self._async_port_ids(interface_names)
            # setPortState is capped at 8 QPS by a token bucket of the same
            # depth, so a 32-member LAG issued at once is a 4x overrun. Pace
            # the writes instead of letting them fail into the SSH fallback.
            for start in range(0, len(port_ids), _SET_PORT_STATE_BATCH):
                batch = port_ids[start : start + _SET_PORT_STATE_BATCH]
                await self.run_coroutines(
                    # pyre-ignore
                    [self.driver.async_set_port_state(pid, enable) for pid in batch],
                    sequential,
                )
                if enable and self._enable_issue_times is not None:
                    applied_at = time.monotonic()
                    for name in interface_names[start : start + _SET_PORT_STATE_BATCH]:
                        self._enable_issue_times.setdefault(name, applied_at)
                if start + _SET_PORT_STATE_BATCH < len(port_ids):
                    await asyncio.sleep(_SET_PORT_STATE_BATCH_DELAY_S)
            return True
        except Exception as e:
            self.logger.debug(
                f"THRIFT_PORT_STATE_CHANGE failed: {e}. Falling back to SSH_PORT_STATE_CHANGE."
            )
            return False

    async def flap_with_ssh(
        self,
        interface_names: t.List[str],
        enable: bool,
        sequential: bool,
    ) -> None:
        if not sequential and _is_eos_driver(self.driver):
            # EOS takes the whole set in one config session; one SSH session
            # per interface would open dozens at once on a snake.
            await self.driver.async_enable_ports_via_ssh(interface_names, enable)
            return
        coros = [
            self.driver.async_enable_ports_via_ssh([iface], enable)
            for iface in interface_names
        ]
        # pyrefly: ignore [bad-argument-type]
        await self.run_coroutines(coros, sequential)

    async def flap_with_shell_cmd(
        self,
        interface_names: t.List[str],
        subcmd: str,
        sequential: bool,
    ) -> None:
        coros = []
        if not sequential:
            ifaces = " ".join(interface_names)
            coros = [
                self.driver.async_run_cmd_on_shell(f"wedge_qsfp_util {subcmd} {ifaces}")
            ]
        else:
            coros = [
                self.driver.async_run_cmd_on_shell(f"wedge_qsfp_util {subcmd} {iface}")
                for iface in interface_names
            ]
        # pyrefly: ignore [bad-argument-type]
        await self.run_coroutines(coros, sequential)


PATCHER_NAME = "configure_port_channel_min_link_percentage"
PATCHER_DESCRIPTION = "Configuration of port channel minimum link capacity percentage for DNE Solution Test"
AGENT_CONFIG = "agent"


class RegisterPortChannelMinLinkPercentagePatchers(StepBase[taac_types.BaseInput]):
    """Register patchers for port channel min link capacity percentage."""

    STEP_NAME = taac_types.StepName.REGISTER_PORT_CHANNEL_MIN_LINK_PERCENTAGE_PATCHERS

    async def run(
        self,
        input: taac_types.BaseInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        port_channel_name = params["port_channel_name"]
        min_link_percentage = params.get("min_link_percentage")
        min_link_up_percentage = params.get("min_link_up_percentage")
        patcher_name = params.get("patcher_name", PATCHER_NAME)
        register_patchers = params.get("register_patchers", True)
        neighbor_hostname, neighbor_interface = none_throws(
            await self.driver.async_get_interface_neighbor(port_channel_name)
        )
        await self._register_and_apply_port_channel_min_link_percentage_patcher(
            self.driver,
            register_patchers,
            patcher_name,
            port_channel_name,
            min_link_percentage,
            min_link_up_percentage,
        )
        if "eb" not in neighbor_hostname:
            neighbor_driver = await async_get_device_driver(neighbor_hostname)
            neighbor_aggregated_interfaces = (
                # pyre-fixme[16]
                await neighbor_driver.async_get_all_aggregated_interfaces()
            )
            neighbor_port_channel_name = none_throws(
                next(
                    (
                        agg_name
                        for agg_name, member_ports in neighbor_aggregated_interfaces.items()
                        if neighbor_interface in member_ports
                    ),
                    None,
                )
            )
            await self._register_and_apply_port_channel_min_link_percentage_patcher(
                neighbor_driver,
                register_patchers,
                patcher_name,
                # pyrefly: ignore [bad-argument-type]
                neighbor_port_channel_name,
                min_link_percentage,
                min_link_up_percentage,
            )

    def _build_patcher_args(
        self,
        port_channel_name: str,
        min_link_percentage: float,
        min_link_up_percentage: t.Optional[float] = None,
    ):
        patcher_args = {
            "link_percentage": str(min_link_percentage),
            "port_channel_name": port_channel_name,
        }
        if min_link_up_percentage is not None:
            patcher_args["link_up_percentage"] = str(min_link_up_percentage)
        return patcher_args

    async def _register_and_apply_port_channel_min_link_percentage_patcher(
        self,
        driver: t.Any,  # FbossSwitch — typed loosely to keep BUCK target light
        register_patcher: bool,
        patcher_name: str,
        port_channel_name: str,
        min_link_percentage: t.Optional[float],
        min_link_up_percentage: t.Optional[float] = None,
    ):
        if register_patcher:
            await driver.async_register_python_patcher(
                patcher_name=patcher_name,
                patcher_args=self._build_patcher_args(
                    port_channel_name,
                    none_throws(min_link_percentage),
                    min_link_up_percentage,
                ),
                config_name=AGENT_CONFIG,
                py_func_name="set_port_channel_min_link_capacity",
                patcher_desc=PATCHER_DESCRIPTION,
            )
        else:
            await driver.async_unregister_python_patcher(patcher_name, AGENT_CONFIG)
        if oss_config_patcher_enabled():
            # COOP renders the config at register time, so the restart below
            # picks it up; the OSS patcher stages it, and the apply installs it
            # and cold boots the agent.
            await driver.async_apply_patchers(coldboot=True)
            return
        await driver.async_create_cold_boot_file()
        await driver.async_restart_service(FbossSystemctlServiceName.AGENT)
        await driver.async_wait_for_agent_configured()


_SPEED_FLIP_PATCHER_NAME = "test_speed_flip_patcher"
_SUPPORTED_51T_SPEED_COMBINATIONS = {
    (100, 100),
    (200, 400),
    (200, 200),
    (400, 400),
}
_PLATFORM_SPEED_PROFILE_MAPPING = {
    # Wedge800 (TH5-T, NextHop). Optical-family cage profiles per the on-box
    # platform_mapping.json (nexthop/wedge800bnhp): 800G=39, 400G=38, 200G=25,
    # 100G=23. Copper-family cages carry 22/24 at 100G/200G instead, so this
    # one-id-per-speed table can satisfy only one end of a mixed-media link.
    # 800G exists only on the /1 subport; flipping /1 to 800G subsumes its
    # /5 mate.
    "WEDGE800BNHP": {
        PortSpeed.EIGHTHUNDREDG: "PROFILE_800G_8_PAM4_RS544X2N_OPTICAL",
        PortSpeed.FOURHUNDREDG: "PROFILE_400G_4_PAM4_RS544X2N_OPTICAL",
        PortSpeed.TWOHUNDREDG: "PROFILE_200G_4_PAM4_RS544X2N_OPTICAL",
        PortSpeed.HUNDREDG: "PROFILE_100G_4_NRZ_RS528_OPTICAL",
    },
    # Wedge800 Cisco NextHop (CNHP) shares the wedge800cact platform mapping
    # and optical port profiles (fboss/lib/platform_mapping_v2/gen.py).
    "WEDGE800CNHP": {
        PortSpeed.EIGHTHUNDREDG: "PROFILE_800G_8_PAM4_RS544X2N_OPTICAL",
        PortSpeed.FOURHUNDREDG: "PROFILE_400G_4_PAM4_RS544X2N_OPTICAL",
        PortSpeed.TWOHUNDREDG: "PROFILE_200G_4_PAM4_RS544X2N_OPTICAL",
        PortSpeed.HUNDREDG: "PROFILE_100G_4_NRZ_RS528_OPTICAL",
    },
    # Wedge800 Accton BACT (Broadcom) and CACT (Cisco). Same optical profile
    # ids as the NextHop board, per accton/wedge800{b,c}act
    # *_port_profile_mapping.csv: /1 supports 23-25-38-39, /5 23-25-38.
    "WEDGE800BACT": {
        PortSpeed.EIGHTHUNDREDG: "PROFILE_800G_8_PAM4_RS544X2N_OPTICAL",
        PortSpeed.FOURHUNDREDG: "PROFILE_400G_4_PAM4_RS544X2N_OPTICAL",
        PortSpeed.TWOHUNDREDG: "PROFILE_200G_4_PAM4_RS544X2N_OPTICAL",
        PortSpeed.HUNDREDG: "PROFILE_100G_4_NRZ_RS528_OPTICAL",
    },
    "WEDGE800CACT": {
        PortSpeed.EIGHTHUNDREDG: "PROFILE_800G_8_PAM4_RS544X2N_OPTICAL",
        PortSpeed.FOURHUNDREDG: "PROFILE_400G_4_PAM4_RS544X2N_OPTICAL",
        PortSpeed.TWOHUNDREDG: "PROFILE_200G_4_PAM4_RS544X2N_OPTICAL",
        PortSpeed.HUNDREDG: "PROFILE_100G_4_NRZ_RS528_OPTICAL",
    },
    "MONTBLANC": {
        PortSpeed.EIGHTHUNDREDG: "PROFILE_800G_8_PAM4_RS544X2N_OPTICAL",
        PortSpeed.FOURHUNDREDG: "PROFILE_400G_4_PAM4_RS544X2N_OPTICAL",
        PortSpeed.TWOHUNDREDG: "PROFILE_200G_4_PAM4_RS544X2N_OPTICAL",
        PortSpeed.HUNDREDG: "PROFILE_100G_4_NRZ_RS528_OPTICAL",
    },
    "MORGAN800CC": {
        PortSpeed.EIGHTHUNDREDG: "PROFILE_800G_8_PAM4_RS544X2N_OPTICAL",
        PortSpeed.FOURHUNDREDG: "PROFILE_400G_4_PAM4_RS544X2N_OPTICAL",
        PortSpeed.TWOHUNDREDG: "PROFILE_200G_4_PAM4_RS544X2N_OPTICAL",
        PortSpeed.HUNDREDG: "PROFILE_100G_4_NRZ_RS528_OPTICAL",
    },
    "WEDGE400C": {
        PortSpeed.FOURHUNDREDG: "PROFILE_400G_8_PAM4_RS544X2N_OPTICAL",
        PortSpeed.HUNDREDG: "PROFILE_100G_4_NRZ_RS528_OPTICAL",
        PortSpeed.TWOHUNDREDG: "PROFILE_200G_4_PAM4_RS544X2N_OPTICAL",
    },
    "WEDGE400": {
        PortSpeed.FOURHUNDREDG: "PROFILE_400G_8_PAM4_RS544X2N_OPTICAL",
        PortSpeed.HUNDREDG: "PROFILE_100G_4_NRZ_RS528_OPTICAL",
        PortSpeed.TWOHUNDREDG: "PROFILE_200G_4_PAM4_RS544X2N_OPTICAL",
    },
    "ELBERT": {
        PortSpeed.FOURHUNDREDG: "PROFILE_400G_8_PAM4_RS544X2N_OPTICAL",
        PortSpeed.HUNDREDG: "PROFILE_100G_4_NRZ_RS528_OPTICAL",
        PortSpeed.TWOHUNDREDG: "PROFILE_200G_4_PAM4_RS544X2N_OPTICAL",
    },
    "FUJI": {
        PortSpeed.FOURHUNDREDG: "PROFILE_400G_8_PAM4_RS544X2N_OPTICAL",
        PortSpeed.HUNDREDG: "PROFILE_100G_4_NRZ_RS528_OPTICAL",
        PortSpeed.TWOHUNDREDG: "PROFILE_200G_4_PAM4_RS544X2N_OPTICAL",
    },
    "DARWIN": {
        PortSpeed.FOURHUNDREDG: "PROFILE_400G_8_PAM4_RS544X2N_OPTICAL",
        PortSpeed.HUNDREDG: "PROFILE_100G_4_NRZ_RS528_OPTICAL",
        PortSpeed.TWOHUNDREDG: "PROFILE_200G_4_PAM4_RS544X2N_OPTICAL",
    },
    "YAMP": {
        PortSpeed.HUNDREDG: "PROFILE_100G_4_NRZ_RS528_OPTICAL",
        PortSpeed.TWOHUNDREDG: "PROFILE_200G_4_PAM4_RS544X2N_OPTICAL",
    },
    "MINIPACK": {
        PortSpeed.HUNDREDG: "PROFILE_100G_4_NRZ_RS528_OPTICAL",
        PortSpeed.TWOHUNDREDG: "PROFILE_200G_4_PAM4_RS544X2N_OPTICAL",
    },
}


class UnsupportedSpeedCombinationError(Exception):
    pass


@dataclass(frozen=True)
class _SpeedFlipDeviceInfo:
    ports: t.List[str]
    driver: t.Any  # FbossSwitch (not imported here to keep BUCK target light)
    hostname: str
    hardware_type: str


class RegisterSpeedFlipPatcherStep(StepBase[taac_types.BaseInput]):
    STEP_NAME = taac_types.StepName.REGISTER_SPEED_FLIP_PATCHER
    OPERATING_SYSTEMS = ["FBOSS"]

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.registered_patcher_name: t.Optional[str] = None

    async def run(
        self,
        input: taac_types.BaseInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        register_patcher = params["register_patcher"]
        port_state_change = params["port_state_change"]
        patcher_name = params.get("patcher_name", _SPEED_FLIP_PATCHER_NAME)
        endpoints = params["endpoints"]
        target_port_cage_count = params.get("target_port_cage_count", 4)
        self._assert_target_port_cage_count(endpoints, target_port_cage_count)
        device_infos = await self._gather_device_infos(endpoints)
        speed_in_gbps = params.get("speed_in_gbps", 0)

        if port_state_change:
            await self._disable_device_ports(device_infos)

        # AGENT_RELOAD when a config reload is enough and a restart is not.
        apply_patcher_method = taac_types.ApplyPatcherMethod(
            params.get(
                "apply_patcher_method", taac_types.ApplyPatcherMethod.AGENT_WARMBOOT
            )
        )

        if register_patcher:
            await self._register_speed_flip_patchers(
                device_infos=device_infos,
                speed_in_gbps=speed_in_gbps,
                patcher_name=patcher_name,
            )
        else:
            await self._unregister_speed_flip_patchers(
                patcher_name=patcher_name,
                device_infos=device_infos,
            )

        if params.get("coldboot", False):
            await self._coldboot_agents(device_infos)
        else:
            await self._apply_patchers(device_infos, apply_patcher_method)

    def _assert_target_port_cage_count(
        self,
        endpoints: t.Dict[str, t.List[str]],
        target_port_cage_count: int,
    ) -> None:
        """Enforce that each device supplies >= ``target_port_cage_count`` dual-cage ports.

        A dual-cage port is identified by its cage base (the interface name minus
        the trailing subport, e.g. ``eth1/17/1`` and ``eth1/17/5`` both belong to
        cage ``eth1/17``). This is a runtime gate: the onus is on the POC
        configuring/running the speed-flip test to supply at least the target
        number of cages per device. It is intentionally generic so it applies to
        any speed-flip TestConfig, not just the ones in speed_flip_test_configs.
        """
        for hostname, ports in endpoints.items():
            cages = {port.rsplit("/", 1)[0] for port in ports}
            if len(cages) < target_port_cage_count:
                raise AssertionError(
                    f"Speed-flip requires at least {target_port_cage_count} "
                    f"dual-cage ports on {hostname}, but only {len(cages)} "
                    f"were supplied (cages={sorted(cages)}, ports={ports}). "
                    f"Provide at least {target_port_cage_count} distinct cages."
                )

    async def _gather_device_infos(
        self, endpoints: t.Dict[str, t.List[str]]
    ) -> t.List[_SpeedFlipDeviceInfo]:
        device_infos = []
        for hostname, ports in endpoints.items():
            if not ports:
                self.logger.warning(
                    f"No ports specified for {hostname} in endpoints. Skipping speed flip patcher."
                )
                continue
            device_driver = await async_get_device_driver(hostname)
            await device_driver.async_wait_for_agent_configured()
            hardware_type = self.device.attributes.hardware
            device_infos.append(
                _SpeedFlipDeviceInfo(
                    ports=ports,
                    driver=device_driver,
                    hostname=hostname,
                    hardware_type=hardware_type,
                )
            )
        return device_infos

    async def _disable_device_ports(
        self, device_infos: t.List[_SpeedFlipDeviceInfo]
    ) -> None:
        await asyncio.gather(
            *[
                device_info.driver.async_thrift_disable_enable_interfaces(
                    interface_names=device_info.ports, is_enable_port=False
                )
                for device_info in device_infos
            ]
        )

    async def _apply_patchers(
        self,
        device_infos: t.List[_SpeedFlipDeviceInfo],
        apply_patcher_method: taac_types.ApplyPatcherMethod,
    ) -> None:
        await asyncio.gather(
            *[
                device_info.driver.async_apply_patchers(apply_patcher_method)
                for device_info in device_infos
            ]
        )
        await asyncio.gather(
            *[
                device_info.driver.async_wait_for_agent_configured()
                for device_info in device_infos
            ]
        )

    async def _coldboot_agents(
        self, device_infos: t.List[_SpeedFlipDeviceInfo]
    ) -> None:
        await asyncio.gather(
            *[self._coldboot_agent(device_info.driver) for device_info in device_infos]
        )

    @staticmethod
    async def _coldboot_agent(driver: t.Any) -> None:
        if oss_config_patcher_enabled():
            await driver.async_apply_patchers(coldboot=True)
            return
        await driver.async_create_cold_boot_file()
        await driver.async_restart_service(FbossSystemctlServiceName.AGENT)
        await driver.async_wait_for_agent_configured()

    async def _register_speed_flip_patchers(
        self,
        device_infos: t.List[_SpeedFlipDeviceInfo],
        speed_in_gbps: int,
        patcher_name: str,
    ) -> None:
        speed_in_mbps = speed_in_gbps * 1000
        coros = []
        for device_info in device_infos:
            profile_id = _PLATFORM_SPEED_PROFILE_MAPPING.get(
                device_info.hardware_type,
                {},
                # pyrefly: ignore [bad-index]
            )[speed_in_mbps]
            coros.append(
                device_info.driver.async_change_speed_patcher(
                    device_info.ports,
                    desired_speed=PortSpeed(speed_in_mbps).name,
                    profile_id=profile_id,
                    patcher_name=patcher_name,
                )
            )
        await asyncio.gather(*coros)

    async def _unregister_speed_flip_patchers(
        self,
        patcher_name: str,
        device_infos: t.List[_SpeedFlipDeviceInfo],
    ) -> None:
        await asyncio.gather(
            *[
                device_info.driver.async_coop_unregister_patchers(patcher_name)
                for device_info in device_infos
            ]
        )

    async def validate_speed_flip_ports(
        self, device_info: _SpeedFlipDeviceInfo, speed: int
    ) -> None:
        SUPPORTED_HARDWARE = {"MONTBLANC", "MORGAN800CC"}
        if device_info.hardware_type not in SUPPORTED_HARDWARE:
            return
        port_to_adjacent = {
            port: self._get_51t_adjacent_port(port) for port in device_info.ports
        }
        adjacent_ports = list(port_to_adjacent.values())
        adjacent_speeds = await device_info.driver.async_get_interfaces_speed_in_Gbps(
            adjacent_ports
        )
        violations = []
        for port, adjacent_port in port_to_adjacent.items():
            adjacent_speed = adjacent_speeds[adjacent_port]
            if (speed, adjacent_speed) not in _SUPPORTED_51T_SPEED_COMBINATIONS and (
                adjacent_speed,
                speed,
            ) not in _SUPPORTED_51T_SPEED_COMBINATIONS:
                violations.append(
                    f"Speed flip not supported for {port} <-> {adjacent_port} "
                    f"with speeds {speed} and {adjacent_speed}"
                )
        if violations:
            raise UnsupportedSpeedCombinationError(
                "Speed flip is not supported due to the following violations:\n"
                + "\n".join(violations)
            )

    def _get_51t_adjacent_port(self, port: str) -> str:
        pim, slot, num = port.split("/")
        if num == "1":
            return f"{pim}/{slot}/5"
        return f"{pim}/{slot}/1"


# =============================================================================
# CONCRETE STEP RUNTIME CLASSES (migrated from internal/steps/)
# =============================================================================

_WEDGE_POWER_CMD: str = "/usr/local/bin/wedge_power.sh"
_BOOT_ID_CMD: str = "cat /proc/sys/kernel/random/boot_id"
_REBOOT_VERIFY_TIMEOUT_S: int = 900
_REBOOT_VERIFY_INTERVAL_S: int = 10


def _bmc_hostname(hostname: str) -> str:
    """``<short>-oob.<domain>``, the BMC naming the OSS BMC helper also uses."""
    short, _, domain = hostname.partition(".")
    return f"{short}-oob.{domain}" if domain else f"{short}-oob"


class SystemRebootStep(StepBase[taac_types.SystemRebootInput]):
    STEP_NAME = taac_types.StepName.SYSTEM_REBOOT_STEP

    async def run(
        self,
        input: taac_types.SystemRebootInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        start_time = time.time()
        sleep_time_after_reboot = params.get("sleep_time_after_reboot", 0)
        boot_id_before = await self._async_read_boot_id() if self.is_fboss else None
        modules_before = None
        if _is_eos_driver(self.driver):
            # A reloaded EOS chassis answers SSH minutes before its linecards boot.
            # pyre-ignore
            modules_before = await self.driver.async_get_ok_modules()
        if input.trigger == taac_types.SystemRebootTrigger.FULL_SYSTEM_REBOOT:
            await self.driver.async_full_system_reboot()
            self.logger.info(
                f"Sleeping 120 seconds for {self.device.name} to gracefully shut down..."
            )
            await asyncio.sleep(120)
        elif (
            input.trigger == taac_types.SystemRebootTrigger.BMC_POWER_RESET
            and self.is_fboss
        ):
            # `reset -s` power-cycles the whole chassis; bare `reset` is microserver-only.
            await self._async_run_bmc_reset(f"{_WEDGE_POWER_CMD} reset -s")
        elif (
            input.trigger == taac_types.SystemRebootTrigger.BMC_MICROSERVER_ONLY_RESET
            and self.is_fboss
        ):
            await self._async_run_bmc_reset(f"{_WEDGE_POWER_CMD} reset")
        elif (
            input.trigger == taac_types.SystemRebootTrigger.BMC_POWER_RESET
            and _is_eos_driver(self.driver)
        ):
            # EOS has no BMC; `reload power` is its whole-chassis power cycle.
            # pyre-ignore
            await self.driver.async_power_cycle_reload()
            self.logger.info(
                f"Sleeping 120 seconds for {self.device.name} to power off..."
            )
            await asyncio.sleep(120)
        else:
            # Waiting for ping and SSH would pass without any reboot.
            raise NotImplementedError(
                f"{input.trigger.name} is not supported on {self.device.name}"
            )
        if sleep_time_after_reboot > 0:
            self.logger.info(
                f"Waiting for {sleep_time_after_reboot} seconds after reboot"
            )
            await asyncio.sleep(sleep_time_after_reboot)

        self.logger.info(f"Waiting for {self.device.name} to be pingable...")
        use_ipv6 = params.get("use_ipv6", True)
        if TAAC_OSS:
            # Only the OSS helper takes use_ipv6; netcastle's always pings v6.
            # pyre resolves wait_for_ping_reachable to the netcastle binding
            # above, so it cannot see the OSS signature on this branch.
            await convert_to_async(
                wait_for_ping_reachable,
                ssh_entity=self.device.name,
                use_ipv6=use_ipv6,  # pyre-ignore[28]
            )
        else:
            await convert_to_async(wait_for_ping_reachable, ssh_entity=self.device.name)
        self.logger.info(
            f"{self.device.name} is pingable {time.time() - start_time} seconds after {input.trigger.name}"
        )
        self.logger.info("Waiting for device to be ssh-able...")
        await self.driver.wait_for_ssh_reachable()
        self.logger.debug(
            f"{self.device.name} is ssh-able {time.time() - start_time} seconds after {input.trigger.name}"
        )
        if modules_before is not None:
            # pyre-ignore
            await self.driver.async_wait_for_modules_ok(modules_before)
        if boot_id_before is not None:
            await self._async_wait_for_new_boot_id(
                boot_id_before,
                start_time,
                input.trigger,
                params.get("reboot_verify_timeout", _REBOOT_VERIFY_TIMEOUT_S),
            )

    async def _async_read_boot_id(self) -> str:
        boot_id = (await self.driver.async_run_cmd_on_shell(_BOOT_ID_CMD)).strip()
        if not boot_id:
            raise RuntimeError(f"{self.device.name} returned an empty boot_id")
        return boot_id

    async def _async_run_bmc_reset(self, cmd: str) -> None:
        if lab_ssh_transport_enabled():
            # The lab-ssh daemon authenticates to the BMC with the caller's
            # certificate; the hwcontrol path needs a Rotor password instead.
            bmc = _bmc_hostname(self.device.name)
            result = await lab_ssh_async_exec(
                host=bmc, command=cmd, timeout_sec=60, username="root"
            )
            # The daemon encodes remote BMC SSH disconnects as exit -1;
            # local daemon/RPC errors still propagate from lab_ssh_async_exec.
            # A real non-zero command exit status is a failure.
            if result.exit_code > 0:
                raise RuntimeError(
                    f"BMC command {cmd!r} failed on {bmc} (exit {result.exit_code}): "
                    f"{result.stderr or result.stdout}"
                )
            self.logger.info(
                f"BMC command {cmd!r} on {bmc}: exit {result.exit_code}, "
                f"output {result.stdout.strip()!r}"
            )
            return
        try:
            output = run_bmc_cmd_hwcontrol(
                self.device.name, cmd, log_function=self.logger.warning
            )
            self.logger.info(f"BMC command {cmd!r} returned {output!r}")
        except (
            EOFError,
            OSError,
            paramiko.SSHException,
            RuntimeError,
        ) as e:
            self.logger.info(
                f"BMC command {cmd!r} raised {type(e).__name__} "
                f"(expected post-reboot disconnect): {e}"
            )

    async def _async_wait_for_new_boot_id(
        self,
        boot_id_before: str,
        start_time: float,
        trigger: taac_types.SystemRebootTrigger,
        timeout: int,
    ) -> None:
        """Fail unless the device came back with a new kernel boot ID.

        Ping and SSH cannot tell a reboot from a reset that never happened: a
        host that stayed up answers both at once. The BMC helper also returns
        an empty result instead of raising when it cannot run the command.
        """
        deadline = start_time + timeout
        last_error = None
        while True:
            try:
                boot_id = await self._async_read_boot_id()
            except Exception as e:
                # Down, or not serving SSH yet, partway through the reboot.
                last_error = e
            else:
                if boot_id and boot_id != boot_id_before:
                    self.logger.info(
                        f"{self.device.name} rebooted: boot_id {boot_id_before} -> "
                        f"{boot_id} ({time.time() - start_time:.0f}s after "
                        f"{trigger.name})"
                    )
                    return
                last_error = None
            if time.time() >= deadline:
                break
            await asyncio.sleep(_REBOOT_VERIFY_INTERVAL_S)
        raise RuntimeError(
            f"{self.device.name} did not reboot after {trigger.name}: no new "
            f"boot_id within {timeout}s (before: {boot_id_before})"
            + (f"; last error: {last_error}" if last_error else "")
        )


class InjectRoutesStep(StepBase[taac_types.BaseInput]):
    STEP_NAME = taac_types.StepName.INJECT_ROUTES_STEP

    async def run(
        self, input: taac_types.BaseInput, params: t.Dict[str, t.Any]
    ) -> None:
        hostname = params["hostname"]
        port = params.get("port", None)
        start_ipv4s = params.get("start_ipv4s", [])
        start_ipv6s = params.get("start_ipv6s", [])
        count = params.get("count", 1)
        step_param = params.get("step", 1)
        local_link = params.get("local_link", {})
        other_link = params.get("other_link", {})
        mask = params.get("mask", -1)
        action = params.get("action", "inject")
        duration = params.get("duration", None)
        frequency = params.get("frequency", None)
        delete_count = params.get("delete_count", 0)
        sequential = params.get("sequential", None)
        update_count = params.get("update_count", -1)

        route_manager = OpenRRouteManager(logger=self.logger)
        try:
            await route_manager.execute_route_action_openr(
                hostname=hostname,
                action=action,
                start_ipv4s=start_ipv4s,
                start_ipv6s=start_ipv6s,
                local_link=local_link,
                other_link=other_link,
                count=count,
                step=step_param,
                mask=mask,
                port=port,
                duration=duration,
                frequency=frequency,
                delete_count=delete_count,
                sequential=sequential,
                update_count=update_count,
            )
        except Exception as e:
            self.add_failure(str(e))
        self.raise_failure_if_exists()


class ValidationStep(StepBase[taac_types.ValidationInput]):
    STEP_NAME = taac_types.StepName.VALIDATION_STEP

    async def _run(
        self,
        input: taac_types.ValidationInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        try:
            await super()._run(input, params)
        except (TestbedError, TestCaseFailure) as e:
            raise e

    async def run(  # noqa: C901
        self,
        input: taac_types.ValidationInput,
        params: t.Dict[str, t.Any],
    ) -> None:
        if input.stage == taac_types.ValidationStage.PRE_TEST:
            exception_cls = TestbedError
        elif (
            input.stage == taac_types.ValidationStage.POST_TEST
            or params.get("fail_on_failure", False)
        ):
            exception_cls = TestCaseFailure
        else:
            exception_cls = None
        all_check_results = []
        all_check_device_names = []
        all_check_ids = []
        # --skip-health-checks (TAAC_SKIP_HEALTH_CHECKS): drop checks by name at
        # every stage. For checks a config requests but that cannot run in this
        # environment -- e.g. DRAIN_STATE_CHECK needs the Meta-only LocalDrainer
        # client -- so the config's check list stays untouched. Skips are logged
        # individually: a silently-dropped check reads as a pass in the summary.
        _skip_names = {
            n.strip().upper()
            for n in os.environ.get("TAAC_SKIP_HEALTH_CHECKS", "").split(",")
            if n.strip()
        }
        priority_to_hcs = defaultdict(list)
        for check in input.point_in_time_checks:
            if _skip_names and check.name.name in _skip_names:
                self.logger.warning(
                    f"Skipping health check {check.name.name} on "
                    f"{self.device.name} -- requested via --skip-health-checks. "
                    f"This check is NOT being evaluated."
                )
                continue
            check_impl = NAME_TO_POINT_IN_TIME_HEALTH_CHECK[check.name]
            check_priority = check.priority or check_impl.DEFAULT_PRIORITY
            priority_to_hcs[check_priority].append(check)
        priority_to_hcs = dict(sorted(priority_to_hcs.items()))

        for priority, checks in priority_to_hcs.items():
            check_names = [c.name.name for c in checks]
            self.logger.info(
                f"Running {len(checks)} check(s) at priority {priority}: {check_names}"
            )
            checks_to_run = []
            for check in checks:
                check_impl = NAME_TO_POINT_IN_TIME_HEALTH_CHECK[check.name]
                check_impl_obj = check_impl(self.logger, self.ixia)
                input_struct = HEALTH_CHECK_NAME_TO_INPUT[check.name]
                check_input = (
                    json_to_thrift(check.input_json, input_struct)
                    if check.input_json
                    else None
                )
                default_input = input_struct()
                check_params = self.parameter_evaluator.evaluate(check.check_params)
                if issubclass(check_impl, AbstractIxiaHealthCheck):
                    if not self.ixia:
                        self.logger.info(
                            f"Ixia setup not found. Skipping Ixia health check {check.name}"
                        )
                        continue
                    checks_to_run.append(
                        (
                            check_impl_obj.run_wrapper(
                                # pyrefly: ignore [bad-argument-type]
                                self.ixia,
                                check_input,
                                default_input,
                                check_params,
                            ),
                            [self.device],
                        )
                    )
                elif issubclass(check_impl, AbstractDeviceHealthCheck):
                    devices = (
                        self.topology.devices
                        if (check.check_scope or check_impl.CHECK_SCOPE)
                        == hc_types.Scope.TOPOLOGY
                        else [self.device]
                    )
                    checks_to_run.extend(
                        [
                            (
                                check_impl(self.logger, self.ixia).run_wrapper(
                                    device, check_input, default_input, check_params
                                ),
                                [device],
                            )
                            for device in devices
                        ]
                    )
                elif issubclass(check_impl, AbstractTopologyHealthCheck):
                    checks_to_run.append(
                        (
                            check_impl_obj.run_wrapper(
                                # pyrefly: ignore [bad-argument-type]
                                self.topology,
                                check_input,
                                default_input,
                                check_params,
                            ),
                            self.topology.devices,
                        )
                    )
            check_results = await asyncio.gather(
                *[check_to_run[0] for check_to_run in checks_to_run],
            )
            for check_result, devices in zip(
                check_results, [check_to_run[1] for check_to_run in checks_to_run]
            ):
                test_result = await async_write_test_result(
                    self.test_case_name,
                    devices=devices,
                    test_status=check_result.status,
                    start_time=self.test_case_start_time,
                    check_name=check_result.name.name,
                    check_stage=input.stage,
                    message=check_result.message,
                )
                self.test_case_results.append(test_result)
            failed_checks = self.check_failure(check_results)
            if failed_checks and input.fail_fast and exception_cls:
                raise exception_cls(
                    f"Health check(s) {[check.name for check in failed_checks]} failed."
                )
            for check_result, check_to_run in zip(check_results, checks_to_run):
                all_check_results.append(check_result)
                devices = check_to_run[1]
                all_check_device_names.append(", ".join(d.name for d in devices))

            for check in checks:
                all_check_ids.append(getattr(check, "check_id", None))

        stage_name = input.stage.name if input.stage else "HEALTH CHECK"
        summary_results = []
        for result, device_name, check_id in zip(
            all_check_results, all_check_device_names, all_check_ids
        ):
            status_str = result.status.name if result.status else "UNKNOWN"
            if status_str in ("PASS", "PASSED", "SUCCESS"):
                display_status = "PASS"
            elif status_str in ("FAIL", "FAILED", "FAILURE"):
                display_status = "FAIL"
            else:
                display_status = status_str
            msg = result.message or ""
            if "\n" in msg:
                msg = msg.split("\n")[0]
            check_display = result.name.name
            if check_id and result.name == hc_types.CheckName.GENERIC_ODS_CHECK:
                check_display = f"{check_display} ({check_id})"
            summary_results.append(
                {
                    "check_name": f"{device_name}: {check_display}",
                    "status": display_status,
                    "message": msg[:60],
                }
            )
        log_results_table(
            title=f"{stage_name} HEALTH CHECK RESULTS",
            results=summary_results,
            logger=self.logger,
        )

        failed_checks = self.check_failure(all_check_results)
        if failed_checks and exception_cls:
            raise exception_cls(
                f"Health check(s) {[check.name for check in failed_checks]} failed."
            )

    def check_failure(
        self, check_results: t.List[hc_types.HealthCheckResult]
    ) -> t.List[hc_types.HealthCheckResult]:
        return [
            check_result
            for check_result in check_results
            if check_result.status in FAILED_HC_STATUSES
        ]

    async def log_to_scuba(
        self,
        hostname: str,
        hc_obj: AbstractDeviceHealthCheck,
        check_result: hc_types.HealthCheckResult,
    ) -> None:
        if not hc_obj.__class__.LOG_TO_SCUBA:
            return
        fboss_versions = await async_get_fboss_versions(hostname)
        sample = Sample()
        sample.addTimestamp(ScubaData.TIME_COLUMN, int(time.time()))
        sample.addNormalValue("hostname", hostname)
        sample.addNormalValue("check_name", hc_obj.__class__.__name__)
        sample.addNormalValue("check_status", check_result.status.name)
        relevant_activities = [
            "fboss_qsfp_service",
            "fboss_agent",
            "fboss_bgp",
            "fboss_fsdb",
        ]
        for version in fboss_versions:
            if version.activity in relevant_activities:
                sample.addNormalValue(version.activity, str(version.versions.current))
        data_to_log_json = json.dumps(hc_obj.data_to_log)
        sample.addNormalValue("additional_data", data_to_log_json)
        with ScubaData(TAAC_HEALTH_CHECK_SCUBA_TABLE) as scubadata:
            try:
                scubadata.add_sample(sample)
            except Exception as ex:
                self.logger.error(f"Error logging result to scuba: {ex}")


# =============================================================================
# FILE-LOCAL HELPERS PROMOTED TO CENTRAL (Phase 7-B30)
# Previously file-local underscore-private helpers in test configs / playbooks.
# Centralized here for discoverability per the step-helper centralization mandate.
# =============================================================================


def create_lag_cleanup_steps(
    all_member_interfaces: t.List[str],
    interface_flap_method: taac_types.InterfaceFlapMethod = taac_types.InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE,
    link_up_wait_s: int = DEFAULT_LINK_UP_WAIT_S,
) -> t.List[Step]:
    """Build the teardown step list for a LAG / port-channel test.

    Returns four steps in order: (1) wait for the agent to reach its configured
    state, (2) re-enable every interface in `all_member_interfaces`, (3) give
    the links time to come up, then (4) verify the port-channel is
    operationally UP. Use as the tail of any playbook that flapped LAG members
    so the testbed is left in a clean state.

    After a coldboot the agent can stay unconfigured for minutes. Cleanup is
    the only phase guaranteed to run when a stage aborts, so it carries the
    wait: without it the re-enable is issued at a device that cannot accept it
    and the next playbook inherits a down port-channel.

    Args:
        port_channel_name: Name of the port-channel interface to verify.
        all_member_interfaces: All physical members of the port-channel
            that should be re-enabled.
        link_up_wait_s: Seconds to wait after enabling before asserting state.

    Returns:
        A list of four `Step`s — `SERVICE_CONVERGENCE_STEP`,
        `INTERFACE_FLAP_STEP`, `LONGEVITY_STEP` and
        `VERIFY_PORT_OPERATIONAL_STATE` — ready to inline into a teardown stage.
    """
    return [
        create_service_convergence_step(
            services=[taac_types.Service.AGENT, taac_types.Service.BGP], timeout=300
        ),
        create_interface_flap_step(
            enable=True,
            interfaces=all_member_interfaces,
            interface_flap_method=interface_flap_method,
        ),
        create_longevity_step(duration=link_up_wait_s),
        create_verify_port_operational_state_step(
            interfaces=all_member_interfaces, operational_state=True
        ),
    ]


def create_lag_permanent_cleanup_steps() -> list[taac_types.Step]:
    """Restore a LAG test that disabled members via the permanent patcher.

    The convergence wait comes first for the same reason as in
    `create_lag_cleanup_steps`: cleanup is the only phase guaranteed to run
    when a stage aborts, and after a coldboot the patcher cannot be
    unregistered — nor the box handed to the next playbook — until the agent
    and BGP are back.
    """
    return [
        create_service_convergence_step(
            services=[taac_types.Service.AGENT, taac_types.Service.BGP], timeout=300
        ),
        create_unregister_patcher_step(
            patcher_name="permanently_disable_interface_patcher", config_name="agent"
        ),
    ]


def create_port_speed_validation_step(
    health_check_params: t.Dict[str, t.Any],
) -> Step:
    """Build a validation step around the PORT_SPEED_CHECK health check.

    Wraps `create_port_speed_check` in a `VALIDATION_STEP` so it can be
    dropped into a stage's mid-test verification slot. Used by speed-flip
    test configs to assert that ports are operating at the expected
    line rate after a speed-toggle event.

    Args:
        health_check_params: Raw dict passed verbatim to
            `create_port_speed_check`. Typically contains the target
            interfaces and expected speeds (Gbps).

    Returns:
        A `Step` with `step_name=StepName.VALIDATION_STEP` running
        `PORT_SPEED_CHECK`.
    """
    from taac.health_checks.healthcheck_definitions import (
        create_port_speed_check,
    )

    return create_validation_step(
        point_in_time_checks=[create_port_speed_check(health_check_params)],
    )


def create_best_path_baseline_step(
    device_name: str,
    churn_prefix_patterns: t.List[str],
    max_probes: int = 50,
) -> Step:
    """Snapshot pre-churn best-path selections for later comparison.

    Runs the `verify_best_path_changes` task in `baseline` mode, sampling
    up to `max_probes` BGP best-paths matching `churn_prefix_patterns`
    on the DUT and stashing them in shared task state. Pair with
    `create_best_path_verify_step` (run after churn) to assert the
    expected fraction of best-paths actually changed. Used in
    best-path-eval test configs.

    Args:
        device_name: Hostname of the DUT to probe.
        churn_prefix_patterns: List of prefix patterns whose best-paths
            should be sampled (typically the prefix groups under churn).
        max_probes: Cap on the number of prefixes sampled. Default 50.

    Returns:
        A `Step` with `step_name=StepName.RUN_TASK_STEP` invoking
        `verify_best_path_changes` in baseline mode.
    """
    return create_run_task_step(
        task_name="verify_best_path_changes",
        params_dict={
            "hostname": device_name,
            "mode": "baseline",
            "churn_patterns": churn_prefix_patterns,
            "max_probes": max_probes,
        },
        description="Capture best-path baseline before churn",
    )


def create_best_path_verify_step(
    device_name: str,
    churn_prefix_patterns: t.List[str],
    max_probes: int = 50,
    min_changed_ratio: float = 0.3,
) -> Step:
    """Assert at least `min_changed_ratio` of best-paths changed post-churn.

    Counterpart to `create_best_path_baseline_step`. Re-samples the same
    prefix set, compares against the baseline, and fails if fewer than
    `min_changed_ratio` of the probed best-paths changed (which would
    indicate the churn step did not actually move best-path selection,
    e.g. because LOCAL_PREF / MED churn was clamped). Used in
    best-path-eval test configs.

    Args:
        device_name: Hostname of the DUT to probe.
        churn_prefix_patterns: Same prefix patterns used in the
            baseline step.
        max_probes: Cap on the number of prefixes sampled. Default 50.
        min_changed_ratio: Minimum fraction of probes that must show a
            different best-path post-churn for the step to pass.
            Default 0.3 (30%).

    Returns:
        A `Step` with `step_name=StepName.RUN_TASK_STEP` invoking
        `verify_best_path_changes` in verify mode.
    """
    return create_run_task_step(
        task_name="verify_best_path_changes",
        params_dict={
            "hostname": device_name,
            "mode": "verify",
            "churn_patterns": churn_prefix_patterns,
            "max_probes": max_probes,
            "min_changed_ratio": min_changed_ratio,
        },
        description="Verify best paths changed after churn",
    )


def create_cte_ucmp_custom_step(
    action: str,
    target_community: str,
    dc_asns: t.List[int],
    peers_per_dc: int,
    weight_min: int = 1,
    weight_max: int = 5,
) -> Step:
    """Apply random per-peer UCMP weights for CTE UCMP stand-alone tests.

    Dispatches to the `UcmpRandomWeightCustomStep` custom step which
    walks each DC's peers and assigns each a random weight in
    `[weight_min, weight_max]`, scoped to routes carrying
    `target_community`. Used in CTE UCMP stand-alone tests (i.e.
    without the broader DC-bring-up scaffolding) to exercise weight
    propagation under non-uniform per-peer weights.

    Args:
        action: Operation tag forwarded to the custom step (e.g. `set`,
            `unset`, `randomize`).
        target_community: BGP community whose routes the weights apply to.
        dc_asns: List of DC ASNs to iterate over.
        peers_per_dc: Number of peers per DC the step expects.
        weight_min: Inclusive lower bound for random weight selection
            (default 1).
        weight_max: Inclusive upper bound for random weight selection
            (default 5).

    Returns:
        A `Step` with `step_name=StepName.CUSTOM_STEP` dispatching to
        `UcmpRandomWeightCustomStep`.
    """
    return create_custom_step(
        params_dict={
            "custom_step_name": "UcmpRandomWeightCustomStep",
            "step_params": {
                "action": action,
                "target_community": target_community,
                "dc_asns": dc_asns,
                "peers_per_dc": peers_per_dc,
                "weight_min": weight_min,
                "weight_max": weight_max,
            },
        },
        description=f"UCMP stand-alone: {action}",
    )


def create_ucmp_zero_bestpath_dc_step(
    target_prefix: str,
    target_community: str,
    options: t.Dict[int, t.Tuple[t.List[t.Dict[str, int]], t.Dict[str, t.Any]]],
    jq_var_key: str,
    allow_zero_weight_pruning: bool = True,
    divide_weights_by_matching_path_count: bool = True,
) -> Step:
    """Set the weight of the DC holding the VIP bestpath to 0.

    Dispatches to the `UcmpZeroBestpathDcCustomStep` custom step, which
    reads the bestpath of `target_prefix` from the BGP RIB, pushes the
    policy of the matching option, and stores that option's expected values
    in `jq_vars[jq_var_key]` for checks built with the same `jq_var_key`.
    Used when BGP tie-breaking decides which DC holds the bestpath.

    Args:
        target_prefix: VIP prefix, e.g. "2402:db00:1100::/64".
        target_community: VIP community, e.g. "65441:260".
        options: Per DC ASN, the `as_path_weights` to push (that DC at 0)
            and the expected values to store.
        jq_var_key: jq_vars key the checks read the expected values from.
        allow_zero_weight_pruning: Written to the policy (default True).
        divide_weights_by_matching_path_count: Written to the policy
            (default True).

    Returns:
        A `Step` with `step_name=StepName.CUSTOM_STEP` dispatching to
        `UcmpZeroBestpathDcCustomStep`.
    """
    return create_custom_step(
        params_dict={
            "custom_step_name": "UcmpZeroBestpathDcCustomStep",
            "step_params": {
                "target_prefix": target_prefix,
                "target_community": target_community,
                "options": {
                    str(asn): {"as_path_weights": weights, "expected": expected}
                    for asn, (weights, expected) in options.items()
                },
                "jq_var_key": jq_var_key,
                "fallback_to_ecmp": False,
                "allow_zero_weight_pruning": allow_zero_weight_pruning,
                "divide_weights_by_matching_path_count": (
                    divide_weights_by_matching_path_count
                ),
            },
        },
        description="UCMP: set the bestpath DC to weight 0",
    )


def create_cte_ucmp_dynamic_rib_validation_step(
    target_community: str,
    target_prefix: str,
) -> Step:
    """Validate UCMP RIB weights against expected values resolved at runtime.

    Builds a `VALIDATION_STEP` wrapping `create_dynamic_bgp_rib_weight_check`
    which, unlike `create_ucmp_validation_step`, pulls the expected
    weight map from jq variables populated earlier in the playbook
    (e.g. by `create_cte_ucmp_custom_step` randomizing weights).
    Used in CTE UCMP stand-alone tests where expected weights are not
    known statically. CTE UCMP-specific.

    Args:
        target_community: BGP community whose routes should match.
        target_prefix: Specific prefix to validate the RIB weights for.

    Returns:
        A `Step` with `step_name=StepName.VALIDATION_STEP` running the
        dynamic RIB-weight health check.
    """
    from taac.health_checks.healthcheck_definitions import (
        create_dynamic_bgp_rib_weight_check,
    )

    return create_validation_step(
        point_in_time_checks=[
            create_dynamic_bgp_rib_weight_check(
                target_community=target_community,
                target_prefix=target_prefix,
            ),
        ],
        description="Verify UCMP RIB weights match expected (dynamic)",
    )


# =============================================================================
# CUSTOM STEP IMPLEMENTATIONS (registered by name via internal/steps/custom_step.py
# dispatch). These have STEP_NAME=CUSTOM_STEP and are constructed by the
# custom_step plugin host, not by the TaacRunner Step registry directly.
# =============================================================================

_DSF_SLEEP_TIME_AFTER_PORT_UPDATE = 60
_DSF_PORT_BATCH_SIZE = 3
_DSF_PORT_BATCH_DELAY = 5  # seconds between batches to avoid FBOSS agent rate limiting


class VerifyDsfMinLinkCustomStep(StepBase[taac_types.CustomStepInput]):
    """Verify FSDB session state and DSF drain state based on number of enabled fabric links on a RDSW."""

    STEP_NAME = taac_types.StepName.CUSTOM_STEP

    def __init__(self, step_obj: StepBase) -> None:
        for k, v in step_obj.__dict__.items():
            setattr(self, k, v)
        self.name = "test_dsf_min_link"
        self.fdsw_drivers = {}

    async def _set_ports_state(self, driver, ports: list[str], enable: bool) -> None:
        """Enable/disable ports in batches to avoid FBOSS agent rate limiting."""
        for i in range(0, len(ports), _DSF_PORT_BATCH_SIZE):
            batch = ports[i : i + _DSF_PORT_BATCH_SIZE]
            await driver.async_enable_ports_via_ssh(batch, enable)
            if i + _DSF_PORT_BATCH_SIZE < len(ports):
                await asyncio.sleep(_DSF_PORT_BATCH_DELAY)

    async def run(
        self, input: taac_types.CustomStepInput, params: t.Dict[str, t.Any]
    ) -> None:
        pass

    async def verify_at_and_below_min_links_to_remain(self) -> None:  # noqa: C901
        """Verify correct DSF state for threshold minLinksToRemain on a RDSW."""
        failures = []
        min_links_to_remain, min_links_to_join = await self._get_min_link_count()

        if min_links_to_remain <= 1:
            self.logger.warning(
                f"minLinksToRemainInVOQDomain is set to {min_links_to_remain}. Cannot go to DSF drain state 'DRAINED' "
            )
            return

        enabled_fabric_links, all_ports = await self._find_enabled_fabric_links()

        if len(enabled_fabric_links) < min_links_to_remain:
            self.logger.warning(
                f"Not enough enabled fabric links ({len(enabled_fabric_links)}) to test. "
                f"Need at least {min_links_to_remain} to perform the test."
            )
            return

        self.logger.debug(
            f"""minLinksToRemainInVOQDomain: {min_links_to_remain},
            minLinksToJoinVOQDomain: {min_links_to_join},
            num_enabled_fabric_links: {len(enabled_fabric_links)},
            enabled_fabric_links: {enabled_fabric_links}"""
        )

        if min_links_to_remain % 2 == 0:
            disable_idx = min_links_to_remain
        else:
            disable_idx = min_links_to_remain + 1

        ports_to_disable = all_ports[disable_idx:]
        enabled_ports = all_ports[:disable_idx]

        await self._set_ports_state(self.driver, ports_to_disable, False)
        await asyncio.sleep(_DSF_SLEEP_TIME_AFTER_PORT_UPDATE)
        self.logger.debug(
            f"Threshhold to remain in connection is {min_links_to_remain} and {len(enabled_ports)} ports are enabled: {enabled_ports}"
        )

        matched, msg = await self._verify_dsf_state(
            SwitchDrainState.UNDRAINED, DsfSessionState.ESTABLISHED, min_links_to_remain
        )
        if not matched:
            failures.append(msg)

        num_ports_to_disable = 2 if min_links_to_remain % 2 != 0 else 1
        self.logger.debug(f"Disabling port(s): {enabled_ports[num_ports_to_disable:]}")

        await self._set_ports_state(
            self.driver, enabled_ports[num_ports_to_disable:], False
        )
        await asyncio.sleep(_DSF_SLEEP_TIME_AFTER_PORT_UPDATE)

        matched, msg = await self._verify_dsf_state(
            SwitchDrainState.DRAINED, DsfSessionState.CONNECT, min_links_to_remain - 1
        )
        if not matched:
            failures.append(msg)

        disabled_ports = enabled_ports[num_ports_to_disable:] + ports_to_disable
        enabled_ports = enabled_ports[:num_ports_to_disable]

        ports_to_enable = disabled_ports[:2]
        disabled_ports = disabled_ports[2:]
        fdsw_devices_ports_to_disable = [
            enabled_fabric_links[port] for port in ports_to_enable
        ]
        enabled_ports = enabled_ports + ports_to_enable

        await self._set_ports_state(self.driver, ports_to_enable, True)
        await self._update_fdsw_devices_ports(
            fdsw_devices_ports_to_disable, enable=False
        )
        await asyncio.sleep(_DSF_SLEEP_TIME_AFTER_PORT_UPDATE)

        matched, msg = await self._verify_dsf_state(
            SwitchDrainState.DRAINED, DsfSessionState.CONNECT, min_links_to_remain - 1
        )
        if not matched:
            failures.append(msg)

        await self._set_ports_state(self.driver, disabled_ports, True)
        await self._update_fdsw_devices_ports(
            fdsw_devices_ports_to_disable, enable=True
        )
        await asyncio.sleep(_DSF_SLEEP_TIME_AFTER_PORT_UPDATE)

        matched, msg = await self._verify_dsf_state(
            SwitchDrainState.UNDRAINED,
            DsfSessionState.ESTABLISHED,
            len(enabled_fabric_links),
        )
        if not matched:
            failures.append(msg)

        if failures:
            raise TestCaseFailure("\n".join(failures))

    async def verify_below_and_at_min_links_to_join(self) -> None:  # noqa: C901
        """Verify correct DSF state for threshold minLinksToJoin on a RDSW."""
        failures = []
        min_links_to_remain, min_links_to_join = await self._get_min_link_count()

        if min_links_to_remain == 1:
            self.logger.warning(
                "minLinksToRemainInVOQDomain is set to 1. Cannot go to DSF drain state 'DRAINED' "
            )
            return

        _, all_ports = await self._find_enabled_fabric_links()

        self.logger.debug(
            f"""minLinksToRemainInVOQDomain: {min_links_to_remain},
            minLinksToJoinVOQDomain: {min_links_to_join},
            num_enabled_fabric_links: {len(all_ports)},
            enabled_fabric_links: {all_ports}"""
        )

        if len(all_ports) < min_links_to_join:
            self.logger.warning(
                f"Not enough enabled fabric links ({len(all_ports)}) to test. "
                f"Need at least {min_links_to_join} to perform the test."
            )
            return

        ports_to_disable = all_ports[min_links_to_remain - 1 :]

        await self._set_ports_state(self.driver, ports_to_disable, False)
        await asyncio.sleep(_DSF_SLEEP_TIME_AFTER_PORT_UPDATE)
        self.logger.debug(f"Disabled ports: {ports_to_disable}")

        matched, msg = await self._verify_dsf_state(
            SwitchDrainState.DRAINED, DsfSessionState.CONNECT, min_links_to_remain - 1
        )
        if not matched:
            failures.append(msg)

        ports_to_enable = ports_to_disable[: min_links_to_join - min_links_to_remain]
        ports_disabled = ports_to_disable[min_links_to_join - min_links_to_remain :]

        await self._set_ports_state(self.driver, ports_to_enable, True)
        await asyncio.sleep(_DSF_SLEEP_TIME_AFTER_PORT_UPDATE)
        self.logger.debug(f"Enabled ports: {ports_to_enable}")

        matched, msg = await self._verify_dsf_state(
            SwitchDrainState.DRAINED, DsfSessionState.CONNECT, min_links_to_join - 1
        )
        if not matched:
            failures.append(msg)

        num_ports_to_enable = 2 if ((min_links_to_join % 2) != 0) else 1
        self.logger.debug(
            f"Enabling {num_ports_to_enable} more ports: {ports_disabled[:num_ports_to_enable]} so that we have {min_links_to_join} or more enabled links"
        )

        await self._set_ports_state(
            self.driver, ports_disabled[:num_ports_to_enable], True
        )
        ports_disabled = ports_disabled[num_ports_to_enable:]
        await asyncio.sleep(_DSF_SLEEP_TIME_AFTER_PORT_UPDATE)

        matched, msg = await self._verify_dsf_state(
            SwitchDrainState.UNDRAINED,
            DsfSessionState.ESTABLISHED,
            (
                (min_links_to_join + 1)
                if ((min_links_to_join % 2) != 0)
                else min_links_to_join
            ),
        )
        if not matched:
            failures.append(msg)

        await self._set_ports_state(self.driver, ports_disabled, True)
        await asyncio.sleep(_DSF_SLEEP_TIME_AFTER_PORT_UPDATE)

        if failures:
            raise TestCaseFailure("\n".join(failures))

    async def _get_min_link_count(self) -> t.Tuple[int, int]:
        # pyre-ignore[16]
        async with self.driver.async_agent_client as client:
            running_config = await client.getRunningConfig()
        config = json.loads(running_config)
        min_links_to_remain = config["sw"]["switchSettings"][
            "minLinksToRemainInVOQDomain"
        ]
        min_links_to_join = config["sw"]["switchSettings"]["minLinksToJoinVOQDomain"]
        assert min_links_to_remain <= min_links_to_join, (
            "minLinksToRemain must be <= minLinksToJoin"
        )
        return min_links_to_remain, min_links_to_join

    async def _find_enabled_fabric_links(  # noqa: C901
        self,
    ) -> t.Tuple[t.Dict[str, str], t.List[str]]:
        (
            rdsw_fabric_connectivity,
            fdsw_fabric_connectivity,
        ) = await self._get_cluster_fabric_connectivity()

        is_fdsw_drained = {}
        for fdsw_name in fdsw_fabric_connectivity:
            is_fdsw_drained[fdsw_name] = await self._check_if_device_drained(fdsw_name)

        enabled_fabric_links = {}
        switch_id_to_port_mapping = defaultdict(list)
        for rdsw_port, connection_info in rdsw_fabric_connectivity.items():
            if connection_info.isAttached:
                fdsw_name = connection_info.switchName
                fdsw_port_name = connection_info.portName

                if fdsw_name in fdsw_fabric_connectivity:
                    fdsw_connections = fdsw_fabric_connectivity[fdsw_name]
                    fdsw_connection_info = fdsw_connections[fdsw_port_name]

                    if (
                        not is_fdsw_drained[fdsw_name]
                        and fdsw_connection_info.isAttached
                        and fdsw_connection_info.switchName == self.hostname
                        and fdsw_connection_info.portName == rdsw_port
                    ):
                        enabled_fabric_links[rdsw_port] = (
                            f"{fdsw_name}:{fdsw_port_name}"
                        )
                        switch_id_to_port_mapping[connection_info.switchId].append(
                            rdsw_port
                        )

        list_of_ports = [
            item
            for key in sorted(switch_id_to_port_mapping)
            for item in switch_id_to_port_mapping[key]
        ]
        self.logger.info(f"Enabled fabric links: {enabled_fabric_links}")
        return enabled_fabric_links, list_of_ports

    async def _check_if_device_drained(self, fdsw_name: str) -> bool:
        driver = self.fdsw_drivers[fdsw_name]
        is_switch_drained = await driver.async_is_switch_drained()
        dsf_drain_state = await driver.async_get_actual_switch_drain_state()
        is_drained = is_switch_drained or any(
            drain_state != SwitchDrainState.UNDRAINED
            for drain_state in dsf_drain_state.values()
        )
        return is_drained

    async def _get_cluster_fabric_connectivity(
        self,
    ) -> t.Tuple[t.Dict, t.Dict]:
        # pyre-ignore[16]
        switch_id_mapping = await self.driver.async_get_dsf_cluster_switch_id_mapping()
        fdsw_names = [
            hostname
            for hostname in switch_id_mapping.values()
            if hostname.startswith("fdsw") and hostname in self.topology.device_names
        ]
        # pyre-ignore[16]
        rdsw_fabric_connectivity = await self.driver.async_get_fabric_connectivity()
        fdsw_fabric_connectivity = {}
        for fdsw_name in fdsw_names:
            driver = await async_get_device_driver(fdsw_name)
            self.fdsw_drivers[fdsw_name] = driver
            fdsw_fabric_connectivity[
                fdsw_name
                # pyrefly: ignore [missing-attribute]
            ] = await driver.async_get_fabric_connectivity()
        return rdsw_fabric_connectivity, fdsw_fabric_connectivity

    async def _update_fdsw_devices_ports(
        self, fdsw_devices_ports: list[str], enable: bool
    ):
        for fdsw_device_port in fdsw_devices_ports:
            fdsw_device_name, fdsw_port = fdsw_device_port.split(":")
            await self._set_ports_state(
                self.fdsw_drivers[fdsw_device_name], [fdsw_port], enable
            )

    async def _verify_dsf_state(
        self,
        expected_drain_state: SwitchDrainState,
        expected_session_state: DsfSessionState,
        num_enabled_links: int,
    ) -> t.Tuple[bool, str]:
        matched = True
        msg = ""

        # pyre-ignore[16]
        drain_states = await self.driver.async_get_actual_switch_drain_state()
        assert len(drain_states) == 1, (
            f"Expected exactly one drain state entry, got {len(drain_states)}"
        )
        self.logger.debug(f"Drain states: {drain_states}")

        drain_state = next(iter(drain_states.values()))
        if drain_state != expected_drain_state:
            matched = False
            msg = (
                f"With {num_enabled_links=}, expected switch to be in {expected_drain_state} state, "
                f"but got {drain_state}. "
            )

        # pyre-ignore[16]
        dsf_sessions = await self.driver.async_get_dsf_sessions()
        self.logger.debug(f"FSDB sessions: {dsf_sessions}")

        for session in dsf_sessions:
            if session.state != expected_session_state:
                matched = False
                remote_rdsw = session.remoteName.split("::")[0]
                msg += (
                    f"With {num_enabled_links=}, expected FSDB session to {remote_rdsw} to be in {expected_session_state} state, "
                    f"but got {session.state}. "
                )

        if matched:
            self.logger.debug(
                f"With {num_enabled_links=}, successfully verified that DSF drain state is in {expected_drain_state} and FSDB sessions are in {expected_session_state}"
            )

        return matched, msg


def create_fpf_bgp_prefix_injection_step(
    devices: t.List[str],
    prefix_base: str = "5000:dd::/64",
    count: int = 1,
    increment_step: str = "0:0:1::",
    community_list: t.Optional[str] = None,
    communities: t.Optional[t.List[str]] = None,
    extra_communities: t.Optional[t.List[str]] = None,
    batch_size: t.Optional[int] = None,
    withdraw_only: bool = False,
    description: t.Optional[str] = None,
) -> Step:
    """Inject or withdraw BGP prefixes on one or more FBOSS devices.

    See `steps/fpf_bgp_prefix_injection_step.py` for param semantics.
    """
    params: t.Dict[str, t.Any] = {
        "devices": devices,
        "prefix_base": prefix_base,
        "count": count,
        "increment_step": increment_step,
        "withdraw_only": withdraw_only,
    }
    if batch_size is not None:
        params["batch_size"] = batch_size
    if community_list is not None:
        params["community_list"] = community_list
    if communities is not None:
        params["communities"] = communities
    if extra_communities is not None:
        params["extra_communities"] = extra_communities
    return Step(
        name=StepName.FPF_BGP_PREFIX_INJECTION_STEP,
        step_params=Params(json_params=json.dumps(params)),
        description=description
        or f"Inject {count} BGP prefixes on {', '.join(devices)}",
    )


def create_fpf_continuous_collector_step(
    gtsws: t.List[str],
    hosts: t.List[str],
    subnet_prefix: str = "5000:dd::/32",
    poll_interval_sec: int = 5,
    collection_duration_sec: int = 720,
    lanes: t.Optional[t.List[int]] = None,
    fsdb_expected: int = 20000,
    bgp_expected: int = 20000,
    hrt_thresholds: t.Optional[t.Dict[int, int]] = None,
    trigger_delay_sec: int = 120,
    description: t.Optional[str] = None,
) -> Step:
    """Run three continuous-polling collectors (FSDB ribMap, HRT bulk, BGP RIB).

    See `steps/fpf_continuous_collector_step.py` for param semantics.
    """
    resolved_lanes = lanes if lanes is not None else [0, 1]
    params: t.Dict[str, t.Any] = {
        "gtsws": gtsws,
        "hosts": hosts,
        "subnet_prefix": subnet_prefix,
        "poll_interval_sec": poll_interval_sec,
        "collection_duration_sec": collection_duration_sec,
        "lanes": resolved_lanes,
        "fsdb_expected": fsdb_expected,
        "bgp_expected": bgp_expected,
        "hrt_thresholds": hrt_thresholds
        or {lane: fsdb_expected for lane in resolved_lanes},
        "trigger_delay_sec": trigger_delay_sec,
    }
    return Step(
        name=StepName.FPF_CONTINUOUS_COLLECTOR_STEP,
        step_params=Params(json_params=json.dumps(params)),
        description=description
        or f"Continuous collector ({collection_duration_sec}s, {len(gtsws)} GTSWs, {len(hosts)} hosts)",
    )


def create_rss_start_step(
    device_name: str,
    session_key: str,
    interval_seconds: float = 2.0,
    process_name: str = "bgpcpp",
    baseline_settle_max_seconds: float = 90.0,
    on_device: bool = False,
    keep_ondevice_log: bool = False,
    description: t.Optional[str] = None,
) -> Step:
    """START of an embeddable bgpcpp RSS delta bracket.

    Drop this at a settled point before the phase you want to characterize and
    pair it with ``create_rss_stop_step`` (same ``session_key``) after it. START
    waits for RSS to plateau (so the baseline is a SETTLED footprint, not a
    mid-startup snapshot), samples the baseline, and begins a background VmRSS
    sampler that runs across the sequential steps in between (for the peak).
    Reusable in ANY playbook.

    Args:
        device_name: DUT under test.
        session_key: unique id tying this START to its matching STOP.
        interval_seconds: sampling interval (default 2.0s). Honored on both
            paths: the DUT loop's sleep when ``on_device`` is set, the
            background sampler's interval otherwise.
        process_name: BGP++ process name (default "bgpcpp").
        baseline_settle_max_seconds: cap on the plateau wait before baselining
            (default 90.0); the wait ends early once RSS stops climbing.
        on_device: run the VmRSS sampler ON the DUT as a detached loop and
            retrieve its log in one read at STOP, instead of one FCR round trip
            per sample. The per-sample path measured 5.84s effective against a
            3.0s nominal interval on bag011. Also yields VmHWM. Left out of the
            serialized params when False so playbooks that have not opted in
            stay golden byte-equivalent.
        keep_ondevice_log: leave the DUT-side sampler log in place after STOP.
            Same byte-equivalence treatment as ``on_device``.
        description: optional step description override.
    """
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "bgp_rss_start",
        "hostname": device_name,
        "session_key": session_key,
        "interval_seconds": interval_seconds,
        "process_name": process_name,
        "baseline_settle_max_seconds": baseline_settle_max_seconds,
    }
    if on_device:
        params["on_device"] = on_device
    if keep_ondevice_log:
        params["keep_ondevice_log"] = keep_ondevice_log
    return Step(
        name=StepName.CUSTOM_STEP,
        step_params=Params(json_params=json.dumps(params)),
        description=(
            description or f"Start bgpcpp RSS delta sampling (session {session_key})"
        ),
    )


def create_rss_stop_step(
    session_key: str,
    summary_jq_var: t.Optional[str] = None,
    description: t.Optional[str] = None,
) -> Step:
    """STOP of an embeddable bgpcpp RSS delta bracket.

    Ends the sampler started by ``create_rss_start_step`` with the same
    ``session_key``, samples the settled current RSS, computes growth over the
    baseline and the peak VmRSS across the window, and stashes the summary into
    ``summary_jq_var`` for the RSS_DELTA_CHECK postcheck to report/gate.

    Args:
        session_key: id matching the START step that began the bracket.
        summary_jq_var: jq var to stash the {baseline, current, peak, growth}
            summary into.
        description: optional step description override.
    """
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "bgp_rss_stop",
        "session_key": session_key,
        "summary_jq_var": summary_jq_var,
    }
    return Step(
        name=StepName.CUSTOM_STEP,
        step_params=Params(json_params=json.dumps(params)),
        description=(
            description
            or f"Stop bgpcpp RSS delta sampling and emit growth/peak "
            f"(session {session_key})"
        ),
    )


def create_cpu_percentile_start_step(
    device_name: str,
    session_key: str,
    interval_seconds: float = 2.0,
    process_name: str = "bgpcpp",
    on_device: bool = False,
    compare_with_legacy: bool = False,
    keep_ondevice_log: bool = False,
    description: t.Optional[str] = None,
) -> Step:
    """START of an embeddable bgpcpp CPU percentile bracket.

    Drop this before the phase you want to characterize and pair it with
    ``create_cpu_percentile_stop_step`` (same ``session_key``) after it. START
    begins a background ``/proc/<pid>/stat`` sampler that keeps running across
    the sequential steps in between, so the window is exactly START..STOP -- no
    ConcurrentStep needed. Reusable in ANY playbook (convergence, churn, mass
    advertisement, steady state).

    Args:
        device_name: DUT under test.
        session_key: unique id tying this START to its matching STOP.
        interval_seconds: sampling interval (default 2.0s). Honored on both
            paths: the DUT loop's sleep when ``on_device`` is set, the
            background sampler's interval otherwise.
        process_name: BGP++ process name (default "bgpcpp").
        on_device: run the sampler ON the DUT as a detached loop and retrieve
            its log in one read at STOP, instead of one FCR round-trip per
            sample: two device queries per span rather than ~800, at a cadence
            the loop actually honours. Left out of the serialized params when
            False so the playbooks that have not opted in stay golden
            byte-equivalent.
        compare_with_legacy: also run the per-sample sampler over the same span
            and log both p95 values. Validation only: it re-incurs the round
            trips ``on_device`` exists to remove.
        keep_ondevice_log: leave the DUT-side sampler log in place after STOP.
            Same byte-equivalence treatment as ``on_device``.
        description: optional step description override.
    """
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "bgp_cpu_percentile_start",
        "hostname": device_name,
        "session_key": session_key,
        "interval_seconds": interval_seconds,
        "process_name": process_name,
    }
    if on_device:
        params["on_device"] = on_device
    if compare_with_legacy:
        params["compare_with_legacy"] = compare_with_legacy
    if keep_ondevice_log:
        params["keep_ondevice_log"] = keep_ondevice_log
    return Step(
        name=StepName.CUSTOM_STEP,
        step_params=Params(json_params=json.dumps(params)),
        description=(
            description
            or f"Start bgpcpp CPU percentile sampling (session {session_key})"
        ),
    )


def create_cpu_percentile_stop_step(
    session_key: str,
    percentiles: t.Optional[t.Sequence[float]] = None,
    threshold_pct: float = 40.0,
    normalize_per_core: bool = True,
    gate: bool = False,
    gate_percentile: float = 95.0,
    gate_threshold_pct: t.Optional[float] = None,
    summary_jq_var: t.Optional[str] = None,
    description: t.Optional[str] = None,
) -> Step:
    """STOP of an embeddable bgpcpp CPU percentile bracket.

    Ends the sampler started by ``create_cpu_percentile_start_step`` with the
    same ``session_key`` and emits the percentile distribution (p70/p80/p95/p99,
    raw summed + per-core) over the START..STOP window. Log-only unless ``gate``
    is set.

    Args:
        session_key: id matching the START step that began the bracket.
        percentiles: percentiles to emit (default [70, 80, 95, 99]).
        threshold_pct: informational threshold shown in the log line.
        normalize_per_core: also emit a per-core (/nproc) view (default True).
        gate: fail the test if the gated percentile is exceeded (default False).
        gate_percentile: percentile to gate on when gating (default 95.0).
        gate_threshold_pct: gate threshold (defaults to ``threshold_pct``).
        description: optional step description override.
    """
    params: t.Dict[str, t.Any] = {
        "custom_step_name": "bgp_cpu_percentile_stop",
        "session_key": session_key,
        "percentiles": list(percentiles) if percentiles else [70.0, 80.0, 95.0, 99.0],
        "threshold_pct": threshold_pct,
        "normalize_per_core": normalize_per_core,
        "gate": gate,
        "gate_percentile": gate_percentile,
        "gate_threshold_pct": (
            gate_threshold_pct if gate_threshold_pct is not None else threshold_pct
        ),
        "summary_jq_var": summary_jq_var,
    }
    return Step(
        name=StepName.CUSTOM_STEP,
        step_params=Params(json_params=json.dumps(params)),
        description=(
            description
            or f"Stop bgpcpp CPU percentile sampling and emit percentiles "
            f"(session {session_key})"
        ),
    )


def create_be_qos_ixia_api_step(
    api_name: str,
    args_dict: t.Optional[t.Dict[str, t.Any]] = None,
    step_id: t.Optional[str] = None,
) -> Step:
    """Build an `INVOKE_IXIA_API_STEP` for the backend (DSF/RTSW) QoS suite.

    Differs from `create_ixia_api_step` in two ways the BE QoS playbooks rely
    on: it accepts an explicit `step_id` (the BE QoS snapshot checks address
    checkpoints as `stage.<stage_id>.step.<step_id>.start/.end`), and it omits
    `args_json` entirely for no-argument APIs rather than sending `"{}"`.

    Args:
        api_name: IXIA API to invoke, e.g. `start_traffic`.
        args_dict: Arguments for the API, or None for no-argument APIs.
        step_id: Explicit step id, used to build checkpoint references.
    """
    payload: t.Dict[str, t.Any] = {"api_name": api_name}
    if args_dict is not None:
        payload["args_json"] = json.dumps(args_dict)
    return Step(
        id=step_id,
        name=StepName.INVOKE_IXIA_API_STEP,
        step_params=Params(json_params=json.dumps(payload)),
    )
