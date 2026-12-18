#!/usr/bin/env python3
# Copyright (c) Meta Platforms, Inc. and affiliates.

# pyre-unsafe

import functools
import importlib.metadata
import inspect
import ipaddress
import itertools
import json
import logging
import math
import operator
import os
import random
import re
import socket
import threading
import time
import typing as t
import uuid
import warnings
from urllib.parse import urljoin, urlsplit
from collections import Counter, defaultdict, namedtuple
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext
from dataclasses import dataclass, field
from ipaddress import ip_address, IPv6Address

TAAC_OSS = os.environ.get("TAAC_OSS", "").lower() in ("1", "true", "yes")

if not TAAC_OSS:
    import pyjk as justknobs
    from configerator.client import ConfigeratorClient
else:
    # OSS mode: no Meta config service. Stub the client to a no-op so the
    # rest of Ixia.__init__ doesn't fail with NameError on cfgr_client
    # construction. Methods that would actually use cfgr_client gate
    # themselves separately on TAAC_OSS.
    class ConfigeratorClient:  # type: ignore[no-redef]
        def __init__(self, *args, **kwargs):
            pass

        def __getattr__(self, name):
            # Construction is a no-op in OSS, but any actual use of the
            # client is a bug (a code path that forgot to gate on
            # TAAC_OSS). Fail loudly here instead of silently.
            raise NotImplementedError(
                f"ConfigeratorClient.{name} is unavailable in OSS mode (TAAC_OSS); "
                "this code path must be gated on TAAC_OSS."
            )


from ixia.ixia import types as ixia_types
from ixnetwork_restpy.assistants.sessions.sessionassistant import (
    SessionAssistant as IxnSessionAssistant,
)
from ixnetwork_restpy.assistants.statistics.statviewassistant import (
    StatViewAssistant as IxnStatViewAssistant,
)
from ixnetwork_restpy.errors import BadRequestError
from ixnetwork_restpy.errors import IxNetworkError as IxnIxNetworkError
from ixnetwork_restpy.files import Files
from ixnetwork_restpy.testplatform.testplatform import TestPlatform as IxnTestPlatform
from taac.abstractions.ixia_semantics import (
    validate_ixia_bgp_tcp_window_size_bytes,
)
from taac.ixia.ixia_tracer import (
    build_trace_path,
    extract_request_body,
    extract_request_method_and_url,
    IxiaTracePortMapping,
    IxiaTracer,
    IxiaTraceSessionPreamble,
    IxiaTraceSlice,
    IxiaTraceSpan,
    RECORD_TYPE_SESSION_PREAMBLE,
)
from taac.libs.custom_payload_registry import (
    get_custom_frame_payload,
)
from taac.ixia.route_geometry import (
    IxiaPatternSnapshot,
    IxiaValueVector,
)
from taac.utils.common import timeit
from taac.utils.oss_taac_constants import (
    IxiaCandidateSetupError,
    IxiaPortUnavailableError,
    IxiaSessionUnavailableError,
)
from taac.utils.oss_taac_lib_utils import (
    get_ipv6_for_host,
    memoize_forever,
    none_throws,
    retryable,
    string_is_ip,
    to_fb_uqdn,
)
from requests.exceptions import RequestException, Timeout as RequestsTimeout

# The monorepo ships these constants at neteng.test_infra.ixia.ixnetwork_restpy.constants;
# in OSS we vendor a copy alongside this module.
if TAAC_OSS:
    from taac.ixia.ixnetwork_restpy_constants import (
        ALLOWED_IPV4_ADVERTISEMENTS,
        ALLOWED_IPV6_ADVERTISEMENTS,
        API_SERVER_PASSWORD,
        API_SERVER_USERNAME,
        DESIRED_BGP_V4_PEER_NAME,
        DESIRED_BGP_V4_PREFIX_NAME,
        DESIRED_BGP_V6_PEER_NAME,
        DESIRED_BGP_V6_PREFIX_NAME,
        DESIRED_DEVICE_GROUP_NAME,
        DESIRED_ETHERNET_NAME,
        DESIRED_IPV4_NAME,
        DESIRED_IPV6_NAME,
        DESIRED_IPV6_PTP_NAME,
        DESIRED_TOPOLOGY_NAME,
        DESIRED_V4_BGP_PREFIX_NAME,
        DESIRED_V6_BGP_PREFIX_NAME,
        DESIRED_VPORT_NAME,
    )
else:
    from neteng.test_infra.ixia.ixnetwork_restpy.constants import (
        ALLOWED_IPV4_ADVERTISEMENTS,
        ALLOWED_IPV6_ADVERTISEMENTS,
        API_SERVER_PASSWORD,
        API_SERVER_USERNAME,
        DESIRED_BGP_V4_PEER_NAME,
        DESIRED_BGP_V4_PREFIX_NAME,
        DESIRED_BGP_V6_PEER_NAME,
        DESIRED_BGP_V6_PREFIX_NAME,
        DESIRED_DEVICE_GROUP_NAME,
        DESIRED_ETHERNET_NAME,
        DESIRED_IPV4_NAME,
        DESIRED_IPV6_NAME,
        DESIRED_IPV6_PTP_NAME,
        DESIRED_TOPOLOGY_NAME,
        DESIRED_V4_BGP_PREFIX_NAME,
        DESIRED_V6_BGP_PREFIX_NAME,
        DESIRED_VPORT_NAME,
    )
if TAAC_OSS:
    # uhd_restpy is Meta-only and was removed from the OSS dependency surface
    # in D96670156. UHD chassis are not supported in OSS mode, so keep the
    # shared implementation type-correct without importing that package.
    UhdSessionAssistant = IxnSessionAssistant
    UhdStatViewAssistant = IxnStatViewAssistant
    UhdIxNetworkError = IxnIxNetworkError
else:
    from uhd_restpy.assistants.sessions.sessionassistant import (
        SessionAssistant as UhdSessionAssistant,
    )
    from uhd_restpy.assistants.statistics.statviewassistant import (
        StatViewAssistant as UhdStatViewAssistant,
    )
    from uhd_restpy.errors import IxNetworkError as UhdIxNetworkError


warnings.filterwarnings(action="ignore", category=ResourceWarning)
warnings.filterwarnings(action="ignore", category=DeprecationWarning)

# Retry for 1.75 seconds before the outer setup retry rebuilds the IXIA session.
_BGP_TCP_WINDOW_READBACK_ATTEMPTS = 4
_BGP_TCP_WINDOW_READBACK_RETRY_SECONDS = 0.25
# The imperative API uses a short delay because it runs during route storms.
_BGP_TCP_WINDOW_IMPERATIVE_READBACK_ATTEMPTS = 3
_BGP_TCP_WINDOW_IMPERATIVE_READBACK_RETRY_SECONDS = 0.05


class _BgpPeerTcpWindowUnsupportedError(RuntimeError):
    """The IXIA BGP peer does not expose TCP-window configuration."""


class _BgpPeerTcpWindowOperationError(RuntimeError):
    """An expected IXIA operation failed while setting a TCP window."""


@dataclass(frozen=True)
class _BgpPeerTcpWindowWriteResult:
    matched: int
    unsupported: int
    verified: int


@dataclass(frozen=True)
class _BgpPeerActiveWrite:
    peer_name: str
    baseline: IxiaValueVector
    expected_active: tuple[t.Any, ...]
    write_active: tuple[t.Any, ...]


@dataclass(frozen=True)
class _BgpPeerRangeRestoration:
    label: str
    regex: str
    session_start_idx: int
    session_end_idx: int
    expected_peer_count: int
    writes: tuple[_BgpPeerActiveWrite, ...]


def _filter_bgp_stats_by_port(
    stats: t.Iterable[t.Mapping[str, t.Any]], port: str
) -> t.List[t.Dict[str, t.Any]]:
    return [
        dict(stat)
        for stat in stats
        if port in str(stat.get("Port Name") or stat.get("Port", ""))
    ]


def _normalize_ixia_boolean(value: t.Any) -> t.Optional[bool]:
    """Return accepted IXIA boolean encodings, or None to fail readback closed."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    rendered = str(value).strip().lower()
    if rendered in {"true", "1", "1.0"}:
        return True
    if rendered in {"false", "0", "0.0"}:
        return False
    try:
        integer_value = operator.index(value)
    except TypeError:
        return None
    return bool(integer_value) if integer_value in {0, 1} else None


def _device_group_readback_mismatches(
    device_groups: t.Iterable[t.Any], enable: bool
) -> t.List[t.Tuple[str, t.Tuple[t.Any, ...]]]:
    mismatched = []
    for device_group in device_groups:
        values = tuple(device_group.Enabled.Values)
        normalized = tuple(_normalize_ixia_boolean(value) for value in values)
        if not values or any(value is not enable for value in normalized):
            mismatched.append((device_group.Name, values))
    return mismatched


def _format_device_group_failures(
    failures: t.Sequence[tuple[str, Exception]],
) -> str:
    return "; ".join(f"{name}: {error!r}" for name, error in failures)


def _snapshot_device_group_values(
    device_groups: t.Sequence[t.Any], enable: bool
) -> list[tuple[t.Any, tuple[t.Any, ...]]]:
    snapshots: list[tuple[t.Any, tuple[t.Any, ...]]] = []
    snapshot_failures: list[tuple[str, Exception]] = []
    for device_group in device_groups:
        try:
            snapshots.append((device_group, tuple(device_group.Enabled.Values)))
        except Exception as error:
            snapshot_failures.append((str(device_group.Name), error))
    if snapshot_failures:
        raise ValueError(
            "toggle_device_groups: could not snapshot Enabled values before "
            f"staging enable={enable}: "
            f"{_format_device_group_failures(snapshot_failures)}"
        ) from ExceptionGroup(
            "IXIA device-group Enabled snapshot failures",
            [error for _, error in snapshot_failures],
        )
    return snapshots


def _set_device_group_values(
    snapshots: t.Sequence[tuple[t.Any, tuple[t.Any, ...]]],
    enable: bool,
    operation_logger: logging.Logger,
) -> list[tuple[str, Exception]]:
    failures = []
    for device_group, _original_values in snapshots:
        operation_logger.info(f"Applying enable={enable} to {device_group.Name}")
        try:
            device_group.Enabled.Single(enable)
        except Exception as error:
            failures.append((str(device_group.Name), error))
    return failures


class _DeviceGroupRollbackResult(t.NamedTuple):
    restored_names: tuple[str, ...]
    failures: tuple[tuple[str, Exception], ...]


def _rollback_device_group_values(
    snapshots: t.Sequence[tuple[t.Any, tuple[t.Any, ...]]],
) -> _DeviceGroupRollbackResult:
    """Best-effort restore every group after a staging failure.

    Every caller must inspect ``failures``. A non-empty result means rollback
    was incomplete and the IxNetwork configuration model remains partially
    staged because ValueList has no stronger recovery primitive. The caller
    must abort the operation without applying changes and require a session
    reset, reload, or explicit restore before any later ``apply_changes`` call.
    ``restored_names`` is returned so the resulting error can distinguish
    successfully restored groups from groups requiring operator recovery.
    """
    restored_names = []
    failures = []
    for device_group, original_values in snapshots:
        name = str(device_group.Name)
        try:
            device_group.Enabled.ValueList(list(original_values))
        except Exception as error:
            failures.append((name, error))
        else:
            restored_names.append(name)
    return _DeviceGroupRollbackResult(tuple(restored_names), tuple(failures))


def _raise_device_group_staging_failures(
    enable: bool,
    setter_failures: t.Sequence[tuple[str, Exception]],
    rollback_restored_names: t.Sequence[str],
    rollback_failures: t.Sequence[tuple[str, Exception]],
) -> t.NoReturn:
    details = "setter failures: " + _format_device_group_failures(setter_failures)
    if rollback_failures:
        details += "; rollback failures: " + _format_device_group_failures(
            rollback_failures
        )
        details += (
            "; restored groups: "
            f"{list(rollback_restored_names)!r}; IxNetwork configuration may "
            "remain partially staged; reset, reload, or restore it before any "
            "later apply"
        )
    raise ValueError(
        f"toggle_device_groups: enable={enable} staging failed; chassis apply "
        f"was skipped; {details}"
    ) from ExceptionGroup(
        "IXIA device-group staging and rollback failures",
        [error for _, error in (*setter_failures, *rollback_failures)],
    )


def _stage_device_group_toggle(
    device_groups: t.Sequence[t.Any],
    enable: bool,
    operation_logger: logging.Logger,
) -> list[tuple[t.Any, tuple[t.Any, ...]]]:
    snapshots = _snapshot_device_group_values(device_groups, enable)
    setter_failures = _set_device_group_values(snapshots, enable, operation_logger)
    if not setter_failures:
        return snapshots

    rollback = _rollback_device_group_values(snapshots)
    _raise_device_group_staging_failures(
        enable,
        setter_failures,
        rollback.restored_names,
        rollback.failures,
    )


def _device_group_snapshot_readback_failures(
    snapshots: t.Sequence[tuple[t.Any, tuple[t.Any, ...]]],
) -> list[tuple[str, Exception]]:
    failures = []
    for device_group, expected_values in snapshots:
        name = str(device_group.Name)
        try:
            observed_values = tuple(device_group.Enabled.Values)
        except Exception as error:
            failures.append((name, error))
            continue
        if observed_values != expected_values:
            failures.append(
                (
                    name,
                    ValueError(
                        f"{name} expected original Values={expected_values!r}, "
                        f"observed={observed_values!r}"
                    ),
                )
            )
    return failures


def _rollback_applied_device_group_toggle(
    snapshots: t.Sequence[tuple[t.Any, tuple[t.Any, ...]]],
    apply_changes: t.Callable[[], None],
    raise_failure: t.Callable[
        [t.Sequence[tuple[str, Exception]]],
        t.NoReturn,
    ],
) -> t.NoReturn:
    """Roll back an applied mutation and force its caller to raise the result."""
    rollback = _rollback_device_group_values(snapshots)
    failures = [(f"restore {name}", error) for name, error in rollback.failures]
    try:
        apply_changes()
    except Exception as error:
        failures.append(("apply_changes", error))
    failures.extend(
        (f"readback {name}", error)
        for name, error in _device_group_snapshot_readback_failures(snapshots)
    )
    raise_failure(tuple(failures))
    raise AssertionError("device-group rollback failure handler returned")


def _raise_device_group_readback_failure(
    enable: bool,
    mismatched: t.Sequence[tuple[str, tuple[t.Any, ...]]],
    rollback_failures: t.Sequence[tuple[str, Exception]],
) -> t.NoReturn:
    message = f"toggle_device_groups: enable={enable} readback failed for {mismatched}"
    if not rollback_failures:
        raise ValueError(f"{message}; restored exact original Values")
    raise ValueError(
        f"{message}; rollback failures: "
        f"{_format_device_group_failures(rollback_failures)}"
    ) from ExceptionGroup(
        "IXIA device-group post-apply rollback failures",
        [error for _, error in rollback_failures],
    )


def _raise_device_group_primary_failure(
    enable: bool,
    context: str,
    primary_error: Exception,
    rollback_failures: t.Sequence[tuple[str, Exception]],
) -> t.NoReturn:
    failures = [(context, primary_error), *rollback_failures]
    rollback_status = (
        "rollback failures: " + _format_device_group_failures(rollback_failures)
        if rollback_failures
        else "restored exact original Values"
    )
    raise ValueError(
        f"toggle_device_groups: enable={enable} {context} failed: "
        f"{primary_error!r}; {rollback_status}"
    ) from ExceptionGroup(
        "IXIA device-group mutation and rollback failures",
        [error for _, error in failures],
    )


def _apply_and_verify_device_group_toggle(
    snapshots: t.Sequence[tuple[t.Any, tuple[t.Any, ...]]],
    device_groups: t.Sequence[t.Any],
    enable: bool,
    apply_changes: t.Callable[[], None],
) -> None:
    try:
        apply_changes()
    except Exception as error:
        _rollback_applied_device_group_toggle(
            snapshots,
            apply_changes,
            functools.partial(
                _raise_device_group_primary_failure,
                enable,
                "desired apply",
                error,
            ),
        )
    try:
        mismatched = _device_group_readback_mismatches(device_groups, enable)
    except Exception as error:
        _rollback_applied_device_group_toggle(
            snapshots,
            apply_changes,
            functools.partial(
                _raise_device_group_primary_failure,
                enable,
                "desired-state readback",
                error,
            ),
        )
    if mismatched:
        _rollback_applied_device_group_toggle(
            snapshots,
            apply_changes,
            functools.partial(
                _raise_device_group_readback_failure,
                enable,
                mismatched,
            ),
        )


def _is_ipv4_prefix_pool(prefix_pool: t.Any) -> bool:
    """Identify a RESTPy prefix pool across public/internal module hashes.

    True only for IPv4 pools. Anything else — an IPv6 pool, or a pool-like
    stand-in that is not an IPv4 pool — takes the IPv6 branch at every call
    site, matching the pre-adapter ``isinstance``-against-a-union semantics
    that ``test_bgp_session_indices`` pins with its ``_PrefixPool`` fake.
    """
    return isinstance(prefix_pool, Ipv4PrefixPools)


def _is_ipv6_bgp_peer(peer: t.Any) -> bool:
    """Identify a RESTPy IPv6 BGP peer across public/internal module hashes."""
    return isinstance(peer, BgpIpv6Peer)


if t.TYPE_CHECKING:
    # fmt: off
    # TODO: Create shorthands for these long absolute imports for readability
    from ixnetwork_restpy.testplatform.testplatform import (
        TestPlatform as IxnTestPlatform,
    )
    from uhd_restpy.testplatform.testplatform import TestPlatform as UhdTestPlatform
    TestPlatform = t.Union[IxnTestPlatform, UhdTestPlatform]
    from ixnetwork_restpy.testplatform.sessions.sessions import Sessions as IxnSessions
    from uhd_restpy.testplatform.sessions.sessions import Sessions as UhdSessions
    Sessions = t.Union[IxnSessions, UhdSessions]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.ixnetwork import (
        Ixnetwork as IxnIxnetwork,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.ixnetwork import (
        Ixnetwork as UhdIxnetwork,
    )
    Ixnetwork = t.Union[IxnIxnetwork, UhdIxnetwork]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.vport.vport import (
        Vport as IxnVport,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.vport.vport import Vport as UhdVport
    Vport = t.Union[IxnVport, UhdVport]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.topology.topology_77ec9aaf06a075bbf9c8d348d6369654 import (
        Topology as IxnTopology,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.topology.topology_9d0fe0bb2c064aa7010adbdb6cf68958 import (
        Topology as UhdTopology,
    )
    Topology = t.Union[IxnTopology, UhdTopology]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.topology.devicegroup_fe4647b311377ec16edf5dcfe93dca09 import (
        DeviceGroup as IxnDeviceGroup,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.topology.devicegroup_fe4647b311377ec16edf5dcfe93dca09 import (
        DeviceGroup as UhdDeviceGroup,
    )
    DeviceGroup = t.Union[IxnDeviceGroup, UhdDeviceGroup]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.topology.ethernet_18677f1f170027c217563a3250b1f635 import (
        Ethernet as IxnEthernet,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.topology.ethernet_18677f1f170027c217563a3250b1f635 import (
        Ethernet as UhdEthernet,
    )
    Ethernet = t.Union[IxnEthernet, UhdEthernet]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.topology.ipv4_8cb960b62ae85a03e1b40a57bfaeb7bb import (
        Ipv4 as IxnIpv4,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.topology.ipv4_8cb960b62ae85a03e1b40a57bfaeb7bb import (
        Ipv4 as UhdIpv4,
    )
    Ipv4 = t.Union[IxnIpv4, UhdIpv4]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.topology.ipv6_b40789fa49420009901a46b8dc683afc import (
        Ipv6 as IxnIpv6,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.topology.ipv6_abda0a2a4cac3d529994b093916059a4 import (
        Ipv6 as UhdIpv6,
    )
    Ipv6 = t.Union[IxnIpv6, UhdIpv6]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.topology.bgpipv4peer_e2fb4c8202e0fb0638da5d5e5e63ca6f import (
        BgpIpv4Peer as IxnBgpIpv4Peer,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.topology.bgpipv4peer_9dd9eddcf2bd784d82d8a016e392f035 import (
        BgpIpv4Peer as UhdBgpIpv4Peer,
    )
    BgpIpv4Peer = t.Union[IxnBgpIpv4Peer, UhdBgpIpv4Peer]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.topology.bgpipv6peer_a694a7d5a34a173f8506f998534564ea import (
        BgpIpv6Peer as IxnBgpIpv6Peer,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.topology.bgpipv6peer_d4ac277d9da759fd5a152b8e6eb0ab20 import (
        BgpIpv6Peer as UhdBgpIpv6Peer,
    )
    BgpIpv6Peer = t.Union[IxnBgpIpv6Peer, UhdBgpIpv6Peer]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.topology.ipv4prefixpools_2d6f2aedde61c058965d4e1b21741352 import (
        Ipv4PrefixPools as IxnIpv4PrefixPools,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.topology.ipv4prefixpools_2d6f2aedde61c058965d4e1b21741352 import (
        Ipv4PrefixPools as UhdIpv4PrefixPools,
    )
    Ipv4PrefixPools = t.Union[IxnIpv4PrefixPools, UhdIpv4PrefixPools]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.topology.ipv6prefixpools_f83aba85ff769655b348dc60ddcb30f2 import (
        Ipv6PrefixPools as IxnIpv6PrefixPools,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.topology.ipv6prefixpools_f83aba85ff769655b348dc60ddcb30f2 import (
        Ipv6PrefixPools as UhdIpv6PrefixPools,
    )
    Ipv6PrefixPools = t.Union[IxnIpv6PrefixPools, UhdIpv6PrefixPools]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.topology.bgpiprouteproperty_3dbf4edca5d6573869a4ee79cda6644b import (
        BgpIPRouteProperty as IxnBgpIPRouteProperty,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.topology.bgpiprouteproperty_ffd9071ae88c6283e9f54ec948882405 import (
        BgpIPRouteProperty as UhdBgpIPRouteProperty,
    )
    BgpIPRouteProperty = t.Union[IxnBgpIPRouteProperty, UhdBgpIPRouteProperty]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.topology.bgpv6iprouteproperty_a52cfd647078952e2675a9fcb67c5b8c import (
        BgpV6IPRouteProperty as IxnBgpV6IPRouteProperty,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.topology.bgpv6iprouteproperty_3bc5aff598784532c6b5ff0b601d2985 import (
        BgpV6IPRouteProperty as UhdBgpV6IPRouteProperty,
    )
    BgpV6IPRouteProperty = t.Union[IxnBgpV6IPRouteProperty, UhdBgpV6IPRouteProperty]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.topology.networkgroup_4a63874e791827c3a0361c2d201dbc0c import (
        NetworkGroup as IxnNetworkGroup,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.topology.networkgroup_4a63874e791827c3a0361c2d201dbc0c import (
        NetworkGroup as UhdNetworkGroup,
    )
    NetworkGroup = t.Union[IxnNetworkGroup, UhdNetworkGroup]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.traffic.trafficitem.trafficitem import (
        TrafficItem as IxnTrafficItem,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.traffic.trafficitem.trafficitem import (
        TrafficItem as UhdTrafficItem,
    )
    IxiaTrafficItem = t.Union[IxnTrafficItem, UhdTrafficItem]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.traffic.trafficitem.configelement.configelement import (
        ConfigElement as IxnConfigElement,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.traffic.trafficitem.configelement.configelement import (
        ConfigElement as UhdConfigElement,
    )
    ConfigElement = t.Union[IxnConfigElement, UhdConfigElement]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.traffic.trafficitem.tracking.tracking import (
        Tracking as IxnTracking,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.traffic.trafficitem.tracking.tracking import (
        Tracking as UhdTracking,
    )
    Tracking = t.Union[IxnTracking, UhdTracking]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.traffic.trafficitem.configelement.stack.stack import (
        Stack as IxnStack,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.traffic.trafficitem.configelement.stack.stack import (
        Stack as UhdStack,
    )
    Stack = t.Union[IxnStack, UhdStack]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.traffic.trafficitem.configelement.stack.field.field import (
        Field as IxnField,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.traffic.trafficitem.configelement.stack.field.field import (
        Field as UhdField,
    )
    Field = t.Union[IxnField, UhdField]
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.traffic.protocoltemplate.protocoltemplate import (
        ProtocolTemplate as IxnProtocolTemplate,
    )
    from ixnetwork_restpy.testplatform.sessions.ixnetwork.vport.l1config.ethernet.fcoe.fcoe import (
        Fcoe,
    )
    from uhd_restpy.testplatform.sessions.ixnetwork.traffic.protocoltemplate.protocoltemplate import (
        ProtocolTemplate as UhdProtocolTemplate,
    )
    ProtocolTemplate = t.Union[IxnProtocolTemplate, UhdProtocolTemplate]
    SessionAssistant = t.Union[IxnSessionAssistant, UhdSessionAssistant]
    StatViewAssistant = t.Union[IxnStatViewAssistant, UhdStatViewAssistant]

    # fmt: on
else:
    # Runtime-only definitions. Under ``TYPE_CHECKING`` the names above are
    # unions of the generated RESTPy classes; at runtime they are
    # version-neutral ``isinstance`` adapters keyed on the generated class
    # name, so hash drift in generated module names never breaks imports.

    class _RestPyClassName(type):
        """Version-neutral ``isinstance`` adapter for generated RESTPy classes."""

        def __instancecheck__(cls, instance: t.Any) -> bool:
            return type(instance).__name__.lower() == cls.restpy_class_name

    class Ipv4PrefixPools(metaclass=_RestPyClassName):
        """Runtime protocol for public/internal RESTPy IPv4 prefix-pool objects."""

        restpy_class_name = "ipv4prefixpools"

    class Ipv6PrefixPools(metaclass=_RestPyClassName):
        """Runtime protocol for public/internal RESTPy IPv6 prefix-pool objects."""

        restpy_class_name = "ipv6prefixpools"

    class BgpIpv6Peer(metaclass=_RestPyClassName):
        """Runtime protocol for public/internal RESTPy IPv6 BGP-peer objects."""

        restpy_class_name = "bgpipv6peer"


class AsPathValuesNotFoundError(Exception):
    pass


class BgpAsPathSegmentListNotFoundError(Exception):
    pass


class BgpCommunitiesListNotFoundError(Exception):
    pass


class BgpIPRoutePropertyNotFoundError(Exception):
    pass


class DeviceGroupNotFoundError(Exception):
    pass


class FetchIxiaApiKeyFailedError(Exception):
    pass


class IpPrefixPoolsNotFoundError(Exception):
    pass


class InvalidDSCPValueError(Exception):
    pass


class InvalidInputError(Exception):
    pass


def _bgp_session_indices_spec(indices: t.Iterable[int]) -> str:
    """Render 1-based session indices in IxNetwork's ``1-4;6;7-12`` form."""
    runs: list[list[int]] = []
    for index in sorted(indices):
        if runs and index == runs[-1][1] + 1:
            runs[-1][1] = index
        else:
            runs.append([index, index])
    return ";".join(
        str(first) if first == last else f"{first}-{last}" for first, last in runs
    )


def _is_resolved_gateway_mac(value: object) -> bool:
    """True only for a non-zero 48-bit MAC, such as `00:1c:73:aa:bb:cc`.

    Anything else, including IxNetwork's unresolved placeholder text, an
    all-zero MAC or an empty value, counts as unresolved.
    """
    hex_digits = re.sub(r"[\s:.-]", "", str(value)).lower()
    return (
        re.fullmatch(r"[0-9a-f]{12}", hex_digits) is not None
        and hex_digits != "0" * 12
    )


def _sampled_session_values(
    values: t.Sequence[object], indices: t.Sequence[int]
) -> list[str]:
    """Read per-session `values` at the 1-based `indices`.

    A single value applies to every session, and an index past the end of a
    shorter list reads `missing` instead of failing the whole sample.
    """
    if len(values) == 1:
        return [str(values[0])] * len(indices)
    return [
        str(values[index - 1]) if 0 < index <= len(values) else "missing"
        for index in indices
    ]


@dataclass(frozen=True)
class _GatewayStack:
    """One IPv4 or IPv6 stack whose gateway MACs a resolution gate checks."""

    device_group_name: str
    family: str
    stack: t.Any


class IxiaSetupError(Exception):
    pass


class IxiaOperationTimeoutError(TimeoutError):
    def __init__(self, message: str, *, deadline_expired: bool = False) -> None:
        super().__init__(message)
        self.deadline_expired = deadline_expired


class IxiaMutationLockTimeoutError(IxiaOperationTimeoutError):
    """No mutation transaction was admitted before its absolute deadline."""


class IxiaOperationStateError(RuntimeError):
    pass


class IxiaSessionQuarantinedError(RuntimeError):
    pass


class IxiaSessionRemovalError(RuntimeError):
    pass


@dataclass(frozen=True)
class IxiaScenarioQuarantineRecord:
    generation: int
    reason: str
    baseline: object
    mutation_journal: object
    created_at_monotonic: float
    expires_at_monotonic: float
    session_identity: t.Optional[t.Tuple[str, int]]

    @property
    def expired(self) -> bool:
        return time.monotonic() >= self.expires_at_monotonic


class NetworkGroupNotFoundError(Exception):
    pass


class TopologyNotFoundError(Exception):
    pass


class DangerousIxiaIPAdvertiseError(Exception):
    pass


class TrafficItemNotFoundError(Exception):
    pass


def get_logger() -> logging.Logger:
    LOGGING_FMT = "%(asctime)s [%(levelname)-8s] %(message)s"
    logging.basicConfig(
        level=logging.DEBUG, format=LOGGING_FMT, datefmt="%Y-%m-%d %H:%M:%S"
    )
    # Used to suppress the logging messages from the REQUESTS library
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logger = logging.getLogger("IXIA_LIBRARY")
    return logger


# ANSI color constants for colored IXIA setup logging
_CYAN = "\033[36m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_MAGENTA = "\033[35m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RESET = "\033[0m"
_BG_BLUE = "\033[44m"
_WHITE = "\033[97m"

IpAddressResult = namedtuple("IpAddressResult", ["ipv4", "ipv6"])

# IXIA REST API expects string enum for extended community sub-type, not integer
_SUBTYPE_MAP = {
    2: "routetarget",
    3: "origin",
    4: "extendedbandwidth",
    11: "color",
    12: "encapsulation",
    1978: "macaddress",
}


@dataclass
class NetworkGroupIndex:
    network_group: "NetworkGroup"
    bgp_ip_route: t.Optional["BgpIPRouteProperty"] = None
    ipv4_bgp_peer: t.Optional["BgpIpv6Peer"] = None
    ipv6_bgp_peer: t.Optional["BgpIpv6Peer"] = None


@dataclass
class DeviceGroupIndex:
    device_group: "DeviceGroup"
    network_group_indices: t.Dict[int, NetworkGroupIndex] = field(default_factory=dict)
    ipv4: t.Optional["Ipv4"] = None
    ipv6: t.Optional["Ipv6"] = None
    ethernet: t.Optional["Ethernet"] = None


@dataclass
class VportIndex:
    name: str
    device_group_indices: t.Dict[int, DeviceGroupIndex] = field(default_factory=dict)
    topology_name: t.Optional[str] = None


def require_traffic_item(func: t.Callable) -> t.Callable:
    """Decorator to skip the function execution if no traffic items are found"""

    @functools.wraps(func)
    def wrapper(self, *args, **kwargs) -> t.Any:
        if not self.has_traffic_items():
            self.logger.debug(
                f"[GLOBAL] No traffic items found in the IXIA setup! Skipping {func.__name__}."
            )
            return
        return func(self, *args, **kwargs)

    return wrapper


# `source` values emitted into `inband_502_observed` Scuba rows. Mirrored
# from `recovery.SOURCE_INBAND_API_CALL` /
# `SOURCE_BETWEEN_PLAYBOOK_GATE` so the per-RPC wrapper can use them without
# a non-OSS import at module load. A unit test
# (`test_ixia_inband_recovery.SourceConstantsTest`) pins these equal to the
# canonical lib values so a rename on either side breaks the build instead
# of silently splitting the Scuba dataset.
_INBAND_SOURCE_API_CALL: str = "inband_api_call"
_INBAND_SOURCE_BETWEEN_PLAYBOOK_GATE: str = "between_playbook_gate"

# `DeviceGroup.Status` values in which IxNetwork accepts a property write. The
# full enum is configured|error|mixed|notStarted|started|starting|stopping; only
# these two mean "not running". `stopping` is deliberately excluded -- it is the
# transitional state a queued-but-unapplied StopAllProtocols leaves behind, and
# writing during it is what raises "Changing the property in a started element
# is not permitted". `error` is excluded so a broken element surfaces as a
# timeout naming it, rather than being treated as safely stopped.
_PROTOCOLS_STOPPED_STATES: t.FrozenSet[str] = frozenset({"notStarted", "configured"})

# Bound on the ERROR path for protocol-state settling, not an estimate of how
# long stopping takes: `wait_for_protocols_stopped` returns as soon as the state
# actually flips, so a healthy stop never approaches this. Generous enough that
# a large topology under load does not trip it spuriously.
_PROTOCOL_STATE_SETTLE_TIMEOUT_SECONDS: int = 120
# Each poll is one REST round-trip per device group, so keep it coarse.
_PROTOCOL_STATE_POLL_SECONDS: int = 2
# ApplyOnTheFly failures are commonly transient while a large topology settles.
_APPLY_CHANGES_MAX_ATTEMPTS: int = 3
_TRAFFIC_APPLY_MAX_ATTEMPTS: int = 3
_TRAFFIC_APPLY_RETRY_DELAY_SECONDS: float = 5.0
# The error IxNetwork raises at Apply time when no stream could be built
# because a destination MAC never resolved.
_UNRESOLVED_DESTINATION_ERROR_MARKER: str = "no flow groups"
# Time for neighbor discovery to complete after a resend, before regenerating.
_DESTINATION_RESOLUTION_SETTLE_SECONDS: float = 10.0
_APPLY_CHANGES_RETRY_DELAY_SECONDS: float = 10.0

# A successful BGP peer Start can still leave some sessions `notStarted` (seen on
# NRQEB008 SC1: 62 of 100 IPv6 sessions accepted TCP and closed it for the whole
# run). A started session leaves `notStarted` within seconds even when the DUT
# never answers (it goes `down`), so this window only bounds the stuck case.
_BGP_START_SETTLE_SECONDS: int = 15
_BGP_START_POLL_SECONDS: int = 3
_BGP_START_MAX_RESTARTS: int = 2
_BGP_START_FAILURE_SAMPLE_SIZE: int = 20
# Leaving `notStarted` does not prove the emulated peer accepts the DUT: on
# NRQEB008 SC1 (2026-11-06) 65 of 100 IPv6 sessions passed the check above yet
# reset every DUT OPEN for 20 minutes. Stopping and restarting a stuck session
# is the recovery; the poll interval matches the notStarted wait.
_BGP_UP_STATUS: str = "up"
# A dead port shows up only in the server's appErrors ("Port ... is not CPU
# ready"), not in per-session state, so the failure quotes the latest ones.
_BGP_START_FAILURE_SERVER_ERRORS: int = 5

# Gateways resolve within seconds of ARP/NS once the DUT owns the gateway
# addresses, so the timeout only bounds the unanswered case.
_GATEWAY_RESOLUTION_TIMEOUT_SECONDS: int = 60
_GATEWAY_RESOLUTION_POLL_SECONDS: int = 3
_GATEWAY_RESOLUTION_FAILURE_SAMPLE_SIZE: int = 10
_IXIA_SERVER_ERROR_LEVELS: t.FrozenSet[str] = frozenset({"kError", "kWarning"})

# Stamped on the installed transport wrapper, holding the `Ixia` that owns it,
# and read back by the installer as its idempotency guard.
_TRACED_REQUEST_OWNER: str = "_taac_ixia_request_wrapper_owner"

# The tracer's own appErrors GET runs inside the transport wrapper, on the
# thread whose call just failed. It is capped tightly so a wedged API server
# cannot turn diagnostic collection into a test-length stall.
_APP_ERRORS_FETCH_TIMEOUT_SECONDS: int = 15

# 100G NRZ is the one Ethernet rate where FEC is optional, so IxNetwork's IEEE L1
# defaults run it with FEC off, while FBOSS 100G NRZ profiles (`..._RS528_...`)
# expect RS-FEC (CL91). The optics lock but the DUT never finds FEC alignment, so
# the link stays down. PAM4 rates always run RS-FEC (RS544) and are unaffected.
_NRZ_100G_SPEED: str = "speed100g"
# Resource group modes that predate the explicit NRZ/PAM4 naming but only run
# 100G as 4x25G NRZ.
_LEGACY_NRZ_100G_RESOURCE_MODES: t.FrozenSet[str] = frozenset(
    {
        "hundredGigNonFanOut",
        "novusHundredGigNonFanOut",
        "novusHundredGigNonFanOutHighStream",
        "novus5GOneByHundredGigNonFanOut",
        "novus5GOneByHundredGigNonFanOutHighStream",
    }
)
_VPORT_LINK_UP_STATE: str = "connectedLinkUp"
# How long a 100G NRZ port gets to link up, first on IEEE defaults and then on
# RS-FEC. A matching FEC links up within seconds; this only bounds a DUT port
# that is down for an unrelated reason, which costs at most two windows.
_NRZ_100G_FEC_LINK_WAIT_SECONDS: int = 30
_NRZ_100G_FEC_LINK_POLL_SECONDS: int = 2


def cap_timeout_at_deadline(existing_timeout: t.Any, remaining: float) -> t.Any:
    """Cap a `requests` timeout at the seconds left on the current deadline.

    A tuple is `requests`' independent connect/read pair, so each element is
    capped on its own rather than collapsed into a single value.
    """
    if isinstance(existing_timeout, tuple):
        return tuple(
            remaining if value is None else min(value, remaining)
            for value in existing_timeout
        )
    if existing_timeout is None:
        return remaining
    return min(existing_timeout, remaining)


def _restpy_version() -> t.Optional[str]:
    """The `ixnetwork-restpy` version, which pins the wire format Keysight
    has to replay a trace against. Absent from a stripped par, hence best
    effort."""
    try:
        return importlib.metadata.version("ixnetwork-restpy")
    except Exception:
        return None


def resolve_decorated_name(func: t.Callable) -> str:
    """The name of the method under `func`, not of the decorator wrapping it.

    `@external_api` sits above `@require_traffic_item` and `@retryable`, so
    `func.__name__` names whichever wrapper is directly underneath. Both of
    those use `functools.wraps`, which sets `__wrapped__`, so `inspect.unwrap`
    walks down to the real method. A decorator that sets neither leaves its
    own name, which is still better than crashing on a missing attribute.
    """
    unwrapped = inspect.unwrap(func)
    return getattr(unwrapped, "__name__", None) or getattr(
        func, "__name__", "<unknown>"
    )


def external_api(func: t.Callable) -> t.Callable:
    """Marks a method that issues IxNetwork SDK RPCs to the chassis and routes
    it through the in-band 5xx recovery wrapper.

    On a 502/503 from the wrapped call, the wrapper emits a Scuba
    `inband_502_observed` row, invokes the already-tested-e2e recovery CLI
    (`ixia._attempt_inband_recovery` → `recovery.restart_ixnetwork`),
    and retries the RPC once if recovery succeeded. A 504 is emitted but
    propagated without an application-wide restart: it proves that one
    operation exceeded the gateway deadline, not that the global API is down.
    The between-playbook health gate still restarts when `/api/v1/sessions`
    itself is unhealthy. On the healthy path the only overhead is one
    `try`/`except`; on the cooldown / refusal / failure path the original 5xx
    propagates.

    The recovery action's own cooldown (default 30 min, enforced inside
    `restart_ixnetwork`) is the global rate limit — no per-RPC budget is
    layered on top. If a retry hits a different error class (e.g. session
    was rebuilt by the restart and is now gone), it propagates honestly so
    the playbook records as FAILED rather than silently spinning.

    The OSS guard lives inside `_attempt_inband_recovery`, which returns
    False under `TAAC_OSS`; this wrapper therefore degrades to its previous
    no-op behavior in OSS builds.

    Also publishes the operation name on `_request_deadline_state` so the
    REST tracer can attribute each recorded call to the TAAC operation that
    issued it. The name is restored on exit rather than cleared, so a nested
    `@external_api` call unwinds to its caller's name instead of to None.
    """
    op_name = resolve_decorated_name(func)

    @functools.wraps(func)
    def wrapper(self, *args, **kwargs) -> t.Any:
        # The label exists only so the REST tracer can attribute a recorded
        # call, so skip the bookkeeping when nothing is recording.
        state = self._request_deadline_state if self._tracer is not None else None
        previous_op = getattr(state, "op", None)
        if state is not None:
            state.op = op_name
        try:
            try:
                return func(self, *args, **kwargs)
            except Exception as exc:
                # Use the budget-free eligibility check: the per-connect
                # `_ixia_recovery_attempts_remaining` counter must NOT gate the
                # per-RPC wrapper (a single connect-time recovery would exhaust
                # it and silently block every mid-test recovery for the rest of
                # the run — see Devmate review of D109398929 V1).
                if not self._is_recovery_eligible_5xx(exc):
                    raise
                # Telemetry must never mask the original 5xx: a Scuba write
                # failure here would otherwise replace the real operational
                # error (e.g. the propagated 504) in the traceback.
                try:
                    self._emit_inband_502(op_name, exc, source=_INBAND_SOURCE_API_CALL)
                except Exception:
                    self.logger.exception(
                        f"{_YELLOW}[IXIA]{_RESET} failed to emit inband_502 "
                        f"telemetry for {op_name}"
                    )
                if self._extract_5xx_status(exc) == 504:
                    self.logger.warning(
                        f"{_YELLOW}[IXIA]{_RESET} {op_name} hit an "
                        "operation-scoped 504 — skipping application-wide recovery"
                    )
                    raise
                self.logger.warning(
                    f"{_YELLOW}[IXIA]{_RESET} {op_name} hit 5xx mid-test — "
                    f"invoking in-band recovery"
                )
                if not self._attempt_inband_recovery():
                    # cooldown / auth / no_password / refusal / failure — keep
                    # the original 5xx in the traceback so triage sees the real
                    # cause.
                    raise
                return func(self, *args, **kwargs)
        finally:
            if state is not None:
                state.op = previous_op

    return wrapper


def split_list_into_chunks(list_to_split: list, chunk_size: int) -> t.List[list]:
    return [
        list_to_split[i : i + chunk_size]
        for i in range(0, len(list_to_split), chunk_size)
    ]


def _same_host(left: str, right: str) -> bool:
    """IxNetwork may store a chassis IPv6 address expanded or compressed."""
    try:
        return ipaddress.ip_address(left) == ipaddress.ip_address(right)
    except ValueError:
        return left.lower() == right.lower()


def _port_location(chassis: str, card: int | str, port: int | str) -> tuple[str, int, int]:
    try:
        host = ipaddress.ip_address(chassis).compressed
    except ValueError:
        host = chassis.lower()
    return host, int(card), int(port)


def remove_session(
    test_platform: "TestPlatform", session_id: int, expected_name: str
) -> None:
    """Remove one session only when both its ID and exact name match."""
    sessions = list(test_platform.Sessions.find(Id=session_id))
    if len(sessions) != 1:
        raise IxiaSessionRemovalError(
            f"Expected exactly one session with ID {session_id}; found {len(sessions)}"
        )
    session = sessions[0]
    actual_name = str(session.Name)
    if actual_name != expected_name:
        raise IxiaSessionRemovalError(
            f"Refusing to delete session {session_id}: expected name "
            f"{expected_name!r}, found {actual_name!r}"
        )
    try:
        session.remove()
    except TypeError:
        # restpy raises a str for an error reply other than 400, 404 or 405;
        # the checks below decide whether the session is gone.
        pass
    remaining = test_platform.Sessions.find(Id=session_id)
    if len(remaining):
        # Stopping a stopped session is refused; IxNetwork deletes it only
        # by DELETE.
        remaining._delete()
    if len(test_platform.Sessions.find(Id=session_id)):
        raise IxiaSessionRemovalError(f"Session {session_id} still exists after removal")


def _ixia_value_equals(current: t.Any, desired: t.Any) -> bool:
    """Type-coerce-safe comparison of an IxNetwork Multivalue read vs a desired write.

    IxNetwork returns Multivalue `.Values[i]` as strings regardless of the
    semantic Python type — `True` round-trips as `"true"`, `60` as `"60"`,
    etc. A naive `==` between the string read and the bool/int desired
    value always returns False, which would silently disable any skip-if-
    converged optimization. This helper normalizes both sides before comparing.

    Returns True if `current` is semantically equal to `desired` after type
    coercion; False otherwise (including on coercion errors — when in doubt,
    return False so the caller falls through to a write).
    """
    if isinstance(desired, bool):
        return str(current).strip().lower() == str(desired).lower()
    if isinstance(desired, int):
        try:
            return int(current) == desired
        except (TypeError, ValueError):
            return False
    if isinstance(desired, float):
        try:
            return float(current) == desired
        except (TypeError, ValueError):
            return False
    return str(current) == str(desired)


def _set_multivalue_if_changed(
    multivalue: t.Any,
    desired: t.Any,
) -> bool:
    """Set an IxNetwork Multivalue to `desired` only if its current value differs.

    Compare `multivalue.Values[0]` against `desired`. If unchanged, skip the
    write and return False. Otherwise issue `multivalue.Single(value=desired)`
    and return True.

    On ANY exception during the Values read (multivalue in a non-Single
    pattern, network blip, missing attribute), falls through to the write
    — the safe default is "write" because correctness > optimization.

    Used by Pain #1 Lever E paths in `configure_bgp_peers_flap` and
    elsewhere. Backward-compatible: any caller that currently does
    `mv.Single(value=X)` can swap in `_set_multivalue_if_changed(mv, X)`
    without changing observable behavior except for skipping no-op writes.
    """
    try:
        current_values = multivalue.Values
        values_match = current_values and _ixia_value_equals(current_values[0], desired)
        if values_match:
            return False  # already converged, no PATCH issued
    except Exception:
        # Conservative fallback — when the read path is unreliable, prefer
        # the write. This guarantees `_set_multivalue_if_changed(X, Y)` is
        # never a worse choice than the unconditional `Single(value=Y)`.
        pass
    multivalue.Single(value=desired)
    return True


def _set_single_pattern_if_changed(multivalue: t.Any, desired: t.Any) -> bool:
    """Set a Single multivalue only when its compact pattern differs."""
    try:
        pattern_type = str(multivalue.PatternType).strip().lower()
        if pattern_type in {"single", "singlevalue"} and _ixia_value_equals(
            multivalue.Pattern, desired
        ):
            return False
    except (
        IxnIxNetworkError,
        UhdIxNetworkError,
        RequestException,
        AttributeError,
        IndexError,
        KeyError,
        TypeError,
        ValueError,
    ):
        pass
    multivalue.Single(value=desired)
    return True


def _read_ixia_single_pattern(
    multivalue: t.Any,
) -> tuple[t.Any | None, Exception | None]:
    """Return the Single-pattern value or retain a read failure for retries."""
    try:
        return multivalue.Pattern, None
    except (
        IxnIxNetworkError,
        UhdIxNetworkError,
        RequestException,
        AttributeError,
        IndexError,
        KeyError,
        TypeError,
        ValueError,
    ) as error:
        return None, error


# IxNetwork FieldTypeId segment of each IPv4 PHB (ipv4.header.priority.ds.phb.<x>).
_IPV4_PHB_FIELD = {
    ixia_types.PHBTypes.DEFAULT: "defaultPHB",
    ixia_types.PHBTypes.CLASSSELECTOR: "classSelectorPHB",
    ixia_types.PHBTypes.AF: "assuredForwardingPHB",
    ixia_types.PHBTypes.EF: "expeditedForwardingPHB",
}


class IxiaLifecycleClosedError(IxiaOperationStateError):
    pass


class IxiaLifecycleBusyError(IxiaOperationStateError):
    pass

@dataclass(frozen=True)
class _AsyncStatisticsReceipt:
    request_url: str
    poll_url: str


@dataclass
class _StatisticsEpoch:
    active_sends: int = 0
    unfinished_requests: set[str] = field(default_factory=set)
    pending_operations: dict[str, _AsyncStatisticsReceipt] = field(default_factory=dict)
    first_backend_fault: str | None = None
    first_fault_origin: tuple[str, str] | None = None
    first_error: BaseException | None = None
    snapshot_busy: bool = False
    snapshot_request_url: str | None = None

    def fault(self, reason: str, url: str) -> None:
        if self.first_backend_fault is None:
            self.first_backend_fault = reason
            parts = urlsplit(url)
            self.first_fault_origin = (parts.scheme, parts.netloc)

    def has_unfinished_work(self) -> bool:
        return bool(
            self.active_sends
            or self.unfinished_requests
            or self.pending_operations
        )

    def require_settled(self) -> None:
        if self.has_unfinished_work() or self.first_backend_fault:
            if self.first_error is not None:
                raise self.first_error
            raise IxiaOperationStateError(
                "IXIA statistics have an unfinished mutable request: "
                + (self.first_backend_fault or "pending operation")
            )

    def require_send_admission(self, method: str, url: str) -> None:
        parts = urlsplit(url)
        if (
            method.upper() == "GET"
            and self.first_fault_origin == (parts.scheme, parts.netloc)
            and parts.path.endswith("/ixnetwork/globals/appErrors/error")
        ):
            return
        if (
            self.snapshot_busy
            and self.snapshot_request_url is not None
            and not self.has_unfinished_work()
            and method.upper() in ("GET", "PATCH")
        ):
            request = urlsplit(self.snapshot_request_url)
            root = request.path.rsplit("/statistics/", 1)[0]
            if (
                (parts.scheme, parts.netloc) == (request.scheme, request.netloc)
                and parts.path.startswith(root + "/statistics/view/")
                and parts.path.endswith("/data")
                and not parts.query
                and not parts.fragment
            ):
                self.snapshot_busy = False
                self.first_backend_fault = None
                self.first_fault_origin = None
        if self.pending_operations and not (
            method.upper() == "GET" and url in self.pending_operations
        ):
            self.fault(
                "Statistics SDK attempted another request before its pending operation completed",
                url,
            )
        if self.first_backend_fault is not None:
            self.require_settled()

    @staticmethod
    def _is_selected_operation(method: str, url: str) -> bool:
        return method.upper() == "POST" and urlsplit(url).path.rstrip(
            "/"
        ).lower().endswith("/statistics/csvsnapshot/operations/takecsvsnapshot")

    def observe_response(self, method: str, url: str, response: t.Any) -> None:  # noqa: C901
        if self.first_backend_fault is not None:
            return
        pending = self.pending_operations.get(url) if method.upper() == "GET" else None
        status = response.status_code
        if type(status) is not int or not 200 <= status < 300:
            if url in self.unfinished_requests or pending is not None:
                self.fault(
                    f"IXIA mutable statistics request returned HTTP {status}", url
                )
            return
        selected = self._is_selected_operation(method, url)
        operation = (
            method.upper() == "POST" and "/operations/" in urlsplit(url).path.lower()
        )
        if status != 202 and pending is None and not operation:
            self.unfinished_requests.discard(url)
            return
        if status == 202 and pending is None:
            self.unfinished_requests.add(url)
        content = response.content
        synchronous_void = operation and pending is None and status in (200, 204)
        if synchronous_void and not content:
            self.unfinished_requests.discard(url)
            return
        try:
            body = json.loads(content)
        except (ValueError, TypeError):
            self.fault("IXIA statistics operation response is malformed", url)
            return
        if synchronous_void and body is None:
            self.unfinished_requests.discard(url)
            return
        if (
            operation
            and not selected
            and pending is None
            and status != 202
            and not (isinstance(body, dict) and ("state" in body or "url" in body))
        ):
            self.unfinished_requests.discard(url)
            return
        if not isinstance(body, dict):
            self.fault("IXIA statistics operation response is not an object", url)
            return
        if pending is not None and "url" in body:
            reported = body["url"]
            if type(reported) is not str or (
                reported
                and urljoin(
                    pending.request_url,
                    reported if "://" in reported else "/" + reported.lstrip("/"),
                )
                != pending.poll_url
            ):
                self.fault("IXIA statistics terminal status location is not matched", url)
                return
        if pending is None:
            self._observe_accepted_operation(url, body, selected=selected)
        elif body.get("state") == "SUCCESS":
            self.pending_operations.pop(url)
            self.unfinished_requests.discard(pending.request_url)
        elif body.get("state") == "EXCEPTION" and self._is_selected_operation(
            "POST", pending.request_url
        ):
            self.pending_operations.pop(url)
            self._fail_completed_snapshot(pending.request_url, body)
        elif body.get("state") != "IN_PROGRESS":
            self.fault(
                "IXIA statistics pending operation has no matched terminal outcome", url
            )

    def _fail_completed_snapshot(self, url: str, body: dict[str, t.Any]) -> None:
        self.unfinished_requests.discard(url)
        self.snapshot_request_url = url
        message = body.get("message")
        self.snapshot_busy = (
            type(message) is str
            and "Snapshot DefaultSnapshotSettings already in progress" in message
        )
        self.fault(f"CSV snapshot returned terminal EXCEPTION: {message}", url)

    def _observe_accepted_operation(
        self, url: str, body: dict[str, t.Any], *, selected: bool
    ) -> None:  # noqa: C901
        reported = body.get("url")
        state = body.get("state")
        if reported == "" and (
            state == "SUCCESS" or (selected and state == "EXCEPTION")
        ):
            if state == "EXCEPTION":
                self._fail_completed_snapshot(url, body)
            else:
                self.unfinished_requests.discard(url)
            return
        if "url" in body and (type(reported) is not str or not reported):
            self.fault("IXIA statistics operation status location is malformed", url)
            return
        if type(reported) is str and reported:
            poll_url = urljoin(
                url, reported if "://" in reported else "/" + reported.lstrip("/")
            )
            request, poll = urlsplit(url), urlsplit(poll_url)
            if (request.scheme, request.netloc) != (
                poll.scheme,
                poll.netloc,
            ) or not poll.path.startswith(request.path + "/"):
                self.fault("IXIA statistics operation status location is not matched", url)
                return
        else:
            poll_url = url
        if state == "SUCCESS":
            self.unfinished_requests.discard(url)
            return
        if selected and state == "EXCEPTION":
            self._fail_completed_snapshot(url, body)
            return
        self.pending_operations.setdefault(
            poll_url, _AsyncStatisticsReceipt(url, poll_url)
        )
        if state != "IN_PROGRESS" or poll_url == url:
            self.fault("IXIA statistics accepted operation has no matched completion", url)


@dataclass
class _StatisticsScope:
    parent: "_StatisticsScope | None"
    epoch: _StatisticsEpoch
    dispatched: bool = False


class _StatisticsThreadState(threading.local):
    def __init__(self) -> None:
        self.operation: _StatisticsScope | None = None


@dataclass
class _ApplyReceipt:
    on_post: t.Callable[[], None] | None
    posted: bool = False
    poll_url: str | None = None
    terminal_success: bool = False

    @staticmethod
    def is_apply_post(method: str, url: str) -> bool:
        return method.upper() == "POST" and url.lower().endswith(
            "/operations/applyonthefly"
        )

    def before_send(self, method: str, url: str) -> None:
        if self.is_apply_post(method, url):
            if self.posted:
                raise IxiaOperationStateError("Refusing a second ApplyOnTheFly POST")
            self.posted = True
            if self.on_post is not None:
                self.on_post()

    def observe(self, method: str, url: str, response: t.Any) -> None:
        initial = self.is_apply_post(method, url)
        if not initial and not (method.upper() == "GET" and url == self.poll_url):
            return
        if not 200 <= response.status_code < 300:
            return
        try:
            body = response.json()
        except ValueError:
            return
        if not isinstance(body, dict):
            return
        if initial and isinstance(body.get("url"), str) and body["url"]:
            # Match the same resolution used by RestPy for its GET. Do not poll
            # the operation collection, guess an ID, or follow its resultUrl.
            reported_url = body["url"]
            poll_url = urljoin(
                url, reported_url if "://" in reported_url else "/" + reported_url.lstrip("/")
            )
            post, poll = urlsplit(url), urlsplit(poll_url)
            if (
                (post.scheme, post.netloc) != (poll.scheme, poll.netloc)
                or not poll.path.startswith(post.path + "/")
            ):
                raise IxiaOperationStateError("Unexpected ApplyOnTheFly status location")
            self.poll_url = poll_url
        self.terminal_success = body.get("state") == "SUCCESS"

class IxiaLifecycleFence:
    """Process-local admission and retention for single-shot IXIA mutations.

    The state lock is never held across I/O, so teardown can retain the session
    even if the worker holding the mutation lock never returns.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._calls: dict[int, int] = {}
        self._worker: int | None = None
        self._worker_depth = 0
        self._engaged = False
        self._cleanup: int | None = None
        self._sealed = False
        self._closing = False
        self._hold: str | None = None
        self._statistics_hold = False

    @property
    def retained(self) -> bool:
        with self._lock:
            return self._hold is not None

    def retain(self, reason: str, *, statistics_only: bool = False) -> None:
        with self._lock:
            if self._hold is None:
                self._hold = reason
                self._statistics_hold = statistics_only
            elif not statistics_only:
                self._statistics_hold = False

    def retained_idle_by_statistics(self) -> bool:
        """Only a settled statistics read retains the session; nothing is in flight."""
        with self._lock:
            return (
                self._statistics_hold
                and self._worker is None
                and not self._calls
                and self._cleanup is None
            )

    def _require_not_retained(self) -> None:
        if self._hold is not None:
            raise IxiaSessionQuarantinedError(
                f"IXIA session retained for owner reconciliation: {self._hold}"
            )

    def assert_worker_available(self) -> None:
        with self._lock:
            self._require_not_retained()
            if self._worker not in (None, threading.get_ident()):
                raise IxiaLifecycleBusyError("IXIA mutation worker is still active")

    @property
    def worker_busy(self) -> bool:
        with self._lock:
            return self._worker not in (None, threading.get_ident())

    @property
    def worker_is_current(self) -> bool:
        with self._lock:
            return self._worker == threading.get_ident()



    def begin_cleanup(self) -> None:
        with self._lock:
            self._retain_if_worker_active()
            self._require_not_retained()
            self._closing = True

    @contextmanager
    def access(self) -> t.Iterator[None]:
        thread = threading.get_ident()
        with self._lock:
            self._require_not_retained()
            if self._worker not in (None, thread):
                raise IxiaLifecycleBusyError("IXIA mutation worker is still active")
            if self._cleanup not in (None, thread) or (
                (self._sealed or self._closing)
                and self._cleanup != thread
                and not self._calls.get(thread)
            ):
                raise IxiaLifecycleClosedError("IXIA lifecycle is closed for cleanup")
            self._calls[thread] = self._calls.get(thread, 0) + 1
        try:
            yield
        finally:
            with self._lock:
                outstanding = self._calls[thread] - 1
                if outstanding:
                    self._calls[thread] = outstanding
                else:
                    del self._calls[thread]

    @contextmanager
    def worker(self) -> t.Iterator[None]:
        thread = threading.get_ident()
        with self._lock:
            self._require_not_retained()
            if self._sealed or self._closing or self._cleanup is not None:
                raise IxiaOperationStateError("IXIA lifecycle is closed for cleanup")
            if self._worker not in (None, thread) or any(
                owner != thread for owner in self._calls
            ):
                raise IxiaOperationStateError("IXIA is not idle for an exclusive worker")
            self._engaged = True
            self._worker = thread
            self._worker_depth += 1
        try:
            yield
            with self._lock:
                self._require_not_retained()
        finally:
            with self._lock:
                self._worker_depth -= 1
                if not self._worker_depth:
                    self._worker = None

    def _retain_if_worker_active(self) -> None:
        if self._worker is not None and self._hold is None:
            self._hold = "cleanup encountered an unfinished IXIA mutation worker"

    def seal_for_cleanup(self) -> bool:
        """Reject retention and prevent new workers across awaited lease release."""
        with self._lock:
            self._retain_if_worker_active()
            if self._engaged and self._calls and self._hold is None:
                self._hold = "cleanup encountered an unfinished IXIA transport call"
            self._require_not_retained()
            self._sealed = True
            return self._engaged

    @contextmanager
    def cleanup(self) -> t.Iterator[None]:
        with self._lock:
            self._retain_if_worker_active()
            self._require_not_retained()
            if self._cleanup is not None:
                raise IxiaOperationStateError("IXIA cleanup is already active")
            self._cleanup = threading.get_ident()
        try:
            yield
        except BaseException:
            self.retain("IXIA session removal did not complete")
            raise
        finally:
            with self._lock:
                self._cleanup = None

@dataclass
class _CapturePhaseBudget:
    remaining_seconds: float

@dataclass(frozen=True)
class IxiaPacketCapturePhase:
    hostname: str
    session_identity: t.Tuple[str, int]
    vport_hrefs: t.Tuple[t.Tuple[str, str], ...]
    export_name: str

class Ixia:
    OPERATION_TIMEOUT_ERROR = IxiaOperationTimeoutError

    # Class-level defaults so the transport wrapper and the trace phase
    # boundaries can read these unconditionally, including on the 11 test
    # fixtures that construct an `Ixia` with `__init__` patched out.
    # `__init__` overrides all three per instance.
    _tracer: t.Optional[IxiaTracer] = None
    _current_playbook_name: t.Optional[str] = None
    _current_testconfig_name: t.Optional[str] = None
    _defer_traffic_preparation: bool = False
    _statistics_state: _StatisticsThreadState | None = None
    auto_nrz_100g_rs_fec: bool = True
    ixia_primary_chassis: t.Optional[str] = None
    use_tx_rx_sync: bool = True
    bgp_high_scale_route_mode: bool = False
    reserved_hostnames: frozenset[str] = frozenset()
    group_reservation_ended: t.Optional[t.Callable[[str, str], bool]] = None

    def __init__(
        self,
        ixia_config: t.Optional[ixia_types.IxiaConfig] = None,
        logger: t.Optional[logging.Logger] = None,
        session_id: t.Optional[int] = None,  # For linux based API servers only
        session_name: t.Optional[str] = None,
        chassis_ip: t.Optional[str] = None,
        cleanup_config: bool = True,
        teardown_session: bool = True,  # For linux based API servers only
        force_take_port_ownership: bool = False,  # Use with CAUTION!!
        override_traffic_items: bool = False,
        cleanup_failed_setup: bool = True,
        skip_advertised_prefixes_check: bool = False,
        skip_ixia_protocol_verification: bool = False,
        ixia_protocol_verification_timeout: int = 90,
        api_key: t.Optional[str] = None,
        password: t.Optional[str] = API_SERVER_PASSWORD,
        username: t.Optional[str] = API_SERVER_USERNAME,
        ixia_recovery: t.Optional[t.Any] = None,
        trace_api_calls: bool = False,
        auto_nrz_100g_rs_fec: bool = True,
        ixia_primary_chassis: t.Optional[str] = None,
        use_tx_rx_sync: bool = True,
        bgp_high_scale_route_mode: bool = False,
        reserved_hostnames: t.AbstractSet[str] = frozenset(),
        group_reservation_ended: t.Optional[t.Callable[[str, str], bool]] = None,
    ) -> None:
        """Instantiates the object of class Ixia

        Args:
            ixia_configs: Thrift object for feeding the metadata of
                the IXIA configuration

            logger: t.Optional arg. If no logger is provided, the library
                will use its own (DEBUG level)

            session_id: If provided by the user, the tool will search for an
                existing Session with that ID. Else a new one will be
                created on the fly

                NOTE: In case of Windows based API server, there is
                ONLY ONE session. Windows will always default to using
                Session ID 1.
                However, in Linux API Server (standalone|embedded),
                there is multi-session support.

            session_name: Applicable ONLY for Linux based servers that support
                multiple concurrent sessions. If provided by the user,
                tool will search for an existing session with that session
                name. Else, a new one will be created

            cleanup_config: If set to True, this will clean up the existing
                config on the current session and proceed with
                a clean template. If set to False, the pre-created
                IXIA configuration will be reused for that session.

            teardown_session: This applies only for Linux based server that
                can support multiple concurrent session and when we want
                to tear down the current session.

                If set to True, the current session will be completely
                torn down and the socket resources will be released back
                to the server. Else, the session will still be intact even
                after the script execution is complete.

                NOTE: Even though Linux based servers can support upto
                10 concurrent sessions (depending on the hardware resources),
                it is still HIGHLY RECOMMMENDED TO TEAR DOWN THE SESSION
                after usage by setting this flag to True.

                Performance differnce:
                - Time take to create a new session on a Linux Server is
                    approximately 30 seconds
                - If you are reusing an existing session (by referencing
                    an existing session ID and name), then it should take
                    under 10 seconds
                - Session tear down DOES NOT apply to Windows based server
                    as the session is always open!

            force_take_port_ownership: If enabled, will forcibly grab the
                ownership of the IXIA ports if it is currently in a
                'reserved' status.

                NOTE: USE WITH CAUTION!! Because if the port the session is
                trying to reserve is currently owned and worse, if used by
                another engineer or testing tool, then we will force grab it
                and it might not be desired. That is why it is set to False
                by default. In which case, if the port the tool is trying
                to grab an already reserved port it will automatically
                timeout after 600 seconds :)

            api_key: IXIA supports logging in to traffic generator using API keys.
                When provided, this key will be used for authentication
                overring username and password.

            password: Provide a password to log in to Ixia chassis. When not provided,
                the default password will be used for logging in.
            username: Provide a username to log in to Ixia chassis. When not provided,
                the default username will be used for logging in.

            trace_api_calls: Record every IxNetwork REST call to a JSONL file
                (see `ixia_tracer.py`). The file path is logged at construction
                and exposed via the `api_tracer` property so the caller can
                publish it once the run is over.

            auto_nrz_100g_rs_fec: After assigning ports, enable RS-FEC (CL91)
                on 100G NRZ ports that are still on IEEE L1 defaults and do not
                link up, and revert any that still stay down. See
                `configure_nrz_100g_rs_fec`.

            ixia_primary_chassis: Hostname or IP of the chassis-chain primary,
                when it differs from the API server (e.g. every port is on a
                secondary chassis). When set, chassis chain configuration
                always runs, even for single-chassis port configs.

            bgp_high_scale_route_mode: Enable IxNetwork's per-port BGP
                `HighScaleRouteMode` (compact IPv4/IPv6 unicast route-range
                storage) before protocols start. See
                `_apply_bgp_high_scale_route_mode`.

            reserved_hostnames: DUTs this run holds through its own Basset
                reservation. Before creating its session, the run removes a
                session an earlier run of this test left on their IXIA ports.
                See `_remove_stale_sessions`.

            group_reservation_ended: Takes the unixname and group prefix of a
                TAAC session name and returns True only when Basset shows that
                group's reservations have all ended. Before creating its
                session, the run removes such a session.
        """

        self.logger = logger if logger else get_logger()
        self._snapshot_lock = threading.RLock()

        if not (ixia_config or session_id):
            raise InvalidInputError("Either ixia_config or session_id is required")

        self.ixia_config = ixia_config
        self.primary_chassis_ip = (
            self.ixia_config.api_server_ip if self.ixia_config else chassis_ip
        )
        self.ixia_primary_chassis = ixia_primary_chassis

        if session_id and not self.primary_chassis_ip:
            raise InvalidInputError("chassis_ip is required when using session_id")

        self.session: SessionAssistant = None  # pyre-ignore[8]
        self.ixnetwork: Ixnetwork = None  # pyre-ignore[8]
        # Applicable only for IXIA sessions with Linux API server that support
        # concurrent sessions unlike Windows API server with only session (ID=1)
        self.session_name = session_name
        self.session_id = session_id

        # By default, we will NOT let the automation to grab IXIA ports
        # that is already reserved
        self.force_take_port_ownership: bool = force_take_port_ownership
        self.auto_nrz_100g_rs_fec = auto_nrz_100g_rs_fec
        self.use_tx_rx_sync = use_tx_rx_sync
        self.bgp_high_scale_route_mode = bgp_high_scale_route_mode
        self.reserved_hostnames = frozenset(name.lower() for name in reserved_hostnames)
        self.group_reservation_ended = group_reservation_ended
        self.cleanup_config: bool = cleanup_config
        self.teardown_session: bool = teardown_session

        self.ApiKey: t.Optional[str] = api_key
        self.password = password
        self.username = username
        # if port_configs is an empty list, session id of an existing session has been provided
        self.is_existing_session = bool(self.session_id)
        self.override_traffic_items = override_traffic_items

        # Variable to keep chassis type
        # If True chassis is UHD type that requires usage of udh_restpy module
        # We can detect if chassis is UHD if chassis_ip is set to "localuhd"
        self.is_uhd_chassis = self.primary_chassis_ip == "localuhd"
        self.cleanup_failed_setup = cleanup_failed_setup
        self._teardown_complete = False
        self.skip_advertised_prefixes_check = skip_advertised_prefixes_check
        self.skip_ixia_protocol_verification = skip_ixia_protocol_verification
        self.ixia_protocol_verification_timeout = ixia_protocol_verification_timeout
        # Python-side index of vport metadata. Fresh topologies populate it in
        # `assign_ports` / `create_device_groups`; retained sessions and cache
        # hits rebuild it with `rehydrate_vport_indices`.
        self.vport_indices: t.Dict[str, VportIndex] = {}
        self._traffic_start_time: float = 0.0
        self._defer_traffic_preparation = False
        self._deferred_traffic_item_replacements: t.List[t.Tuple[str, str]] = []
        self._deferred_traffic_item_replacement_swaps_started: set[tuple[str, str]] = (
            set()
        )
        self.cfgr_client = ConfigeratorClient()
        self.ptp_configured: bool = False
        self.tag_name_to_device_group_name_list = defaultdict(list)
        self._capture_stopped: bool = (
            False  # Track if we've already stopped packet capture
        )
        self._packet_capture_phase: IxiaPacketCapturePhase | None = None
        # Opt-in IXIA REST API tier soft recovery on 5xx during connect().
        # Type-annotated as Any because the Thrift type cannot be imported
        # from this OSS-shared module. The real type is
        # `taac.test_as_a_config.types.IxiaRecovery`.
        #
        # NOTE on `max_attempts`: the per-call retry loop here is structured
        # to allow exactly ONE in-band recovery attempt per `connect()`
        # invocation regardless of the configured `max_attempts`. Multi-shot
        # in-band retry is intentionally NOT implemented because the outer
        # `@retryable(num_tries=3)` on `_create_basic_setup` already
        # re-enters `connect()` up to 3 times, and the budget is reset on
        # each entry (see the reset block at the top of
        # `_create_basic_setup`). The `max_attempts` field is reserved for a
        # future loop refactor; for now `_DEFAULT_IXIA_RECOVERY.max_attempts`
        # is 1 and any larger value will be silently capped at 1 per
        # `connect()` invocation.
        self.ixia_recovery: t.Optional[t.Any] = ixia_recovery
        # Tracks remaining recovery attempts inside this `_create_basic_setup`
        # invocation. Reset by `_create_basic_setup` before each retry round.
        self._ixia_recovery_attempts_remaining: int = (
            ixia_recovery.max_attempts if ixia_recovery else 1
        )
        # Telemetry context populated by `ensure_ixia_alive` so per-RPC
        # `inband_502_observed` rows can name the playbook / testconfig that
        # was running when a 5xx fired. Optional — emitter tolerates None.
        self._current_playbook_name: t.Optional[str] = None
        self._current_testconfig_name: t.Optional[str] = None
        self._request_deadline_state = threading.local()
        self._statistics_state = _StatisticsThreadState()
        self._request_deadline_wrapper_lock = threading.Lock()
        self._bounded_apply_lock = threading.RLock()
        self._lifecycle_fence = IxiaLifecycleFence()
        self._deadline_wrapped_transport: t.Optional[t.Any] = None
        self._deadline_request_wrapper: t.Optional[t.Any] = None
        self._session_quarantine_reason: t.Optional[str] = None
        self._quarantined_session_identity: t.Optional[t.Tuple[str, int]] = None
        self._scenario_quarantine_generation = 0
        self._scenario_quarantine_record: t.Optional[IxiaScenarioQuarantineRecord] = (
            None
        )
        self._scenario_quarantine_state_lock = threading.RLock()
        self._scenario_quarantine_sequence = 0
        self._scenario_quarantine_materialized_sequence = 0
        self._scenario_quarantine_latches: list[
            tuple[str, object, object, float, float]
        ] = []
        self._scenario_quarantine_last_worker_identity: t.Optional[
            t.Tuple[str, int]
        ] = None
        self._scenario_quarantine_pending = threading.Event()
        self._mutation_transaction_active = threading.Event()
        self._scenario_quarantine_pending_reason: t.Optional[str] = None
        self._scenario_quarantine_pending_payloads: dict[
            str, tuple[str, object, object, float, float]
        ] = {}
        self._tracer: t.Optional[IxiaTracer] = (
            IxiaTracer(path=build_trace_path(), logger=self.logger)
            if trace_api_calls
            else None
        )
        tracer = self._tracer
        if tracer is not None:
            self.logger.info(
                f"{_CYAN}[IXIA]{_RESET} REST API tracing enabled -> {tracer.path}"
            )

    @staticmethod
    def get_formatted_ip_address(ixia_server_ip: str) -> str:
        """API to get the formatted IP address

        Temporary fix to the IXIA APIs bug wherein they don't add the
        escape characters '[' & ']' around the IPv6 addresses while
        creating the REST URLs. No change for the IPv4 addresses.

        Args:
            ixia_server_ip: IPv6 defined as a string.

        Returns:
            A string of IPv6 with added escape characters, else the IPv4
            address as it is.
        """

        try:
            # Adding escape characters if it is an IPv6 address
            return (
                f"[{ixia_server_ip}]"
                if isinstance(ip_address(ixia_server_ip), IPv6Address)
                else ixia_server_ip
            )

        except ValueError:
            # Not a literal IPv4/IPv6 address — treat as a hostname.
            # ixnetwork_restpy's SessionAssistant resolves DNS itself, so
            # passing the hostname through is sufficient. No IPv6 escaping
            # needed for hostnames. Still reject obviously-invalid values
            # (empty/whitespace) so garbage fails here rather than as an
            # opaque IxNetwork session error downstream.
            if not ixia_server_ip or any(c.isspace() for c in ixia_server_ip):
                raise InvalidInputError(
                    f"Invalid IXIA API Server IP address or hostname "
                    f"{ixia_server_ip!r}. Please check!"
                )
            return ixia_server_ip

    @staticmethod
    def get_port_identifier(port_name: str) -> str:
        """API to get the port identifier

        Gets the appropriate port identifier name.

        Args:
            port_name: Given port name as a string.

        Returns:
            A string with the appropriate port name.
        """

        if port_name.isdigit():
            return f"PORT_{port_name}"
        else:
            # Normalize hostname part to UQDN to ensure consistent keys
            # regardless of whether FQDN or UQDN is provided.
            if ":" in port_name:
                hostname, interface = port_name.split(":", 1)
                port_name = f"{to_fb_uqdn(hostname)}:{interface}"
            return port_name.upper()

    def connect(self) -> None:
        with self._lifecycle_access():
            self._connect()

    def _remote_session_identity(
        self, session: t.Optional[t.Any] = None
    ) -> t.Optional[t.Tuple[str, int]]:
        assistant = session if session is not None else self.session
        try:
            remote_session = assistant.Session
            return (
                str(self.primary_chassis_ip),
                int(remote_session.Id),
            )
        except (AttributeError, TypeError, ValueError):
            return None

    @property
    def api_tracer(self) -> t.Optional[IxiaTracer]:
        """The REST call tracer, or None when `trace_api_calls` was not set."""
        return self._tracer

    def rotate_api_trace_phase(self, phase: str) -> t.Optional[IxiaTraceSlice]:
        """Close the current trace slice and start recording into `phase`.

        Returns the slice that was just closed so the caller can publish it,
        or None when tracing is off or the trace is already closed.
        """
        tracer = self._tracer
        if tracer is None:
            return None
        try:
            return tracer.rotate(phase)
        except Exception as exc:
            self.logger.warning(
                f"{_YELLOW}[IXIA]{_RESET} ixia api trace: phase rotation to "
                f"{phase!r} failed: {exc!r}"
            )
            return None

    def _publish_trace_session_preamble(self) -> None:
        """Record the chassis, session and port map the trace was taken against.

        Without this a slice is a list of URLs against an anonymous session:
        Keysight cannot replay it, and nobody reading it six weeks later can
        tell which physical ports the calls drove.
        """
        tracer = self._tracer
        if tracer is None:
            return
        try:
            tracer.set_session_preamble(
                IxiaTraceSessionPreamble(
                    record_type=RECORD_TYPE_SESSION_PREAMBLE,
                    seq=0,
                    recorded_at=time.time(),
                    chassis_ip=str(self.primary_chassis_ip),
                    session_id=self.session_id,
                    session_name=self.session_name,
                    restpy_version=_restpy_version(),
                    is_uhd_chassis=self.is_uhd_chassis,
                    force_take_port_ownership=self.force_take_port_ownership,
                    ports=self._trace_port_mappings(),
                    traffic_items=self._trace_traffic_item_names(),
                )
            )
        except Exception as exc:
            self.logger.warning(
                f"{_YELLOW}[IXIA]{_RESET} ixia api trace: session preamble "
                f"failed: {exc!r}"
            )

    def _trace_port_mappings(self) -> t.Tuple[IxiaTracePortMapping, ...]:
        """Slot/port to vport to DUT interface, from the declarative config.

        Read from `ixia_config` so trace preamble construction does not depend
        on whether fresh setup or retained-session rehydration has completed.
        The vport name is the same deterministic `DESIRED_VPORT_NAME` render
        used by both paths.
        """
        config = self.ixia_config
        port_configs = getattr(config, "port_configs", None) if config else None
        mappings = []
        for port_config in port_configs or []:
            phy = port_config.phy_port_config
            port_identifier = self.get_port_identifier(port_config.port_name)
            mappings.append(
                IxiaTracePortMapping(
                    dut_interface=port_config.port_name,
                    chassis_ip=phy.chassis_ip,
                    slot=phy.slot_number,
                    port=phy.port_number,
                    vport_name=DESIRED_VPORT_NAME.format(
                        port_identifier=port_identifier
                    ),
                )
            )
        return tuple(mappings)

    def _trace_traffic_item_names(self) -> t.Tuple[str, ...]:
        """The names `create_traffic_items` gives the items on the chassis."""
        config = self.ixia_config
        traffic_items = getattr(config, "traffic_items", None) if config else None
        return tuple(
            item.name or Ixia.get_traffic_item_name(item)
            for item in traffic_items or []
        )

    def _install_request_deadline_wrapper(self) -> None:
        with self._request_deadline_wrapper_lock:
            self._install_request_deadline_wrapper_locked(self.session)

    def _install_request_deadline_wrapper_locked(self, session: t.Any) -> None:
        """Replace the restpy transport callable with the deadline + trace wrapper.

        Every IxNetwork REST call funnels through this one `requests.Session`
        method, so tracing wraps the whole call rather than living inside the
        deadline branch: calls made outside a `request_deadline()` scope take
        the no-deadline early return in `_send_with_deadline` and would
        otherwise never be recorded.

        Re-entrant by design: `connect()` and every `request_deadline()`
        scope call this under lock, including after in-band 5xx recovery.
        """
        connection = session.TestPlatform._connection
        transport = connection._session
        current_request = transport.request
        # The guard reads a mark on the wrapper rather than the single-slot
        # bookkeeping below, which only remembers the most recently wrapped
        # transport: reinstalling against an earlier one would otherwise nest
        # a second wrapper and double both the deadline layer and the trace.
        if getattr(current_request, _TRACED_REQUEST_OWNER, None) is self:
            self._deadline_wrapped_transport = transport
            self._deadline_request_wrapper = current_request
            return

        @functools.wraps(current_request)
        def traced_request_with_deadline(*args: t.Any, **kwargs: t.Any) -> t.Any:
            with self._lifecycle_access():
                return self._trace_and_send(current_request, args, kwargs)

        setattr(traced_request_with_deadline, _TRACED_REQUEST_OWNER, self)
        transport.request = traced_request_with_deadline
        self._deadline_wrapped_transport = transport
        self._deadline_request_wrapper = traced_request_with_deadline
        if self._tracer is not None:
            self._tracer.set_app_errors_fetch(
                self._build_app_errors_fetch(connection, current_request)
            )

    def _build_app_errors_fetch(
        self, connection: t.Any, send: t.Callable[..., t.Any]
    ) -> t.Callable[[str], t.Any]:
        """A GET of `/globals/appErrors/error` that cannot recurse.

        `send` is the transport callable captured BEFORE the tracing wrapper
        replaced it, so the fetch the tracer issues from inside that wrapper
        does not re-enter it. The tracer's reentrancy flag is a second line of
        defense, not the only one.

        No deadline is applied either: the fetch runs after the call it
        explains has already failed, and inheriting an expired deadline would
        drop exactly the evidence being collected.
        """

        def fetch(url: str) -> t.Any:
            return send(
                "GET",
                url,
                headers=getattr(connection, "_headers", None),
                verify=getattr(connection, "_verify_cert", False),
                allow_redirects=False,
                timeout=_APP_ERRORS_FETCH_TIMEOUT_SECONDS,
            )

        return fetch

    def _trace_and_send(
        self,
        send: t.Callable[..., t.Any],
        args: t.Tuple[t.Any, ...],
        kwargs: t.Dict[str, t.Any],
    ) -> t.Any:
        tracer = self._tracer
        if tracer is None:
            return self._send_with_deadline(send, args, kwargs)
        span = self._begin_trace_span(tracer, args, kwargs)
        if span is None:
            return self._send_with_deadline(send, args, kwargs)
        try:
            response = self._send_with_deadline(send, args, kwargs)
        except BaseException as error:
            self._record_trace_outcome(tracer.fail, span, error)
            raise
        self._record_trace_outcome(tracer.finish, span, response)
        return response

    def _send_with_deadline(
        self,
        send: t.Callable[..., t.Any],
        args: t.Tuple[t.Any, ...],
        kwargs: t.Dict[str, t.Any],
    ) -> t.Any:
        state = self._request_deadline_state
        deadline = getattr(state, "deadline", None)
        if deadline is None:
            return send(*args, **kwargs)
        remaining = deadline - time.monotonic()
        phase = getattr(state, "phase", "IXIA operation")
        if remaining <= 0:
            raise IxiaOperationTimeoutError(
                f"{phase} request deadline expired",
                deadline_expired=True,
            )
        request_ceiling = getattr(state, "request_ceiling", None)
        if request_ceiling is not None:
            remaining = min(remaining, request_ceiling)
        kwargs["timeout"] = cap_timeout_at_deadline(kwargs.get("timeout"), remaining)
        no_replay = getattr(state, "no_replay", False)
        receipt: _ApplyReceipt | None = getattr(state, "apply_receipt", None)
        method, url = extract_request_method_and_url(args, kwargs) if receipt else ("", "")
        if receipt is not None:
            receipt.before_send(method, url)
        if no_replay:
            kwargs["allow_redirects"] = False
        try:
            response = self._send_statistics_transport(send, args, kwargs)
        except IxiaOperationTimeoutError:
            raise
        except (TimeoutError, RequestsTimeout) as error:
            raise IxiaOperationTimeoutError(
                f"{phase} transport request timed out",
                deadline_expired=time.monotonic() >= deadline,
            ) from error
        if no_replay and (
            response.status_code == 409 or 300 <= response.status_code < 400
        ):
            # RestPy follows redirects and reissues 409s in _send_recv. Stop it
            # before the SDK can repeat a possibly accepted mutation.
            raise IxiaOperationStateError(
                f"{phase} got HTTP {response.status_code}; replay is disabled"
            )
        if receipt is not None:
            receipt.observe(method, url, response)
        return response

    def _begin_trace_span(
        self,
        tracer: IxiaTracer,
        args: t.Tuple[t.Any, ...],
        kwargs: t.Dict[str, t.Any],
    ) -> t.Optional[IxiaTraceSpan]:
        """Open a trace span, or None when the call cannot be described.

        restpy drives the transport two ways. `Connection._request` forwards
        everything as keywords; the file-transfer, 409-retry and async-poll
        helpers pass `("GET", url, ...)` positionally. A call shape the
        extractors do not understand is therefore a real possibility, and
        returning None sends the request untraced rather than failing a REST
        call that tracing was only ever meant to observe.
        """
        try:
            state = self._request_deadline_state
            method, url = extract_request_method_and_url(args, kwargs)
            return tracer.begin(
                method=method,
                url=url,
                request_body=extract_request_body(kwargs),
                # The stats sampler thread never enters an `@external_api`
                # scope, so its rows carry op=None. The URL still names them.
                op=getattr(state, "op", None),
                phase=getattr(state, "phase", None),
                playbook=self._current_playbook_name,
                testconfig=self._current_testconfig_name,
            )
        except Exception:
            self.logger.exception(
                f"{_YELLOW}[IXIA]{_RESET} ixia api trace: span setup failed, "
                "issuing the request untraced"
            )
            return None

    def _record_trace_outcome(
        self,
        write: t.Callable[[IxiaTraceSpan, t.Any], None],
        span: IxiaTraceSpan,
        outcome: t.Any,
    ) -> None:
        """Write one trace record, swallowing any tracer failure.

        A tracer fault must never replace the REST result the caller is
        waiting on: on the success path it would turn a good call into a
        failed one, and on the failure path it would hide the real exception
        behind the tracer's. Same discipline `_emit_inband_502` applies to
        its Scuba write.
        """
        try:
            write(span, outcome)
        except Exception:
            self.logger.exception(
                f"{_YELLOW}[IXIA]{_RESET} ixia api trace: failed to record "
                f"{span.method} {span.url}"
            )

    def request_deadline(
        self, timeout_seconds: float, phase: str
    ) -> AbstractContextManager[None]:
        return self._request_deadline_scope(
            timeout_seconds, phase, inherit_parent_deadline=True
        )

    def _independent_request_deadline(
        self, timeout_seconds: float, phase: str
    ) -> AbstractContextManager[None]:
        return self._request_deadline_scope(
            timeout_seconds, phase, inherit_parent_deadline=False
        )

    @contextmanager
    def _request_deadline_scope(
        self,
        timeout_seconds: float,
        phase: str,
        *,
        inherit_parent_deadline: bool,
    ) -> t.Iterator[None]:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self._install_request_deadline_wrapper()
        state = self._request_deadline_state
        previous_deadline = getattr(state, "deadline", None)
        previous_phase = getattr(state, "phase", None)
        requested_deadline = time.monotonic() + timeout_seconds
        inherit_parent = (
            inherit_parent_deadline
            and previous_deadline is not None
            and previous_deadline <= requested_deadline
        )
        if inherit_parent:
            state.deadline = previous_deadline
            state.phase = previous_phase or phase
        else:
            state.deadline = requested_deadline
            state.phase = phase
        try:
            yield
        finally:
            if previous_deadline is None:
                if hasattr(state, "deadline"):
                    del state.deadline
            else:
                state.deadline = previous_deadline
            if previous_phase is None:
                if hasattr(state, "phase"):
                    del state.phase
            else:
                state.phase = previous_phase

    def mutation_transaction(
        self, *, expires_at_monotonic: float | None = None
    ) -> AbstractContextManager[None]:
        """Serialize a transaction; bounded callers also cap mutex admission."""
        if expires_at_monotonic is None:
            return self._mutation_transaction_scope()
        return self._mutation_transaction_scope(
            expires_at_monotonic=expires_at_monotonic
        )

    def _acquire_mutation_lock(self, expires_at_monotonic: float | None) -> None:
        if expires_at_monotonic is None:
            self._bounded_apply_lock.acquire()
            return
        if not math.isfinite(expires_at_monotonic):
            raise ValueError("mutation transaction expiry must be finite")
        remaining = expires_at_monotonic - time.monotonic()
        if remaining <= 0 or not self._bounded_apply_lock.acquire(
            timeout=min(remaining, threading.TIMEOUT_MAX)
        ):
            raise IxiaMutationLockTimeoutError(
                "IXIA mutation lock deadline expired before dispatch",
                deadline_expired=True,
            )
        if time.monotonic() >= expires_at_monotonic:
            self._bounded_apply_lock.release()
            raise IxiaMutationLockTimeoutError(
                "IXIA mutation lock acquired after its deadline before dispatch",
                deadline_expired=True,
            )

    @contextmanager
    def _mutation_transaction_scope(
        self, *, expires_at_monotonic: float | None = None
    ) -> t.Iterator[None]:
        self._acquire_mutation_lock(expires_at_monotonic)
        released = False
        try:
            with self._lifecycle_access(), self._scenario_quarantine_guard():
                pending = self._scenario_quarantine_pending
                if pending.is_set():
                    error = IxiaSessionQuarantinedError(
                        "pending unverified-operation quarantine"
                    )
                    error.add_note(self.scenario_quarantine_diagnostics_nonblocking())
                    raise error
                self.assert_session_not_quarantined()
                state = self._request_deadline_state
                previous_depth = getattr(state, "mutation_scope_depth", 0)
                active = self._mutation_transaction_active
                if not previous_depth:
                    active.set()
                    state.quarantine_identity = (
                        self._scenario_quarantine_last_worker_identity
                    )
                state.mutation_scope_depth = previous_depth + 1
            try:
                yield
            finally:
                state.mutation_scope_depth = previous_depth
                if not previous_depth:
                    with self._scenario_quarantine_guard():
                        try:
                            self._materialize_pending_quarantine_locked(
                                state.quarantine_identity
                            )
                        finally:
                            active.clear()
                            self._bounded_apply_lock.release()
                            released = True
        finally:
            if not released:
                self._bounded_apply_lock.release()

    def _scenario_quarantine_guard(self) -> AbstractContextManager[object]:
        return self._scenario_quarantine_state_lock

    def _materialize_pending_quarantine_locked(
        self, identity: t.Optional[t.Tuple[str, int]]
    ) -> None:
        payload = self._scenario_quarantine_pending_payloads.get("first")
        if payload is None:
            return
        record = self._scenario_quarantine_record
        sequence = self._scenario_quarantine_sequence
        if (
            record is None
            or self._scenario_quarantine_materialized_sequence != sequence
        ):
            self._scenario_quarantine_generation += 1
        elif record.session_identity is not None or identity is None:
            return
        self._scenario_quarantine_record = IxiaScenarioQuarantineRecord(
            generation=self._scenario_quarantine_generation,
            reason=payload[0],
            baseline=payload[1],
            mutation_journal=payload[2],
            expires_at_monotonic=payload[3],
            created_at_monotonic=payload[4],
            session_identity=identity
            if identity is not None
            else (record.session_identity if record is not None else None),
        )
        self._scenario_quarantine_materialized_sequence = sequence

    def session_quarantined_nonblocking(self) -> bool:
        """Read only real quarantine state, never the REST transaction mutex."""
        with self._scenario_quarantine_guard():
            pending = self._scenario_quarantine_pending
            return (
                self._session_quarantine_reason is not None
                or self._scenario_quarantine_record is not None
                or (pending.is_set())
            )

    def scenario_quarantine_diagnostics_nonblocking(self) -> str:
        """Expose retained cause count and a bounded recent view without REST."""
        with self._scenario_quarantine_guard():
            record = self._scenario_quarantine_record
            primary = (
                (
                    record.reason
                    if record is not None
                    else self._scenario_quarantine_pending_reason
                )
                or self._session_quarantine_reason
                or "unverified operation"
            )
            latches = self._scenario_quarantine_latches
            count = len(latches)
            recent = tuple(latch[0][:240] for latch in latches[-8:])
        return f"quarantine primary={primary[:240]!r}; retained_latches={count}; recent_causes={recent!r}"

    def session_unavailable_nonblocking(self) -> bool:
        """Reject pending quarantine or a busy session without waiting for REST."""
        pending = self._scenario_quarantine_pending
        if pending.is_set():
            return True
        if not self._bounded_apply_lock.acquire(blocking=False):
            return True
        try:
            return (
                self._session_quarantine_reason is not None
                or self._scenario_quarantine_record is not None
                or (pending.is_set())
            )
        finally:
            self._bounded_apply_lock.release()

    def quarantine_scenario_nonblocking(
        self,
        reason: str,
        baseline: object,
        mutation_journal: object,
        expires_at_monotonic: float,
    ) -> bool:
        """Latch complete evidence without waiting for REST; retain every new epoch."""
        incoming = (
            reason,
            baseline,
            mutation_journal,
            expires_at_monotonic,
            time.monotonic(),
        )
        with self._scenario_quarantine_guard():
            pending = self._scenario_quarantine_pending
            payloads = self._scenario_quarantine_pending_payloads
            record = self._scenario_quarantine_record
            if "first" not in payloads and record is not None:
                payloads["first"] = (
                    record.reason,
                    record.baseline,
                    record.mutation_journal,
                    record.expires_at_monotonic,
                    record.created_at_monotonic,
                )
            payload = payloads.setdefault("first", incoming)
            self._scenario_quarantine_latches.append(incoming)
            self._scenario_quarantine_sequence = self._scenario_quarantine_sequence + 1
            self._scenario_quarantine_pending_reason = payload[0]
            pending.set()
            active = self._mutation_transaction_active
            state = self._request_deadline_state
            admitted_worker = getattr(state, "mutation_scope_depth", 0) > 0
            if active.is_set() and not admitted_worker:
                return False
            self._materialize_pending_quarantine_locked(
                self._scenario_quarantine_last_worker_identity
            )
            return True

    def capture_scenario_identity_for_preparation(
        self,
    ) -> t.Optional[t.Tuple[str, int]]:
        identity = self._remote_session_identity()
        with self._scenario_quarantine_guard():
            self._scenario_quarantine_last_worker_identity = identity
        return identity

    def materialize_scenario_quarantine_on_worker(self) -> None:
        """Publish with preparation-cached identity; finalization performs no REST."""
        state = self._request_deadline_state
        if not getattr(state, "mutation_scope_depth", 0):
            raise RuntimeError(
                "quarantine identity requires a serialized mutation worker"
            )
        with self._scenario_quarantine_guard():
            self._materialize_pending_quarantine_locked(state.quarantine_identity)

    @property
    def session_quarantined(self) -> bool:
        fence = self._lifecycle_fence
        if fence is not None and fence.retained:
            return True
        return self.session_quarantined_nonblocking()

    @property
    def scenario_quarantine_record(
        self,
    ) -> t.Optional[IxiaScenarioQuarantineRecord]:
        with self._bounded_apply_lock:
            return self._scenario_quarantine_record

    def assert_session_not_quarantined(self) -> None:
        fence = self._lifecycle_fence
        try:
            with fence.access() if fence is not None else nullcontext():
                self._assert_native_session_not_quarantined()
        except IxiaLifecycleBusyError:
            self._assert_native_session_not_quarantined()
            raise

    def _assert_native_session_not_quarantined(self) -> None:
        with self._scenario_quarantine_guard():
            reason = self._session_quarantine_reason
            record = self._scenario_quarantine_record
            pending = self._scenario_quarantine_pending
            pending_reason = self._scenario_quarantine_pending_reason
        if record is not None:
            expiry = (
                "expired; explicit recovery is required" if record.expired else "active"
            )
            error = IxiaSessionQuarantinedError(
                "IXIA session is quarantined after an unverified churn restore: "
                f"{record.reason} (generation={record.generation}, {expiry})"
            )
            error.add_note(self.scenario_quarantine_diagnostics_nonblocking())
            raise error
        if reason is not None:
            error = IxiaSessionQuarantinedError(
                f"IXIA session is quarantined after an ambiguous operation: {reason}"
            )
            error.add_note(self.scenario_quarantine_diagnostics_nonblocking())
            raise error
        state = self._request_deadline_state
        admitted_mutation = getattr(state, "mutation_scope_depth", 0) > 0
        if pending.is_set() and not admitted_mutation:
            error = IxiaSessionQuarantinedError(
                f"IXIA session has pending unverified-operation quarantine: {pending_reason}"
            )
            error.add_note(self.scenario_quarantine_diagnostics_nonblocking())
            raise error

    def quarantine_scenario(
        self,
        reason: str,
        baseline: object,
        mutation_journal: object,
        expires_at_monotonic: float,
    ) -> IxiaScenarioQuarantineRecord:
        created_at = time.monotonic()
        if expires_at_monotonic <= created_at:
            raise ValueError("scenario quarantine expiry must be in the future")
        with self._bounded_apply_lock:
            identity = self._remote_session_identity()
            with self._scenario_quarantine_guard():
                self._scenario_quarantine_sequence = (
                    self._scenario_quarantine_sequence + 1
                )
                if (
                    self._scenario_quarantine_pending_payloads.get(
                        "first"
                    )
                    is not None
                ):
                    self._scenario_quarantine_latches.append(
                        (
                            reason,
                            baseline,
                            mutation_journal,
                            expires_at_monotonic,
                            created_at,
                        )
                    )
                    self._materialize_pending_quarantine_locked(identity)
                    retained = self._scenario_quarantine_record
                    assert retained is not None
                    return retained
                self._scenario_quarantine_generation += 1
                record = IxiaScenarioQuarantineRecord(
                    generation=self._scenario_quarantine_generation,
                    reason=reason,
                    baseline=baseline,
                    mutation_journal=mutation_journal,
                    created_at_monotonic=created_at,
                    expires_at_monotonic=expires_at_monotonic,
                    session_identity=identity,
                )
                self._scenario_quarantine_record = record
                self._scenario_quarantine_materialized_sequence = (
                    self._scenario_quarantine_sequence
                )
                return record

    def reset_scenario_quarantine(
        self,
        generation: int,
        *,
        restoration_verified: bool = False,
        session_reset: bool = False,
    ) -> None:
        with self._scenario_quarantine_guard():
            active = self._mutation_transaction_active
            if active.is_set():
                raise IxiaSessionQuarantinedError("quarantine worker has not settled")
            record = self._scenario_quarantine_record
            if record is None:
                raise IxiaSessionQuarantinedError(
                    "no settled scenario quarantine to reset"
                )
            if record.generation != generation:
                raise IxiaSessionQuarantinedError(
                    "scenario quarantine generation changed"
                )
            sequence = self._scenario_quarantine_sequence
        current_identity = self._remote_session_identity()
        with self._scenario_quarantine_guard():
            if (
                self._scenario_quarantine_record is not record
                or self._scenario_quarantine_sequence != sequence
                or (active.is_set())
            ):
                raise IxiaSessionQuarantinedError(
                    "new quarantine or active worker during reset"
                )
            verified_same_session = (
                restoration_verified
                and record.session_identity is not None
                and current_identity == record.session_identity
            )
            replaced_session = (
                session_reset
                and record.session_identity is not None
                and current_identity is not None
                and current_identity != record.session_identity
            )
            if not verified_same_session and not replaced_session:
                raise IxiaSessionQuarantinedError(
                    "scenario quarantine reset requires verified restoration on the "
                    "captured session or an explicitly replaced remote session"
                )
            self._scenario_quarantine_record = None
            pending = self._scenario_quarantine_pending
            pending.clear()
            self._scenario_quarantine_pending_reason = None
            self._scenario_quarantine_pending_payloads.clear()
            self._scenario_quarantine_latches.clear()
            self._scenario_quarantine_sequence = sequence + 1
            self._scenario_quarantine_materialized_sequence = sequence + 1
            self._scenario_quarantine_last_worker_identity = current_identity

    def _quarantine_session(self, reason: str) -> None:
        with self._bounded_apply_lock:
            self._session_quarantine_reason = reason
            self._quarantined_session_identity = self._remote_session_identity()

    def _abort_apply_on_the_fly(self, timeout_seconds: float) -> Exception | None:
        try:
            with self._independent_request_deadline(
                timeout_seconds, "AbortApplyOnTheFly"
            ):
                self.ixnetwork.Globals.Topology.AbortApplyOnTheFly()
        except (
            IxiaOperationTimeoutError,
            IxnIxNetworkError,
            UhdIxNetworkError,
            RequestException,
        ) as error:
            return error
        except Exception as error:
            reason = (
                "ApplyOnTheFly timed out and AbortApplyOnTheFly raised an "
                f"unexpected error: {type(error).__name__}: {error}"
            )
            self._quarantine_session(reason)
            self.logger.exception(reason)
            raise
        return None

    def apply_changes_bounded(
        self,
        timeout_seconds: float,
        *,
        abort_timeout_seconds: float = 10.0,
        sleep_timer: int = 0,
    ) -> None:
        """Apply pending topology changes without retrying an ambiguous timeout."""
        if not 0 < timeout_seconds < float("inf"):
            raise ValueError("timeout_seconds must be finite and positive")
        if not 0 < abort_timeout_seconds < float("inf"):
            raise ValueError("abort_timeout_seconds must be finite and positive")
        with self._bounded_apply_admission(), self.request_deadline(timeout_seconds, "ApplyOnTheFly"):
            self.assert_session_not_quarantined()
            try:
                self.ixnetwork.Globals.Topology.ApplyOnTheFly()
            except IxiaOperationTimeoutError as error:
                abort_error = self._abort_apply_on_the_fly(abort_timeout_seconds)
                if abort_error is None:
                    error.add_note(
                        "AbortApplyOnTheFly acknowledged by the IXIA server"
                    )
                else:
                    reason = (
                        f"ApplyOnTheFly timed out and abort failed: "
                        f"{type(abort_error).__name__}: {abort_error}"
                    )
                    self._quarantine_session(reason)
                    error.add_note(reason)
                    self.logger.error(reason)
                raise
            if sleep_timer:
                deadline = getattr(self._request_deadline_state, "deadline", None)
                if deadline is None:
                    raise IxiaOperationStateError(
                        "ApplyOnTheFly operation deadline state is missing"
                    )
                remaining = deadline - time.monotonic()
                if sleep_timer + 1.0 > remaining:
                    raise IxiaOperationTimeoutError(
                        "ApplyOnTheFly sleep leaves insufficient operation "
                        "deadline margin"
                    )
                time.sleep(sleep_timer)
            self.logger.debug(
                "[GLOBAL] Successfully applied bounded changes on the fly"
            )

    @staticmethod
    def _raise_session_unavailable(exc: Exception) -> t.NoReturn:
        # Anchor numeric tokens with word boundaries and word-boundary the
        # keyword tokens so substrings like `"created 401 records"` or
        # `"credential store updated"` don't spuriously mask a fallback-eligible
        # 5xx as an auth failure.
        message = str(exc).lower()
        auth_patterns = (
            r"\b401\b",
            r"\b403\b",
            r"\bapi[ _-]?key\b",
            r"\bauthentication\b",
            r"\bauthorization\b",
            r"\bcredential(s|)\b",
            r"\bforbidden\b",
            r"\bunauthorized\b",
        )
        if any(re.search(pattern, message) for pattern in auth_patterns):
            raise exc
        raise IxiaSessionUnavailableError(
            f"Unable to create IXIA session: {type(exc).__name__}: {exc}"
        ) from exc

    _RECOVERY_TRIGGER_TOKENS: t.Tuple[str, ...] = ("502", "503", "504")

    def _is_recovery_eligible_5xx(self, exc: BaseException) -> bool:
        """Just the opt-in + 5xx-token check — NO budget gating.

        Used by the per-RPC `@external_api` wrapper and the cross-playbook
        `ensure_ixia_alive` gate, both of which are event-driven by
        independent 5xx events spread out over time. The 30-min cooldown
        inside `restart_ixnetwork` is the rate limit for these paths; the
        per-connect `_ixia_recovery_attempts_remaining` budget intentionally
        does NOT apply (otherwise a single connect-time recovery exhausts
        the counter and silently blocks every subsequent in-band recovery
        for the rest of the run).

        Defensive `getattr` reads: Ixia instances constructed via mock /
        `Ixia.__init__` bypass paths (used by some unit tests) may not
        have `ixia_recovery` set. Treat missing as recovery-disabled — the
        wrapper then degrades to the previous no-op pass-through behavior.
        """
        ixia_recovery = getattr(self, "ixia_recovery", None)
        if ixia_recovery is None or not getattr(ixia_recovery, "enabled", False):
            return False
        msg = f"{type(exc).__name__}: {exc!s}"
        return any(token in msg for token in self._RECOVERY_TRIGGER_TOKENS)

    def _should_attempt_recovery(self, exc: BaseException) -> bool:
        """Connect-time path: eligibility + per-connect attempts budget.

        Adds `_ixia_recovery_attempts_remaining > 0` on top of
        `_is_recovery_eligible_5xx`. This budget bounds the **inner retry
        loop** in `_create_basic_setup`, which retries the SAME connect
        operation up to `max_attempts` times within one TaacRunner setup —
        without it that loop could thrash indefinitely.
        """
        if not self._is_recovery_eligible_5xx(exc):
            return False
        if getattr(self, "_ixia_recovery_attempts_remaining", 0) <= 0:
            return False
        return True

    def _attempt_inband_recovery(self) -> bool:
        with self._lifecycle_access():
            return self._attempt_inband_recovery_unfenced()

    def _extract_5xx_status(self, exc: BaseException) -> int:
        """Best-effort numeric status for telemetry (defaults to 502)."""
        msg = f"{type(exc).__name__}: {exc!s}"
        for tok in self._RECOVERY_TRIGGER_TOKENS:
            if tok in msg:
                return int(tok)
        return 502

    def _emit_inband_502(self, op_name: str, exc: BaseException, source: str) -> None:
        """Best-effort `inband_502_observed` Scuba write.

        Fires the moment a 5xx is caught — BEFORE recovery — so the
        underlying rate is queryable even when recovery is cooldown-blocked
        (and can't be inferred from the `recovery_attempt` denominator).
        Silent under OSS / if the recovery lib is unavailable.
        """
        if TAAC_OSS:
            return
        try:
            from taac.ixia.recovery import emit_inband_502_scuba
        except ImportError:
            return
        try:
            emit_inband_502_scuba(
                chassis=str(self.primary_chassis_ip),
                op_name=op_name,
                http_status=self._extract_5xx_status(exc),
                source=source,
                session_id=self.session_id,
                playbook_name=self._current_playbook_name,
                testconfig_name=self._current_testconfig_name,
            )
        except Exception as e:
            # Telemetry must never escalate to a test failure.
            self.logger.warning(
                f"{_YELLOW}[IXIA]{_RESET} emit_inband_502 failed: {e!r}"
            )

    def ensure_ixia_alive(
        self,
        playbook_name: t.Optional[str] = None,
        testconfig_name: t.Optional[str] = None,
    ) -> None:
        """Cross-playbook health gate (called by `TaacRunner` between playbooks).

        Refreshes the telemetry context, then — when a session already exists —
        probes IXIA health and fires `_attempt_inband_recovery` if the chassis
        is in a Jetty-wedge state (`API_DOWN_502` / `API_DOWN_OTHER`). This
        catches the cross-playbook cascade where the chassis wedges between
        playbooks (no in-flight RPC fires the per-RPC wrapper) and every
        subsequent playbook would inherit the dead session.

        Intentionally minimal: no per-playbook recovery budget (the chassis-
        wide 30-min cooldown inside `restart_ixnetwork` is the rate limit),
        no sticky "session rebuilt" flag (if the recovery rebuilt the session,
        the first RPC in this playbook will fail with a session-gone error
        which the runner records honestly — same outcome, no new state).

        `HEALTHY` / `AUTH_FAILED` / `CHASSIS_DOWN` / `UNREACHABLE` are all
        skipped: only the Jetty-wedge variants are recoverable by a soft
        restart.
        """
        # Always refresh telemetry context, even when recovery is disabled.
        # Assign unconditionally so callers can pass `None` to clear stale
        # context between testconfigs (otherwise a prior playbook's name
        # could bleed into later `inband_502_observed` rows — see Devmate
        # review of D109398929 V1).
        self._current_playbook_name = playbook_name
        self._current_testconfig_name = testconfig_name
        if TAAC_OSS or self.session_id is None:
            return
        if self.ixia_recovery is None or not getattr(
            self.ixia_recovery, "enabled", False
        ):
            return
        try:
            from taac.ixia.recovery import (
                classify_health,
                HealthStatus,
            )
        except ImportError:
            return
        try:
            health = classify_health(
                str(self.primary_chassis_ip),
                username=str(self.username),
                password=self.password,
            )
        except Exception as e:
            # Probe failure isn't itself proof of a wedge — log and let the
            # playbook proceed (the per-RPC wrapper still guards every call).
            self.logger.warning(
                f"{_YELLOW}[IXIA]{_RESET} ensure_ixia_alive probe raised "
                f"{type(e).__name__}: {e!r} — skipping gate"
            )
            return
        status = health.get("status")
        if status not in (HealthStatus.API_DOWN_502, HealthStatus.API_DOWN_OTHER):
            # HEALTHY / AUTH_FAILED → not wedged. CHASSIS_DOWN / UNREACHABLE →
            # hardware/network issue, not fixable by a soft restart.
            return
        http_status = health.get("sessions_endpoint", {}).get("status_code") or 502
        self.logger.warning(
            f"{_YELLOW}[IXIA]{_RESET} between-playbook gate detected {status} "
            f"on {self.primary_chassis_ip} before "
            f"{self._current_playbook_name!r} — firing recovery"
        )
        # Synthesize an exception just for the inband_502_observed emission.
        # The Scuba schema wants an http_status; reuse `_emit_inband_502` for
        # the single-source emission path.
        self._emit_inband_502(
            op_name="ensure_ixia_alive",
            exc=Exception(f"HTTP {http_status}"),
            source=_INBAND_SOURCE_BETWEEN_PLAYBOOK_GATE,
        )
        self._attempt_inband_recovery()
        # Outcome is intentionally not raised: if recovery rebuilt the
        # session, the playbook's first RPC fails honestly and the runner
        # records it as FAILED — no new exception type / sticky flag needed.

    def assign_ports(self, port_configs: t.Sequence[ixia_types.PortConfig]) -> None:
        """API to assign ports to the IXIA setup by creating new vport instances

        For the given list of port configs, it reserves the physical ports
        and creates the vport instances by forcefully taking ownership of
        ports.

        Args:
            port_configs: t.List of type PortConfig containing port config
                details.

        Existing sessions and cached configurations use
        `rehydrate_vport_indices` instead, because their server-side objects
        already exist and must not be recreated.
        """

        portmap_obj = self.session.PortMapAssistant()

        start_time = time.time()
        for port_config in port_configs:
            port_identifier: str = self.get_port_identifier(port_config.port_name)
            desired_vport_name: str = DESIRED_VPORT_NAME.format(
                port_identifier=port_identifier
            )
            self.vport_indices[port_identifier] = VportIndex(name=desired_vport_name)
            chassis_ip: str = port_config.phy_port_config.chassis_ip
            slot_num: int = port_config.phy_port_config.slot_number
            port_num: int = port_config.phy_port_config.port_number
            if self.is_uhd_chassis:
                # For UHD chassis Map should be created with location
                # in format "localuhd/1" where 1 is port number
                portmap_obj.Map(
                    Location=f"{chassis_ip}/{port_num}",
                    Name=desired_vport_name,
                )
                # Port mode needs to be defined and set as "measure"
                vport = self.ixnetwork.Vport.find(Name=desired_vport_name)
                vport.RxMode = "measure"
            else:
                portmap_obj.Map(
                    IpAddress=chassis_ip,
                    CardId=slot_num,
                    PortId=port_num,
                    Name=desired_vport_name,
                )
            self.logger.info(
                f"{_CYAN}[IXIA]{_RESET}   Port {_YELLOW}{port_identifier}{_RESET} "
                f"-> vport {_DIM}{desired_vport_name}{_RESET} "
                f"({chassis_ip} {slot_num}/{port_num})"
            )
        self.logger.info(
            f"{_CYAN}[IXIA]{_RESET} Connecting {len(port_configs)} port(s)... "
            f"{_DIM}(force_ownership={self.force_take_port_ownership}){_RESET}"
        )
        # Ports whose L1 requests RS-FEC cannot be link-up at connect time:
        # the chassis only programs FEC once the vport exists. Skip the
        # link-up gate when (and only when) such a port is present, push FEC
        # below, then verify link explicitly before setup proceeds.
        # IgnoreLinkUp is omitted entirely otherwise so the connect call is
        # byte-identical to the pre-RS-FEC behavior for non-FEC batches.
        fec_requested = any(
            getattr(port_config.l1_config, "enable_rs_fec", False)
            for port_config in port_configs
            if port_config.l1_config is not None
        )
        connect_kwargs: t.Dict[str, t.Any] = {
            "ForceOwnership": self.force_take_port_ownership,
        }
        if fec_requested:
            connect_kwargs["IgnoreLinkUp"] = True
        try:
            portmap_obj.Connect(**connect_kwargs)
        except Exception as connect_ex:
            # Log per-port link state to identify which port(s) failed
            self.logger.error(
                f"{_MAGENTA}[IXIA]{_RESET} Port connect failed, checking per-port link state..."
            )
            try:
                for vport in self.ixnetwork.Vport.find():
                    self.logger.error(
                        f"{_MAGENTA}[IXIA]{_RESET}   vport={vport.Name} "
                        f"type={vport.Type} "
                        f"state={vport.State} "
                        f"connection_state={vport.ConnectionState} "
                        f"assigned_to={vport.AssignedTo}"
                    )
            except Exception as log_ex:
                self.logger.error(
                    f"{_MAGENTA}[IXIA]{_RESET}   Failed to query vport states: {log_ex}"
                )
            raise IxiaPortUnavailableError(
                f"Unable to assign IXIA physical ports: {connect_ex}. "
                f"Hardware port state: {self._hardware_port_states(port_configs)}"
            ) from connect_ex
        if fec_requested:
            self._push_rs_fec_and_verify_link(port_configs)
        elapsed_time = time.time() - start_time
        self.logger.info(
            f"{_GREEN}{_BOLD}[IXIA]{_RESET} All ports reserved in "
            f"{_YELLOW}{elapsed_time:.1f}s{_RESET}"
        )

    def _remove_stale_sessions(self) -> None:
        """Remove sessions on the API server that no live run or person uses.

        Each removal is logged with its reason; a failed one is logged and
        the rest go on.
        """
        test_platform = self._independent_test_platform()
        for session in test_platform.Sessions.find():
            name = str(session.Name)
            reason = None if name == self.session_name else self._stale_reason(session)
            if reason is None:
                continue
            try:
                remove_session(test_platform, session.Id, name)
            except (IxnIxNetworkError, IxiaSessionRemovalError) as error:
                self.logger.warning(
                    f"{_YELLOW}[IXIA]{_RESET} Could not remove session {session.Id} "
                    f"({name}), which {reason}: {error}"
                )
                continue
            self.logger.warning(
                f"{_YELLOW}[IXIA]{_RESET} Removed session {session.Id} ({name}), "
                f"which {reason}"
            )

    def _stale_reason(self, session: "Sessions") -> str | None:
        """Why no live run or person uses `session`, or None when one may.

        TAAC names its sessions `<unixname>:<test config>:<group prefix>` and
        adds `:kept` to one a run keeps on purpose, which this leaves running.
        """
        if session.State.replace("_", " ") == "ABNORMALLY STOPPED":
            return "stopped abnormally"
        name = str(session.Name)
        unixname, _, rest = name.partition(":")
        group = rest.rpartition(":")[2]
        if (
            self.group_reservation_ended is not None
            and re.fullmatch("[0-9a-f]{8}", group)
            and self.group_reservation_ended(unixname, group)
        ):
            return "a TAAC run left after its Basset reservation ended"
        hosts = self._reserved_hosts_left_to(session)
        if hosts:
            return (
                f"an earlier run of this test left on the IXIA ports of "
                f"{sorted(hosts)}, which this run holds in Basset"
            )
        return None

    def _reserved_hosts_left_to(self, session: "Sessions") -> set[str]:
        """The DUTs whose IXIA ports an earlier run of this test left `session`
        holding, when every port it holds is on a DUT this run reserved."""
        family, _, group = (
            (self.session_name or "").removesuffix(":kept").rpartition(":")
        )
        if (
            not self.reserved_hostnames
            or not re.fullmatch("[0-9a-f]{1,8}", group)
            or not re.fullmatch(
                rf"{re.escape(family)}:[0-9a-f]{{{len(group)}}}", str(session.Name)
            )
        ):
            return set()
        port_hosts = {
            _port_location(
                port_config.phy_port_config.chassis_ip,
                port_config.phy_port_config.slot_number,
                port_config.phy_port_config.port_number,
            ): port_config.port_name.partition(":")[0].lower()
            for port_config in none_throws(self.ixia_config).port_configs or ()
        }
        locations = self._session_port_locations(session)
        hosts = {port_hosts.get(location, "") for location in locations}
        if not locations & port_hosts.keys() or not hosts <= self.reserved_hostnames:
            return set()
        return hosts

    def _session_port_locations(
        self, session: "Sessions"
    ) -> set[tuple[str, int, int]]:
        try:
            vports = list(session.Ixnetwork.Vport.find())
        except IxnIxNetworkError as error:
            self.logger.warning(
                f"{_YELLOW}[IXIA]{_RESET} Cannot read the ports of session "
                f"{session.Id}: {error}"
            )
            return set()
        locations = set()
        for vport in vports:
            parts = vport.Location.split(";")
            if len(parts) != 3:
                parts = vport.AssignedTo.rsplit(":", 2)
            if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
                locations.add(_port_location(*parts))
        return locations

    def _independent_test_platform(self) -> "TestPlatform":
        """Reach the API server outside this run's session transport and fence."""
        test_platform = IxnTestPlatform(
            Ixia.get_formatted_ip_address(none_throws(self.primary_chassis_ip))
        )
        if self.ApiKey is not None:
            test_platform.ApiKey = self.ApiKey
        else:
            test_platform.Authenticate(self.username, self.password)
        return test_platform

    def _push_rs_fec_and_verify_link(
        self,
        port_configs: t.Sequence[ixia_types.PortConfig],
        timeout_seconds: float = 300,
    ) -> None:
        """Push requested RS-FEC and verify every port's link comes up.

        Runs only when at least one port config asks for RS-FEC (the connect
        above skipped the link-up gate for the whole batch in that case).
        Pushes each FEC port's own L1 config, then polls until EVERY port in
        the batch — FEC and non-FEC alike — reports link-up, restoring the
        skipped gate; raises like a connect failure if the deadline passes.
        """
        all_ports: t.List[str] = []
        fec_ports: t.Set[str] = set()
        for port_config in port_configs:
            desired_vport_name = DESIRED_VPORT_NAME.format(
                port_identifier=self.get_port_identifier(port_config.port_name)
            )
            vports = self.ixnetwork.Vport.find(Name=desired_vport_name)
            if len(vports) == 0:
                raise IxiaPortUnavailableError(
                    f"vport {desired_vport_name} missing after connect"
                )
            l1_config = port_config.l1_config
            if l1_config is not None and getattr(
                l1_config, "enable_rs_fec", False
            ):
                self.configure_l1_settings(vports[0], l1_config)
                fec_ports.add(desired_vport_name)
            all_ports.append(desired_vport_name)
        deadline = time.time() + timeout_seconds
        pending = set(all_ports)
        while pending and time.time() < deadline:
            for vport in self.ixnetwork.Vport.find():
                if vport.Name in pending and vport.ConnectionState == "connectedLinkUp":
                    pending.discard(vport.Name)
                    via_fec = " with RS-FEC" if vport.Name in fec_ports else ""
                    self.logger.info(
                        f"{_GREEN}[IXIA]{_RESET}   {vport.Name} link up{via_fec}"
                    )
            if pending:
                time.sleep(5)
        if pending:
            raise IxiaPortUnavailableError(
                "Ports never linked up after connect "
                "(link-up gate was skipped for RS-FEC): "
                + ", ".join(sorted(pending))
                + f". Hardware port state: {self._hardware_port_states(port_configs)}"
            )

    def _hardware_port_states(
        self, port_configs: t.Sequence[ixia_types.PortConfig]
    ) -> str:
        """Best-effort owner, busy and link state of each physical port.

        A restpy link-up timeout looks the same whether another IxNetwork
        session holds the port or the physical link is down; the chassis-side
        port state tells them apart. Called while building an error message,
        so it never raises.
        """
        try:
            return self._describe_hardware_ports(port_configs)
        except Exception as ex:
            return f"unavailable ({type(ex).__name__}: {ex})"

    def _describe_hardware_ports(
        self, port_configs: t.Sequence[ixia_types.PortConfig]
    ) -> str:
        # pyrefly: ignore [missing-attribute]
        all_chassis = list(self.ixnetwork.AvailableHardware.Chassis.find())
        states: t.List[str] = []
        any_busy = any_down = False
        for port_config in port_configs:
            phy = port_config.phy_port_config
            location = f"{phy.chassis_ip} {phy.slot_number}/{phy.port_number}"
            chassis = next(
                (c for c in all_chassis if _same_host(c.Hostname, phy.chassis_ip)),
                None,
            )
            if chassis is None:
                states.append(f"{location}: chassis not in session")
                continue
            try:
                ports = chassis.Card.find(CardId=phy.slot_number).Port.find(
                    PortId=phy.port_number
                )
                if len(ports) == 0:
                    states.append(f"{location}: port not found")
                    continue
                port = ports[0]
                busy, link_up = bool(port.IsBusy), bool(port.IsLinkUp)
                states.append(
                    f"{location}: owner={port.Owner or 'none'} busy={busy} "
                    f"link_up={link_up}"
                )
            except Exception as ex:
                states.append(f"{location}: unavailable ({type(ex).__name__}: {ex})")
                continue
            any_busy |= busy
            any_down |= not link_up
        summary = "; ".join(states)
        if any_busy:
            summary += (
                ". A busy port is usually held by another IxNetwork session or "
                "a concurrent run; compare its owner and free it before retrying"
            )
        elif any_down:
            summary += ". Link is down; check the physical link and optics"
        return summary

    def configure_nrz_100g_rs_fec(
        self, port_configs: t.Sequence[ixia_types.PortConfig]
    ) -> None:
        """Bring up 100G NRZ ports whose DUT expects RS-FEC.

        IEEE L1 defaults run 100G NRZ with FEC off. Ports on those defaults
        that do not link up get RS-FEC (CL91); ports that still stay down are
        put back on IEEE defaults, so a DUT that runs without FEC, or a port
        that is down for another reason, ends up exactly where it started.
        Ports that are already up, run PAM4, or carry test-specific L1 settings
        are never touched. Best effort: a failure here only logs.
        """
        if not self.auto_nrz_100g_rs_fec or self.is_uhd_chassis:
            return
        candidates: t.List["Vport"] = []
        for port_config in port_configs:
            desired_vport_name = DESIRED_VPORT_NAME.format(
                port_identifier=self.get_port_identifier(port_config.port_name)
            )
            try:
                vport = self.ixnetwork.Vport.find(Name=desired_vport_name)
                if self._is_nrz_100g_on_ieee_defaults(vport):
                    candidates.append(vport)
            except Exception as ex:
                self.logger.debug(
                    f"[IXIA] Skipping 100G NRZ FEC check for {desired_vport_name}: {ex}"
                )
        if not candidates:
            return

        up = self._wait_for_vports_link_up(candidates, _NRZ_100G_FEC_LINK_WAIT_SECONDS)
        down = [vport for vport in candidates if vport.Name not in up]
        if not down:
            return
        names = ", ".join(vport.Name for vport in down)
        self.logger.info(
            f"{_CYAN}[IXIA]{_RESET} 100G NRZ port(s) down on IEEE defaults "
            f"(FEC off), trying RS-FEC: {names}"
        )
        try:
            for vport in down:
                self._set_l1_rs_fec(vport, enabled=True)
            fixed = self._wait_for_vports_link_up(
                down, _NRZ_100G_FEC_LINK_WAIT_SECONDS
            )
            for vport in down:
                if vport.Name in fixed:
                    self.logger.info(
                        f"{_GREEN}[IXIA]{_RESET}   {vport.Name} up with RS-FEC (CL91)"
                    )
                else:
                    self._set_l1_rs_fec(vport, enabled=False)
                    self.logger.warning(
                        f"{_YELLOW}[IXIA]{_RESET}   {vport.Name} still down with "
                        "RS-FEC; restored IEEE L1 defaults"
                    )
        except Exception as ex:
            self.logger.warning(f"[IXIA] 100G NRZ RS-FEC configuration failed: {ex}")

    def _get_l1_speed_settings(self, vport: "Vport") -> t.Optional[t.Any]:
        """Return the speed-specific L1 settings object of a vport.

        `L1Config.CurrentType` names it, e.g. `aresOneM` -> `L1Config.AresOneM`.
        The `Fcoe` variant of a type shares the settings object of the base type.
        """
        current_type = str(vport.L1Config.CurrentType or "")
        if not current_type:
            return None
        attribute = (current_type[0].upper() + current_type[1:]).replace("Fcoe", "")
        return getattr(vport.L1Config, attribute, None)

    def _get_resource_group_mode(self, vport: "Vport") -> t.Optional[str]:
        """Return the resource group mode of the physical port behind a vport."""
        port_href = str(vport.ConnectedTo or "")
        if "/port/" not in port_href:
            return None
        card = self.session.Session.GetObjectFromHref(port_href.rsplit("/port/", 1)[0])
        if card is None:
            return None
        for aggregation in card.Aggregation.find():
            if port_href in (aggregation.ActivePorts or []):
                return aggregation.Mode
        return card.AggregationMode

    def _is_nrz_100g_on_ieee_defaults(self, vport: "Vport") -> bool:
        settings = self._get_l1_speed_settings(vport)
        if settings is None:
            return False
        if (
            settings.Speed != _NRZ_100G_SPEED
            or not settings.IeeeL1Defaults
            or settings.EnableRsFec
        ):
            return False
        mode = self._get_resource_group_mode(vport) or ""
        return "NRZ" in mode or mode in _LEGACY_NRZ_100G_RESOURCE_MODES

    def _set_l1_rs_fec(self, vport: "Vport", enabled: bool) -> None:
        """Turn RS-FEC (CL91) on, or put the port back on IEEE L1 defaults."""
        settings = none_throws(self._get_l1_speed_settings(vport))
        if enabled:
            settings.IeeeL1Defaults = False
            settings.EnableRsFec = True
        else:
            settings.EnableRsFec = False
            settings.IeeeL1Defaults = True

    def _wait_for_vports_link_up(
        self, vports: t.Sequence["Vport"], timeout_seconds: float
    ) -> t.Set[str]:
        """Poll until every vport links up or the timeout passes.

        Returns the names of the vports that came up.
        """
        deadline = time.monotonic() + timeout_seconds
        pending = list(vports)
        up: t.Set[str] = set()
        while True:
            for vport in list(pending):
                if vport.refresh().ConnectionState == _VPORT_LINK_UP_STATE:
                    up.add(vport.Name)
                    pending.remove(vport)
            if not pending or time.monotonic() >= deadline:
                return up
            time.sleep(_NRZ_100G_FEC_LINK_POLL_SECONDS)

    def rehydrate_vport_indices(
        self, port_configs: t.Sequence[ixia_types.PortConfig]
    ) -> None:
        """Rebuild the local object index for an existing IXIA topology.

        An ``.ixncfg`` load or explicit ``--ixia-session-id`` restores the
        IxNetwork object graph, but not this Python process's object index.
        Resolve configured objects by their deterministic names without
        mutating the retained session. Missing objects fail closed so a cache
        hit can fall back to a clean build and a retained-session attach gets
        an actionable error instead of a later ``KeyError``.
        """

        def required(obj: t.Any, description: str) -> t.Any:
            if not obj:
                raise IxiaSetupError(
                    f"Cannot rehydrate IXIA session: missing {description}"
                )
            return obj

        def network_group_name(
            network_group_index: int,
            device_group_identifier: str,
            address_family: ixia_types.IpAddressFamily,
        ) -> str:
            identifier = f"N{network_group_index}_{device_group_identifier}"
            template = (
                DESIRED_V4_BGP_PREFIX_NAME
                if address_family == ixia_types.IpAddressFamily.IPV4
                else DESIRED_V6_BGP_PREFIX_NAME
            )
            return template.format(port_identifier=identifier)

        self.vport_indices = {}
        self.tag_name_to_device_group_name_list = defaultdict(list)
        for port_config in port_configs:
            port_identifier = self.get_port_identifier(port_config.port_name)
            desired_vport_name = DESIRED_VPORT_NAME.format(
                port_identifier=port_identifier
            )
            required(
                self.ixnetwork.Vport.find(Name=desired_vport_name),
                f"vport {desired_vport_name!r}",
            )
            desired_topology_name = DESIRED_TOPOLOGY_NAME.format(
                port_identifier=port_identifier
            )
            topology = required(
                self.ixnetwork.Topology.find(Name=desired_topology_name),
                f"topology {desired_topology_name!r}",
            )
            vport_index = VportIndex(
                name=desired_vport_name,
                topology_name=topology.Name,
            )
            self.vport_indices[port_identifier] = vport_index
            created_device_groups: t.Dict[int, "DeviceGroup"] = {}

            for device_group_config in port_config.device_group_configs or ():
                device_group_identifier = (
                    f"D{device_group_config.device_group_index}_{port_identifier}"
                )
                if device_group_config.tag_name:
                    device_group_identifier += (
                        f"_{device_group_config.tag_name.upper()}"
                    )
                    self.tag_name_to_device_group_name_list[
                        device_group_config.tag_name
                    ].append(device_group_identifier)

                container = topology
                tag_upper = (device_group_config.tag_name or "").upper()
                if match := re.search(r"CHAINED_(\d+)", tag_upper):
                    parent_index = int(match.group(1))
                    container = required(
                        created_device_groups.get(parent_index),
                        f"parent device group index {parent_index} for "
                        f"{device_group_identifier!r}",
                    )

                desired_device_group_name = (
                    device_group_config.device_group_name
                    or DESIRED_DEVICE_GROUP_NAME.format(
                        port_identifier=device_group_identifier
                    )
                )
                device_group = required(
                    container.DeviceGroup.find(Name=desired_device_group_name),
                    f"device group {desired_device_group_name!r}",
                )
                created_device_groups[device_group_config.device_group_index] = (
                    device_group
                )
                device_group_index = DeviceGroupIndex(device_group=device_group)
                vport_index.device_group_indices[
                    device_group_config.device_group_index
                ] = device_group_index

                desired_ethernet_name = DESIRED_ETHERNET_NAME.format(
                    port_identifier=device_group_identifier
                )
                ethernet = required(
                    device_group.Ethernet.find(Name=desired_ethernet_name),
                    f"Ethernet stack {desired_ethernet_name!r}",
                )
                device_group_index.ethernet = ethernet
                device_group_index.ipv4 = ethernet.Ipv4.find(
                    Name=DESIRED_IPV4_NAME.format(
                        port_identifier=device_group_identifier
                    )
                ) or None
                device_group_index.ipv6 = ethernet.Ipv6.find(
                    Name=DESIRED_IPV6_NAME.format(
                        port_identifier=device_group_identifier
                    )
                ) or None

                bgp_config_info = device_group_config.bgp_config
                if not bgp_config_info:
                    continue
                for bgp_config in (
                    bgp_config_info.bgp_v4_config,
                    bgp_config_info.bgp_v6_config,
                ):
                    if not bgp_config:
                        continue
                    custom_network_groups = (
                        bgp_config.custom_network_group_configs or ()
                    )
                    if custom_network_groups:
                        for config in custom_network_groups:
                            network_group = required(
                                device_group.NetworkGroup.find(
                                    Name=config.network_group_name
                                ),
                                f"network group {config.network_group_name!r}",
                            )
                            device_group_index.network_group_indices[
                                config.network_group_index
                            ] = NetworkGroupIndex(network_group=network_group)
                    else:
                        for config in bgp_config.bgp_prefix_configs or ():
                            address_family = (
                                config.ip_address_family
                                or bgp_config.ip_address_family
                            )
                            desired_name = network_group_name(
                                config.network_group_index,
                                device_group_identifier,
                                address_family,
                            )
                            network_group = required(
                                device_group.NetworkGroup.find(Name=desired_name),
                                f"network group {desired_name!r}",
                            )
                            device_group_index.network_group_indices[
                                config.network_group_index
                            ] = NetworkGroupIndex(network_group=network_group)

                    for config in bgp_config.import_bgp_routes_params_list or ():
                        desired_name = network_group_name(
                            config.network_group_index,
                            device_group_identifier,
                            bgp_config.ip_address_family,
                        )
                        network_group = required(
                            device_group.NetworkGroup.find(Name=desired_name),
                            f"network group {desired_name!r}",
                        )
                        device_group_index.network_group_indices[
                            config.network_group_index
                        ] = NetworkGroupIndex(network_group=network_group)

        self.logger.info(
            "Rehydrated IXIA vport index for existing session: "
            f"{sorted(self.vport_indices)}"
        )

    def create_topology(self, port_identifier: str, vport: "Vport") -> "Topology":
        """
        This API checks for the presence of a topology for a given
        vport instance. If found, that's returned else a new topology
        is added for the given vport instance.

        Args:
            port_identifier: Device name associated with the ixia port.
                For e.g., "rsw001.p004.f03.snc1" or
                "ixia01.netcastle.snc1.facebook.com_2_5" if ixia back to back
                port connection is used.
            vport: An object of type Vport used to create for the topology
                in the ixia session.

        Returns:
            An object of type Topology either that's already present
            or the newly created one.
        """

        desired_topo_name: str = DESIRED_TOPOLOGY_NAME.format(
            port_identifier=port_identifier
        )
        topology: "Topology" = self.ixnetwork.Topology.find(Name=desired_topo_name)
        if topology:
            self.logger.info(
                f"{_CYAN}[IXIA]{_RESET}   Topology "
                f"{_MAGENTA}{desired_topo_name}{_RESET} "
                f"{_DIM}(reusing existing){_RESET}"
            )
            return topology

        topology: "Topology" = self.ixnetwork.Topology.add(
            Name=desired_topo_name, Ports=vport
        )
        self.logger.info(
            f"{_GREEN}[IXIA]{_RESET}   Topology "
            f"{_MAGENTA}{desired_topo_name}{_RESET} {_GREEN}created{_RESET}"
        )
        return topology

    def create_device_group(
        self,
        port_identifier: str,
        device_multiplier: int,
        topology: "Topology",
        enable: bool = True,
        device_group_name: t.Optional[str] = None,
        parent_device_group: t.Optional["DeviceGroup"] = None,
    ) -> "DeviceGroup":
        """
        This API checks for the presence of a device group for the
        given port identifier, device multiplier and topology. If found,
        we return that else we create a new device group.

        Args:
            port_identifier: Device name associated with the ixia port.
                For e.g., "rsw001.p004.f03.snc1" or
                "ixia01.netcastle.snc1.facebook.com_2_5" if ixia back to
                back port connection is used.
            device_multiplier: An integer value used to tell how many
                device groups are associated with the given topology
                and port identifier.
            topology: An object instance of type Topology associated with
                the port identifier.
            parent_device_group: Optional parent DeviceGroup for creating
                chained (nested) device groups. When provided, the new DG
                is created under this parent instead of under the topology.

        Returns:
            An object of type DeviceGroup either that's already present
            or the newly created one.
        """

        desired_dev_grp_name: str = DESIRED_DEVICE_GROUP_NAME.format(
            port_identifier=port_identifier
        )
        # Use parent DG's DeviceGroup accessor for chained DGs, otherwise
        # use the topology's DeviceGroup accessor.
        dg_container = parent_device_group if parent_device_group else topology
        device_group: "DeviceGroup" = dg_container.DeviceGroup.find(
            Name=desired_dev_grp_name, Multiplier=device_multiplier
        )

        if device_group:
            self.logger.info(
                f"{_CYAN}[IXIA]{_RESET}     DeviceGroup "
                f"{_YELLOW}{desired_dev_grp_name}{_RESET} "
                f"(x{device_multiplier}) "
                f"{_DIM}(reusing existing){_RESET}"
            )
            return device_group

        dg_display_name = device_group_name or desired_dev_grp_name
        device_group: "DeviceGroup" = dg_container.DeviceGroup.add(
            Name=dg_display_name, Multiplier=device_multiplier
        )
        # Enable/Disable the device_group
        device_group.Enabled.Single(enable)
        enabled_str = (
            f"{_GREEN}enabled{_RESET}" if enable else f"{_DIM}disabled{_RESET}"
        )
        chained_str = f" {_DIM}(chained){_RESET}" if parent_device_group else ""
        self.logger.info(
            f"{_GREEN}[IXIA]{_RESET}     DeviceGroup "
            f"{_YELLOW}{dg_display_name}{_RESET} "
            f"(x{device_multiplier}) [{enabled_str}]{chained_str}"
        )
        return device_group

    def create_ethernet_group(
        self, port_identifier: str, device_group: "DeviceGroup"
    ) -> "Ethernet":
        """
        This API checks for the presence of an ethernet group for the
        given port identifier and device group. If found, we return that
        else we create a new ethernet group.

        Args:
            port_identifier: Device name associated with the ixia port.
                For e.g., "rsw001.p004.f03.snc1" or
                "ixia01.netcastle.snc1.facebook.com_2_5" if ixia back to
                back port connection is used.
            device_group: An object instance of type DeviceGroup associated
                with the given port identifier.

        Returns:
            An object of type Ethernet either that's already present
            or the newly created one.
        """

        desired_ethernet_name: str = DESIRED_ETHERNET_NAME.format(
            port_identifier=port_identifier
        )
        ethernet: "Ethernet" = device_group.Ethernet.find(Name=desired_ethernet_name)

        if ethernet:
            self.logger.info(
                f"[{port_identifier}] There is already an existing ethernet "
                f"stack instance {desired_ethernet_name}. Hence not creating "
                "a new one!"
            )
            return ethernet

        ethernet: "Ethernet" = device_group.Ethernet.add(Name=desired_ethernet_name)
        self.logger.info(
            f"[{port_identifier}] Successfully created a new ethernet protocol "
            f"stack {desired_ethernet_name}"
        )
        return ethernet

    def find_device_group(self, port_identifier: str) -> "DeviceGroup":
        """Finds the DeviceGroup for a given port identifier in a topology.

        This helps to find the topology with the given port_identifier. After
        that, it finds the device group present in that topology.

        Args:
            port_identifier: Device name associated with the ixia port.
                For e.g., "rsw001.p004.f03.snc1" or
                "ixia01.netcastle.snc1.facebook.com_2_5" if ixia back to
                back port connection is used.

        Returns:
            device_group: An object of type DeviceGroup.
        """

        # Find the Topology object
        topology_name: str = DESIRED_TOPOLOGY_NAME.format(
            port_identifier=port_identifier.upper()
        )
        topology: "Topology" = self.ixnetwork.Topology.find(Name=topology_name)
        if not topology:
            raise TopologyNotFoundError(
                f"Topology not found for the given port_identifier '{port_identifier}'"
            )

        # Find the Device Group object from Topology object
        device_group_name: str = DESIRED_DEVICE_GROUP_NAME.format(
            port_identifier=port_identifier.upper()
        )
        device_group: "DeviceGroup" = topology.DeviceGroup.find(Name=device_group_name)
        if not device_group:
            raise DeviceGroupNotFoundError(
                f"Device group not found for the given port_identifier '{port_identifier}' "
                f"and topology '{topology_name}'"
            )

        return device_group

    def assign_ipv4_address(
        self,
        port_identifier: str,
        ipv4_addr_info: ixia_types.IPv4AddressInfo,
        ethernet: "Ethernet",
        device_group_index: t.Optional[DeviceGroupIndex] = None,
        start_index: t.Optional[int] = None,
    ) -> "Ipv4":
        """
        This checks for the presence of an IPv4 protocol stack for
        a given ethernet group and port identifier. If found, we return
        that else we create a new IPv4 protocol stack and assign the IPv4
        address information for a given port identifier, IPv4 address
        information and ethernet group.

        Args:
            port_identifier: Device name associated with the ixia port.
                For e.g., "rsw001.p004.f03.snc1" or
                "ixia01.netcastle.snc1.facebook.com_2_5" if ixia back to
                back port connection is used.
            ipv4_addr_info: An object of type IPv4AddressInfo containing
                details pertaining to IPv4 address.
            ethernet: An object of type Ethernet associated with the given
                port identifier.

        Returns:
            An object of type Ipv4.
        """

        desired_ipv4_name: str = DESIRED_IPV4_NAME.format(
            port_identifier=port_identifier
        )

        ipv4_addr: "Ipv4" = ethernet.Ipv4.find(Name=desired_ipv4_name)

        if ipv4_addr:
            self.logger.info(
                f"[{port_identifier}] There is already an existing IPv4 "
                f"instance {desired_ipv4_name}. Hence not creating a new one!"
            )
            return ipv4_addr
        if start_index is not None:
            base_starting_ip = ipaddress.IPv4Address(ipv4_addr_info.starting_ip)
            base_gateway_starting_ip = ipaddress.IPv4Address(
                ipv4_addr_info.gateway_starting_ip
            )
            start_ip_increment_int = int(
                ipaddress.IPv4Address(ipv4_addr_info.increment_ip)
            )
            gateway_ip_increment_int = int(
                ipaddress.IPv4Address(ipv4_addr_info.gateway_increment_ip)
            )
            # Convert increment to int (e.g., "0.0.0.1" -> 1)
            starting_ip = str(base_starting_ip + (start_index * start_ip_increment_int))
            gateway_starting_ip = str(
                base_gateway_starting_ip + (start_index * gateway_ip_increment_int)
            )
        else:
            starting_ip = ipv4_addr_info.starting_ip
            gateway_starting_ip = ipv4_addr_info.gateway_starting_ip
        ipv4_addr: "Ipv4" = ethernet.Ipv4.add(Name=desired_ipv4_name)
        ipv4_addr.Address.Increment(
            start_value=starting_ip,
            step_value=ipv4_addr_info.increment_ip,
        )
        ipv4_addr.Prefix.Single(value=ipv4_addr_info.subnet_mask)
        ipv4_addr.GatewayIp.Increment(
            start_value=gateway_starting_ip,
            step_value=ipv4_addr_info.gateway_increment_ip,
        )
        if device_group_index:
            device_group_index.ipv4 = ipv4_addr
        self.logger.info(
            f"[{port_identifier}] Successfully created a new IPv4 "
            f"stack {desired_ipv4_name}"
        )
        return ipv4_addr

    def assign_ipv6_address(
        self,
        port_identifier: str,
        ipv6_addr_info: ixia_types.IPv6AddressInfo,
        ethernet: "Ethernet",
        device_group_index: t.Optional[DeviceGroupIndex] = None,
        start_index: t.Optional[int] = None,
        ipv6_multiplier: t.Optional[int] = None,
    ) -> "Ipv6":
        """
        This checks for the presence of an IPv6 protocol stack for
        a given ethernet group and port identifier. If found, we return
        that else we create a new IPv6 protocol stack and assign the IPv6
        address information for a given port identifier, IPv4 address
        information and ethernet group.

        Args:
            port_identifier: Device name associated with the ixia port.
                For e.g., "rsw001.p004.f03.snc1" or
                "ixia01.netcastle.snc1.facebook.com_2_5" if ixia back to
                back port connection is used.
            ipv4_addr_info: An object of type IPv6AddressInfo containing
                details pertaining to IPv6 address.
            ethernet: An object of type Ethernet associated with the given
                port identifier.

        Returns:
            An object of type Ipv6.
        """

        desired_ipv6_name: str = DESIRED_IPV6_NAME.format(
            port_identifier=port_identifier
        )
        ipv6_addr: "Ipv6" = ethernet.Ipv6.find(Name=desired_ipv6_name)

        if ipv6_addr:
            self.logger.info(
                f"[{port_identifier}] There is already an existing IPv6 "
                f"instance {desired_ipv6_name}. Hence not creating a new one!"
            )
            return ipv6_addr

        ipv6_add_kwargs: dict[str, t.Any] = {"Name": desired_ipv6_name}
        if ipv6_multiplier and ipv6_multiplier > 1:
            ipv6_add_kwargs["Multiplier"] = ipv6_multiplier
        ipv6_addr: "Ipv6" = ethernet.Ipv6.add(**ipv6_add_kwargs)

        if start_index is not None:
            base_starting_ip = ipaddress.IPv6Address(ipv6_addr_info.starting_ip)
            base_gateway_starting_ip = ipaddress.IPv6Address(
                ipv6_addr_info.gateway_starting_ip
            )
            start_ip_increment_int = int(
                ipaddress.IPv6Address(ipv6_addr_info.increment_ip)
            )
            gateway_ip_increment_int = int(
                ipaddress.IPv6Address(ipv6_addr_info.gateway_increment_ip)
            )
            starting_ip = str(base_starting_ip + (start_index * start_ip_increment_int))
            gateway_starting_ip = str(
                base_gateway_starting_ip + (start_index * gateway_ip_increment_int)
            )
        else:
            starting_ip = ipv6_addr_info.starting_ip
            gateway_starting_ip = ipv6_addr_info.gateway_starting_ip
        ipv6_addr.Address.Increment(
            start_value=starting_ip,
            step_value=ipv6_addr_info.increment_ip,
        )
        ipv6_addr.Prefix.Single(value=ipv6_addr_info.subnet_mask)
        ipv6_addr.GatewayIp.Increment(
            start_value=gateway_starting_ip,
            step_value=ipv6_addr_info.gateway_increment_ip,
        )
        if device_group_index:
            device_group_index.ipv6 = ipv6_addr
        self.logger.info(
            f"[{port_identifier}] Successfully created a new IPv6 "
            f"stack {desired_ipv6_name}"
        )
        return ipv6_addr

    def assign_ip_adddress(
        self,
        port_identifier: str,
        ip_addresses: ixia_types.IpAddresses,
        ethernet: "Ethernet",
        device_group_index: t.Optional[DeviceGroupIndex] = None,
        ipv6_multiplier: t.Optional[int] = None,
    ) -> IpAddressResult:
        """
        This API is used to assign IPv4 or IPv6 addresses based on the
        address family. These are needed for physical Ixia port. It could
        be conatain IPv4 address or IPv6 address or both.

        Args:
            port_identifier: Device name associated with the ixia port.
                For e.g., "rsw001.p004.f03.snc1" or
                "ixia01.netcastle.snc1.facebook.com_2_5" if ixia back to
                back port connection is used.
            ip_addresses: Object of type IpAddresses. Could contain IPv4
                or IPv6 address or both.
            ethernet: An object of type Ethernet defining the Ethernet
                protocol stack in the DeviceGroup.

        Returns:
            An object of namedtuple IpAddressResult containing IPv4 or/and
            IPv6 address.

        Raises:
            InvalidInputError: If no IP address is present in ip_addresses,
            this custom error is raised.
        """

        ipv4_addr, ipv6_addr = None, None
        ip_addresses_configs: t.List[
            t.Union[ixia_types.IPv4AddressInfo, ixia_types.IPv6AddressInfo]
        ] = []
        if ip_addresses.ipv6_addresses_config:
            ip_addresses_configs.append(ip_addresses.ipv6_addresses_config)
        if ip_addresses.ipv4_addresses_config:
            ip_addresses_configs.append(ip_addresses.ipv4_addresses_config)

        if not ip_addresses_configs:
            raise InvalidInputError(
                "Looks like no IP address information was provided while "
                f"configuring port {port_identifier}. At least one IP address "
                "information (IPv4|IPv6) is needed to complete the IXIA setup!"
            )

        for ip_address_config in ip_addresses_configs:
            if isinstance(ip_address_config, ixia_types.IPv4AddressInfo):
                ipv4_addr = self.assign_ipv4_address(
                    port_identifier,
                    ip_address_config,
                    ethernet,
                    device_group_index,
                    ip_address_config.start_index,
                )

            if isinstance(ip_address_config, ixia_types.IPv6AddressInfo):
                ipv6_addr = self.assign_ipv6_address(
                    port_identifier,
                    ip_address_config,
                    ethernet,
                    device_group_index,
                    ip_address_config.start_index,
                    ipv6_multiplier=ipv6_multiplier,
                )
            if not ipv4_addr and not ipv6_addr:
                self.logger.warning(
                    f"[{port_identifier}] Both v4 and v6 protocol stack does not "
                    f"exist for this port. Please check the config to see if "
                    "this is expected!"
                )

        return IpAddressResult(ipv4=ipv4_addr, ipv6=ipv6_addr)

    @external_api
    def start_protocols(self, sleep_timer: int = 0) -> None:
        """Start all protocols synchronously, then wait for them to settle."""

        self._apply_bgp_high_scale_route_mode()
        self.ixnetwork.StartAllProtocols(Arg1="sync")
        self.logger.info(
            "[GLOBAL] Successfully started all the protocols in the IXIA setup"
        )

        time.sleep(sleep_timer)

    def _apply_bgp_high_scale_route_mode(self) -> None:
        """Enable and verify compact BGP route-range storage on every port.

        IXIA's port-CPU `bgpd` keeps every advertised route-range path in
        memory. The IxNetwork per-port `HighScaleRouteMode` global stores
        IPv4/IPv6 unicast route ranges compactly; it must be set before the
        protocols start. A requested mode that does not read back as enabled
        fails setup rather than silently running with the default.
        """
        if not self.bgp_high_scale_route_mode:
            return
        topology_globals = self.ixnetwork.Globals.Topology
        for peer_type in ("BgpIpv4Peer", "BgpIpv6Peer"):
            multivalue = getattr(topology_globals, peer_type).HighScaleRouteMode
            changed = _set_single_pattern_if_changed(multivalue, True)
            values = list(multivalue.Values)
            if not values or not all(_ixia_value_equals(v, True) for v in values):
                raise RuntimeError(
                    f"[GLOBAL] {peer_type} HighScaleRouteMode read back "
                    f"{values!r} after enabling it"
                )
            self.logger.info(
                f"[GLOBAL] {peer_type} HighScaleRouteMode "
                f"{'enabled' if changed else 'already enabled'} on "
                f"{len(values)} port(s)"
            )

    @external_api
    def stop_protocols(self, sleep_timer: int = 0) -> None:
        """Used to stop all the protocols synchronously"""

        self.ixnetwork.StopAllProtocols(Arg1="sync")
        self.logger.info(
            "[GLOBAL] Successfully stopped all the protocols in the IXIA setup"
        )

        time.sleep(sleep_timer)

    def stop_protocols_and_wait(
        self,
        timeout_seconds: int = _PROTOCOL_STATE_SETTLE_TIMEOUT_SECONDS,
        poll_seconds: int = _PROTOCOL_STATE_POLL_SECONDS,
    ) -> None:
        """Stop all protocols and block until the device groups have really stopped.

        Use this, not bare :meth:`stop_protocols`, before writing any property
        that IxNetwork refuses to change on a started element (AS-path segments,
        community lists, prefix-pool multipliers, ...).

        ``StopAllProtocols(Arg1="sync")`` returns once the stop is QUEUED, not
        once it has been applied: IxNetwork reports the outstanding work as
        "changes are pending to be applied after the following action(s) ...
        Stopping <element>". A property write issued inside that window is
        rejected outright with "Changing the property in a started element is
        not permitted", and the caller sees an error that looks nothing like a
        race.
        """
        self.stop_protocols()
        self.wait_for_protocols_stopped(
            timeout_seconds=timeout_seconds, poll_seconds=poll_seconds
        )

    def wait_for_protocols_stopped(
        self,
        timeout_seconds: int = _PROTOCOL_STATE_SETTLE_TIMEOUT_SECONDS,
        poll_seconds: int = _PROTOCOL_STATE_POLL_SECONDS,
    ) -> None:
        """Block until every device group has left the started/transitioning state.

        Polls the authoritative ``DeviceGroup.Status`` rather than sleeping for a
        guessed duration: it returns as soon as the state actually flips (usually
        far sooner than a fixed sleep) and still waits when a large topology
        genuinely takes longer. ``timeout_seconds`` is therefore a bound on the
        ERROR path -- a healthy stop never reaches it -- not an estimate of how
        long stopping takes.

        Raises:
            IxiaOperationTimeoutError: if any device group is still not stopped
                when the timeout expires. Named elements and their states are
                included, because "which element is still started" is exactly
                what the raw IxNetwork rejection does not tell you.
        """
        deadline = time.monotonic() + timeout_seconds
        while True:
            # `Status` is a REST round-trip and is free to change between reads,
            # so sample it ONCE per device group: reading it again for the error
            # message could report a different state than the one that failed
            # the check.
            statuses = [
                (device_group.Name, device_group.Status)
                for topology in self.ixnetwork.Topology.find()
                for device_group in topology.DeviceGroup.find()
            ]
            pending = [
                (name, status)
                for name, status in statuses
                if status not in _PROTOCOLS_STOPPED_STATES
            ]
            if not pending:
                self.logger.debug(
                    "[GLOBAL] All device groups have reached a stopped state"
                )
                return
            if time.monotonic() >= deadline:
                raise IxiaOperationTimeoutError(
                    f"device groups still not stopped after {timeout_seconds}s, "
                    f"so a property write would be rejected: {pending}",
                    deadline_expired=True,
                )
            self.logger.info(
                f"Waiting for {len(pending)} device group(s) to stop: {pending}"
            )
            time.sleep(poll_seconds)

    def _all_device_groups_l2_only(self) -> bool:
        """True when every device group is L2-only (verification vacuous)."""
        port_configs = self.ixia_config.port_configs if self.ixia_config else None
        if not port_configs:
            return False
        device_groups = [
            dg
            for port in port_configs
            for dg in (port.device_group_configs or [])
        ]
        return bool(device_groups) and all(dg.l2_only for dg in device_groups)

    def verify_protocols(self) -> None:
        """API to verify the status of the protocols in the topology"""
        if self.skip_ixia_protocol_verification:
            # We need to skip the protocol verification
            if self.ixia_protocol_verification_timeout:
                time.sleep(self.ixia_protocol_verification_timeout)
            return
        if self._all_device_groups_l2_only():
            # L2-only groups run no protocols: the Protocols Summary
            # view is empty, so verification is vacuous.
            self.logger.info(
                "[GLOBAL] All device groups are L2-only — no protocols "
                "to verify, skipping protocol verification"
            )
            return
        StatViewAssistant = (
            UhdStatViewAssistant if self.is_uhd_chassis else IxnStatViewAssistant
        )

        # `CheckCondition` polls `self.Rows` in a loop until the condition holds
        # or `Timeout` expires, and every `.Rows` read is a chassis CSV snapshot.
        # Two 300s conditions therefore make this the heaviest snapshot user in
        # the class, so it has to hold the session snapshot lock like every other
        # stat-view reader. Nesting is safe — `_snapshot_lock` is an `RLock`.
        with self.stat_view_snapshot():
            protocols_summary = StatViewAssistant(self.ixnetwork, "Protocols Summary")

            protocols_summary.CheckCondition(
                "Sessions Not Started", StatViewAssistant.EQUAL, 0, Timeout=300
            )

            protocols_summary.CheckCondition(
                "Sessions Down", StatViewAssistant.EQUAL, 0, Timeout=300
            )

        self.logger.info(
            "[GLOBAL] Successfully verified the operational status of all "
            "the protocols in the IXIA setup!"
        )

    def _apply_changes_with_retry(self) -> None:
        for attempt in range(1, _APPLY_CHANGES_MAX_ATTEMPTS + 1):
            try:
                with self._bounded_apply_lock:
                    self.assert_session_not_quarantined()
                    self.ixnetwork.Globals.Topology.ApplyOnTheFly()
                    self.logger.debug(
                        "[GLOBAL] Successfully applied changes on the fly"
                    )
                return
            except IxiaSessionQuarantinedError:
                raise
            except Exception as error:
                if attempt == _APPLY_CHANGES_MAX_ATTEMPTS:
                    raise
                self.logger.warning(
                    f"Attempt {attempt}/{_APPLY_CHANGES_MAX_ATTEMPTS} failed for "
                    f"_apply_changes_with_retry: {error}. Retrying in "
                    f"{_APPLY_CHANGES_RETRY_DELAY_SECONDS:.2f}s..."
                )
                time.sleep(_APPLY_CHANGES_RETRY_DELAY_SECONDS)

    @external_api
    def apply_changes(self, sleep_timer: int = 0) -> None:
        """API to apply the changes made on the fly to the topology"""
        self._apply_changes_with_retry()

        time.sleep(sleep_timer)

    @staticmethod
    def get_traffic_item_name(traffic_item: ixia_types.TrafficItem) -> str:
        """API to get the name of the traffic item

        Args:
            traffic_item: An object of type TrafficItem

        Returns:
            A string defining the name of the traffic iteam
        """
        src_name, dst_name = "", ""
        for source in traffic_item.source_endpoints:
            src_name += source.port_name
            if source.bgp_prefix_name:
                src_name += f"_{source.bgp_prefix_name}"
        for dest in traffic_item.dest_endpoints:
            dst_name += dest.port_name
            if dest.bgp_prefix_name:
                dst_name += f"_{dest.bgp_prefix_name}"
        traffic_item_name = (
            f"{src_name}_to_{dst_name}_{traffic_item.traffic_type.name}".upper()
        )
        return traffic_item_name

    @staticmethod
    def update_traffic_item_global_params(
        traffic_item: "IxiaTrafficItem",
        traffic_flow_config: ixia_types.TrafficFlowConfig,
    ) -> None:
        """Updates the global parameters of traffic item

        Args:
            traffic_item: An object of type IxiaTrafficItem
            traffic_flow_config: An object of type TrafficFlowConfig
        """

        traffic_item.update(
            AllowSelfDestined=traffic_flow_config.allow_self_destined,
            BiDirectional=traffic_flow_config.bidirectional,
            MergeDestinations=traffic_flow_config.merge_destinations,
            RouteMesh=ixia_types.ROUTE_MESH_MAP[traffic_flow_config.route_mesh],
            SrcDestMesh=ixia_types.SRC_DEST_MESH_MAP[traffic_flow_config.src_dest_mesh],
            TransmitMode=ixia_types.TRANSMIT_MODE_MAP[
                traffic_flow_config.transmit_mode
            ],
        )

    def get_endpoint_object(
        self,
        endpoint: ixia_types.Endpoint,
        traffic_type: ixia_types.TrafficType,
        #  UhdNetworkGroup, UhdVport]` but got implicit return value of `None`.
    ) -> t.Union["Ipv6", "NetworkGroup", "Vport", "Ipv4", "DeviceGroup"]:
        port_identifier: str = Ixia.get_port_identifier(endpoint.port_name)
        if traffic_type == ixia_types.TrafficType.RAW:
            desired_vport_name: str = DESIRED_VPORT_NAME.format(
                port_identifier=port_identifier
            )
            vport: "Vport" = self.ixnetwork.Vport.find(Name=desired_vport_name)
            return vport.Protocols.find()

        vport_index = self.vport_indices[port_identifier]
        device_group_index = vport_index.device_group_indices[
            endpoint.device_group_index
        ]
        if traffic_type == ixia_types.TrafficType.ETHERNET_VLAN:
            # ethernetVlan endpointSets reference the device groups: the
            # ConfigElement's eth/vlan stacks come from the DG stacks.
            return device_group_index.device_group
        if traffic_type == ixia_types.TrafficType.IPV6:
            ipv6_obj: "Ipv6" = none_throws(device_group_index.ipv6)
            if endpoint.network_group_index is None:
                return ipv6_obj
            else:
                network_group_index = device_group_index.network_group_indices[
                    endpoint.network_group_index
                ]
                return network_group_index.network_group

        elif traffic_type == ixia_types.TrafficType.IPV4:
            ipv4_obj: "Ipv4" = none_throws(device_group_index.ipv4)
            if endpoint.network_group_index is None:
                return ipv4_obj
            else:
                network_group_index = device_group_index.network_group_indices[
                    endpoint.network_group_index
                ]
                return network_group_index.network_group
        else:
            # Fail-closed on future TrafficType values: implicit None
            # would violate the declared return type downstream.
            raise ValueError(f"Unsupported traffic type: {traffic_type}")

    def configure_frame_size(
        self, config_element: "ConfigElement", frame_size: ixia_types.FrameSize
    ) -> None:
        """Configures the frame size for the config element

        Args:
            config_element: An object of type ConfigElement
            frame_size: An object of type FrameSizeType defining the
                type - fixed or increment.
        """

        frame_size_raw: str = ixia_types.FRAME_SIZE_TYPE_MAP[frame_size.type]
        if frame_size.type == ixia_types.FrameSizeType.FIXED:
            config_element.FrameSize.update(
                Type=frame_size_raw, FixedSize=frame_size.fixed_size
            )
        elif frame_size.type == ixia_types.FrameSizeType.INCREMENT:
            config_element.FrameSize.update(
                Type=frame_size_raw,
                IncrementFrom=frame_size.increment_from,
                IncrementStep=frame_size.increment_step,
                IncrementTo=frame_size.increment_to,
            )
        elif frame_size.type == ixia_types.FrameSizeType.CUSTOM_IMIX:
            weighted_pairs = [n for p in frame_size.imix_weight.items() for n in p]
            config_element.FrameSize.update(
                Type=frame_size_raw,
                WeightedPairs=weighted_pairs,
            )
        elif frame_size.type == ixia_types.FrameSizeType.RANDOM:
            config_element.FrameSize.update(
                Type=frame_size_raw,
                RandomMax=frame_size.random_max,
                RandomMin=frame_size.random_min,
            )

    def configure_frame_payload_pattern(
        self,
        config_element: "ConfigElement",
        frame_payload_pattern: ixia_types.FramePayloadPattern,
    ) -> None:
        """Configures the frame payload pattern for the config element.

        Args:
            config_element: An object of type ConfigElement
            frame_payload_pattern: An object of type FramePayloadPattern
                defining the pattern - increment btye/word or decrement byte/word.
        """

        frame_payload_pattern_raw: str = ixia_types.FRAME_PAYLOAD_PATTERN_MAP[
            frame_payload_pattern
        ]
        config_element.FramePayload.update(Type=frame_payload_pattern_raw)

    def configure_custom_frame_payload(
        self,
        config_element: "ConfigElement",
        custom_hex_pattern: str,
    ) -> None:
        """Override FramePayload with raw custom bytes.

        Used to inject a structurally valid protocol body (e.g. a 28-byte ARP
        request) into RAW traffic items where the IxNetwork stack template is
        unavailable or unreliable. Bytes are placed at the start of the frame
        payload (after the explicit packet header stacks); IxNetwork zero-pads
        the remaining bytes to the configured frame size.
        """
        config_element.FramePayload.update(
            Type="custom",
            CustomPattern=custom_hex_pattern,
            CustomRepeat=False,
        )

    def configure_crc_type(
        self, config_element: "ConfigElement", crc_type: ixia_types.CrcType
    ) -> None:
        """Configures the CRC type for the config element.

        Args:
            config_element: An object of type ConfigElement
            crc_type: An object of type CrcType defining the
                type - good crc/bad crc.
        """

        crc_type_raw: str = ixia_types.CRC_TYPE_MAP[crc_type]
        config_element.update(Crc=crc_type_raw)

    def configure_frame_setup(
        self, config_element: "ConfigElement", traffic_item_info: ixia_types.TrafficItem
    ) -> None:
        """Configures the frame setup for the config element.

        Args:
            config_element: An object of type ConfigElement
            traffic_item_info: An object of type TrafficItem
        """

        traffic_flow_config: ixia_types.TrafficFlowConfig = (
            traffic_item_info.traffic_flow_config
        )

        self.configure_frame_size(config_element, traffic_flow_config.frame_size)

        self.configure_frame_payload_pattern(
            config_element, traffic_flow_config.frame_payload_pattern
        )

        self.configure_crc_type(config_element, traffic_flow_config.crc_type)

    @staticmethod
    def configure_traffic_rate(
        config_element: "ConfigElement", traffic_rate_info: ixia_types.TrafficRateInfo
    ) -> None:
        """Configures the traffic rate for the config element

        Args:
            config_element: An object of type ConfigElement
            traffic_rate_info: An object of type TrafficRateInfo
        """

        rate_type: ixia_types.RateType = traffic_rate_info.rate_type
        if rate_type == ixia_types.RateType.PERCENT_LINE_RATE:
            config_element.FrameRate.update(
                Type=ixia_types.RATE_TYPE_MAP[rate_type],
                Rate=traffic_rate_info.rate_value,
            )
        if rate_type == ixia_types.RateType.FRAMES_PER_SECOND:
            config_element.FrameRate.update(
                Type=ixia_types.RATE_TYPE_MAP[rate_type],
                Rate=traffic_rate_info.rate_value,
            )

    @staticmethod
    def _configure_transmission_control(
        config_element: "ConfigElement",
        transmission_control: ixia_types.TransmissionControl,
        repeat_burst_count: t.Optional[int] = None,
    ) -> None:
        """Configures the transmission control for the config element

        Args:
            config_element: An object of type ConfigElement
            transmission_control: An object of type TransmissionControl
        """

        transmission_control_type_raw: str = ixia_types.TRANS_CONTROL_TYPE_MAP[
            transmission_control.type
        ]
        if transmission_control.type == ixia_types.TransmissionControlType.CONTINUOUS:
            config_element.TransmissionControl.update(
                Type=transmission_control_type_raw,
            )

        elif (
            transmission_control.type
            == ixia_types.TransmissionControlType.FIXED_DURATION
        ):
            config_element.TransmissionControl.update(
                Type=transmission_control_type_raw,
                Duration=transmission_control.duration,
            )

        elif (
            transmission_control.type
            == ixia_types.TransmissionControlType.FIXED_FRAME_COUNT
        ):
            config_element.TransmissionControl.update(
                Type=transmission_control_type_raw,
                Duration=transmission_control.frame_count,
            )

        elif (
            transmission_control.type
            == ixia_types.TransmissionControlType.BURST_FIXED_DURATION
        ):
            burst_params: t.Dict[str, t.Any] = {
                "Type": transmission_control_type_raw,
                "Duration": transmission_control.duration,
                "EnableInterBurstGap": True,
                "RepeatBurst": (
                    repeat_burst_count if repeat_burst_count is not None else 1
                ),
            }
            if transmission_control.burst_packet_count is not None:
                burst_params["BurstPacketCount"] = (
                    transmission_control.burst_packet_count
                )
            if transmission_control.inter_burst_gap_ms is not None:
                burst_params["InterBurstGap"] = transmission_control.inter_burst_gap_ms
                burst_params["InterBurstGapUnits"] = "milliseconds"
            if transmission_control.min_gap_bytes is not None:
                burst_params["MinGapBytes"] = transmission_control.min_gap_bytes
            config_element.TransmissionControl.update(**burst_params)

    @staticmethod
    def configure_rate_distribution(
        config_element: "ConfigElement", rate_distribution: ixia_types.RateDistribution
    ) -> None:
        """Configures rate distribution for the config element

        Args:
            config_element: An object of type ConfigElement
            rate_distribution: An object of type RateDistribution
        """

        port_rate_dis_type: ixia_types.RateDistributionType = (
            rate_distribution.port_rate_distribution
        )
        flowgroups_rate_dis_type: ixia_types.RateDistributionType = (
            rate_distribution.flowgroups_rate_distribution
        )
        config_element.FrameRateDistribution.update(
            PortDistribution=ixia_types.RATE_DIS_TYPE_MAP[port_rate_dis_type],
            StreamDistribution=ixia_types.RATE_DIS_TYPE_MAP[flowgroups_rate_dis_type],
        )

    def configure_rate_setup(
        self, config_element: "ConfigElement", traffic_item_info: ixia_types.TrafficItem
    ) -> None:
        """Configures the rate setup for the config element

        Args:
            config_element: An object of type ConfigElement
            traffic_item_info: An object of type TrafficItem
        """

        traffic_rate_info: ixia_types.TrafficRateInfo = (
            traffic_item_info.traffic_rate_info
        )
        traffic_flow_config: ixia_types.TrafficFlowConfig = (
            traffic_item_info.traffic_flow_config
        )

        Ixia.configure_traffic_rate(config_element, traffic_rate_info)

        Ixia.configure_rate_distribution(
            config_element, traffic_flow_config.rate_distribution
        )

        Ixia._configure_transmission_control(
            config_element, traffic_flow_config.transmission_control
        )

    @staticmethod
    def configure_traffic_stats_tracking(
        traffic_item_obj: "IxiaTrafficItem",
        traffic_flow_config: ixia_types.TrafficFlowConfig,
        default_tracking_types_raw: t.Optional[t.List[str]] = None,
    ) -> None:
        """Configures the traffic statistics for tracking the flow config for a
            traffic item

        Args:
            traffic_item_obj: An object of type IxiaTrafficItem
            traffic_flow_config: An object of type TrafficFlowConfig
        """
        tracking_types_raw = []
        if default_tracking_types_raw:
            tracking_types_raw.extend(default_tracking_types_raw)
        for tracking_type in traffic_flow_config.tracking_types:
            tracking_types_raw.append(
                ixia_types.TRAFFIC_STATS_TRACKING_TYPE_MAP[tracking_type]
            )
        tracking_obj: "Tracking" = traffic_item_obj.Tracking.find()
        tracking_obj.update(TrackBy=list(set(tracking_types_raw)))

    def _get_ip_address_family_str(
        self, ip_address_family: ixia_types.IpAddressFamily
    ) -> str:
        return (
            "IPv6" if ip_address_family == ixia_types.IpAddressFamily.IPV6 else "IPv4"
        )

    def set_hoplimit(
        self,
        config_element: "ConfigElement",
        ip_address_family: ixia_types.IpAddressFamily,
        hoplimit: ixia_types.HopLimitConfig,
    ) -> None:
        """API to set the hot limit

        Configures the traffic item with the hoplimit value
        for both IPv4(TTL) and IPv6(Hop Limit). Can be used
        to set one specific value.

        Args:
            config_element: An object of type ConfigElement.
            ip_family: A string defining the IP version.
            hoplimit: An object of type HopLimitConfig defining
                the value to be set for the hop limit.
        """

        disp_name = (
            "TTL (Time to live)"
            if ip_address_family == ixia_types.IpAddressFamily
            else "Hop Limit"
        )
        packet_header_stack_obj: "Stack" = config_element.Stack.find(
            DisplayName=self._get_ip_address_family_str(ip_address_family)
        )
        packet_header_field_obj: "Field" = packet_header_stack_obj.Field.find()
        hoplimit_field: "Field" = packet_header_field_obj.find(DisplayName=disp_name)
        hoplimit_field.ActiveFieldChoice = True
        hoplimit_field.SingleValue = str(hoplimit.value)

    def _create_l4_protocol_stack(
        self,
        traffic_item_obj: "IxiaTrafficItem",
        l4_protocol_config: ixia_types.L4ProtocolConfig,
    ) -> None:
        """Creates L4 protocol stack for the Device Group in the topology

        Args:
            traffic_item_obj: An object of type IxiaTrafficItem.
            l4_protocol_config: An object of type L4ProtocolConfig
                defining the L4 protocol stack configs.
        """

        protocol_name: str = ixia_types.TRANSPORT_PROTOCOL_MAP[
            l4_protocol_config.protocol
        ].upper()

        l3_stack_obj: "Stack" = traffic_item_obj.ConfigElement.find()[0].Stack.find(
            DisplayName="^IP.*"
        )
        protocol_template: "ProtocolTemplate" = (
            self.ixnetwork.Traffic.ProtocolTemplate.find(
                DisplayName=f"^{protocol_name}$"
            )
        )
        l3_stack_obj.AppendProtocol(Arg2=protocol_template.href)

        l4_stack_obj: "Stack" = traffic_item_obj.ConfigElement.find()[0].Stack.find(
            DisplayName=f"^{protocol_name}$"
        )

        l4_src_port_obj: "Field" = l4_stack_obj.Field.find(DisplayName="Source-Port")
        l4_src_port_obj.update(
            Auto=False,
            ValueType="increment",
            StartValue=str(l4_protocol_config.src_port_start_value),
            StepValue=str(l4_protocol_config.src_port_increment_value),
            CountValue=str(l4_protocol_config.src_port_count_value),
        )
        l4_dst_port_obj: "Field" = l4_stack_obj.Field.find(DisplayName="Dest-Port")
        l4_dst_port_obj.update(
            Auto=False,
            ValueType="increment",
            StartValue=str(l4_protocol_config.dst_port_start_value),
            StepValue=str(l4_protocol_config.dst_port_increment_value),
            CountValue=str(l4_protocol_config.dst_port_count_value),
        )

    def modify_traffic_options(self) -> None:
        """API to modify the traffic options

        This will enable the capability to enable the packet loss duration
        in milliseconds.
        """

        self.ixnetwork.Traffic.Statistics.PacketLossDuration.update(Enabled=True)

    def find_or_create_stack(
        self,
        trafficItemObj: "IxiaTrafficItem",
        query: ixia_types.Query,
        append_to_query: t.Optional[ixia_types.Query] = None,
    ):
        config_element = trafficItemObj.ConfigElement.find()[0]
        if append_to_query:
            packet_header_protocol_template = (
                self.ixnetwork.Traffic.ProtocolTemplate.find(
                    **{ixia_types.QUERY_TYPE_MAP[query.query_type]: query.regex}
                )
            )
            if not config_element.Stack.find(
                StackTypeId=packet_header_protocol_template.StackTypeId
            ):
                append_to_stack_obj = config_element.Stack.find(
                    **{
                        ixia_types.QUERY_TYPE_MAP[
                            append_to_query.query_type
                        ]: append_to_query.regex
                    }
                )
                append_to_stack_obj.Append(Arg2=packet_header_protocol_template)
        stack = config_element.Stack.find(
            **{ixia_types.QUERY_TYPE_MAP[query.query_type]: query.regex}
        )
        return stack

    def modify_packet_headers(
        self,
        traffic_item_obj: "IxiaTrafficItem",
        packet_headers: t.Sequence[ixia_types.PacketHeader],
    ) -> None:
        for packet_header in packet_headers:
            stack = self.find_or_create_stack(
                traffic_item_obj,
                query=packet_header.query,
                append_to_query=packet_header.append_to_query,
            )
            if packet_header.remove_from_stack:
                # An unmatched find() yields an empty Stack, not None, and any
                # attribute access on it (Remove reads .href) raises NotFoundError.
                if stack:
                    stack.Remove()
                continue
            if not packet_header.fields:
                continue
            for header_field in packet_header.fields:
                field_obj = stack.Field.find(
                    **{
                        ixia_types.QUERY_TYPE_MAP[
                            header_field.query.query_type
                        ]: header_field.query.regex
                    }
                )
                if not field_obj:
                    continue
                for attr in header_field.attrs:
                    if hasattr(field_obj, attr.name):
                        attr_value = attr.value.value
                        if attr.value.type in [
                            ixia_types.AttrValue.Type.integer_list,
                            ixia_types.AttrValue.Type.str_list,
                        ]:
                            attr_value = list(attr_value)  # pyre-ignore
                        setattr(field_obj, attr.name, attr_value)
            self.logger.info(
                f"Successfully created or modified packet header {packet_header.query.regex}"
            )
        self.logger.info(
            f"Successfully created and/or modified all packet headers for the traffic item {traffic_item_obj.Name}"
        )

    def create_packet_header(
        self, trafficItemObj, packet_header_to_add=None, append_to_stack=None
    ):
        config_element = trafficItemObj.ConfigElement.find()[0]

        # Do the followings to add packet headers on the new traffic item

        # Uncomment this to show a list of all the available protocol templates to create (packet headers)
        # for protocolHeader in ixNetwork.Traffic.ProtocolTemplate.find():
        #     ixNetwork.info('Protocol header: --{}--'.format(protocolHeader.StackTypeId))

        # 1> Get the <new packet header> protocol template from the ProtocolTemplate list.
        packet_header_protocol_template = self.ixnetwork.Traffic.ProtocolTemplate.find(
            StackTypeId=packet_header_to_add
        )
        # 2> Append the <new packet header> object after the specified packet header stack.
        append_to_stack_obj = config_element.Stack.find(StackTypeId=append_to_stack)
        append_to_stack_obj.Append(Arg2=packet_header_protocol_template)

        # 3> Get the new packet header stack to use it for appending an IPv4 stack after it.
        # Look for the packet header object and stack ID.
        packet_header_stack_obj = config_element.Stack.find(
            StackTypeId=packet_header_to_add
        )

        # 4> In order to modify the fields, get the field object
        packet_header_field_obj = packet_header_stack_obj.Field.find()

        # 5> Save the above configuration to the base config file.
        # ixNetwork.SaveConfig(Files('baseConfig.ixncfg', local_file=True))

        return packet_header_field_obj

    def create_traffic_items(  # noqa: C901
        self,
        traffic_items: t.Sequence[ixia_types.TrafficItem],
        override_traffic_items: bool = False,
        generate_traffic_items: bool = True,
    ) -> None:
        """API to create traffic item

        This API checks for the presence of traffic items in the topology. If
        found, we continue else we create new traffic items. This has various
        steps involved in the process.
            Step 1: Create the base traffic item object.
            Step 2: Update the global parameters for the traffic item.
            Step 3: Configure the endpoint flow groups.
            Step 4: Configure all the frame level parameters.
            Step 5: Configure all the traffic rate related parameters
            Step 6: Configure the Transport layer L4 (TCP/UDP) protocol stack on
                top of the IP (L3) layer.
            Step 7: Configure the type of traffic statistics tracking for the
                current traffic item.
            STEP 8: Configure the MPLS protocol stack on top of the
                Ethernet (L2) layer
            Step 9: Regenerate the traffic item.
            Step 10: Modify traffic options. This will enable the capturing of
                packet loss duration in ms while fetching the traffic statistics.

        Args:
            traffic_items: A list containing elements of type TrafficItem.
        """

        for traffic_item_info in traffic_items:
            traffic_item_name: str = (
                traffic_item_info.name or Ixia.get_traffic_item_name(traffic_item_info)
            )
            self.logger.debug(
                f"[GLOBAL] Attempting to create traffic item {traffic_item_name}"
            )

            existing_traffic_item_obj: "IxiaTrafficItem" = (
                self.ixnetwork.Traffic.TrafficItem.find(
                    Name=rf"^{re.escape(traffic_item_name)}$"
                )
            )
            if existing_traffic_item_obj and not override_traffic_items:
                self.logger.info(
                    f"[{traffic_item_name}] There is already an existing Traffic "
                    f"item instance {traffic_item_name}. Hence not creating a new one!"
                )
                continue
            replacement_name = traffic_item_name
            if existing_traffic_item_obj:
                while True:
                    replacement_name = (
                        f"{traffic_item_name}__taac_replacement_{uuid.uuid4().hex}"
                    )
                    if not self.ixnetwork.Traffic.TrafficItem.find(
                        Name=rf"^{re.escape(replacement_name)}$"
                    ):
                        break
            # [STEP 1]: Creating the base traffic item object
            traffic_item_obj = self.ixnetwork.Traffic.TrafficItem.add(
                Name=replacement_name,
                TrafficType=ixia_types.TRAFFIC_TYPE_MAP[
                    traffic_item_info.traffic_type
                ],
            )
            # New items default to "raw" (no ConfigElement): pin l2L3 for
            # every type carrying an L2/L3 stack.
            if traffic_item_info.traffic_type in (
                ixia_types.TrafficType.RAW,
                ixia_types.TrafficType.ETHERNET_VLAN,
            ):
                traffic_item_obj.TrafficItemType = "l2L3"
            self.logger.debug(
                f"[{traffic_item_name}] Successfully found or created the base "
                "traffic item object"
            )

            # [STEP 2]: Updating global parameters for the traffic item
            Ixia.update_traffic_item_global_params(
                traffic_item_obj, traffic_item_info.traffic_flow_config
            )
            self.logger.debug(
                f"[{traffic_item_name}] Successfully configured the global "
                "parameters for this traffic item"
            )
            # [STEP 3]: Adding Endpoint flow groups
            sources = [
                self.get_endpoint_object(
                    src_endpoint,
                    traffic_type=traffic_item_info.traffic_type,
                )
                for src_endpoint in traffic_item_info.source_endpoints
            ]
            destinations = [
                self.get_endpoint_object(
                    dest_endpoint,
                    traffic_type=traffic_item_info.traffic_type,
                )
                for dest_endpoint in traffic_item_info.dest_endpoints
            ]
            traffic_item_obj.EndpointSet.add(
                Sources=sources,
                Destinations=destinations,
            )
            self.logger.debug(
                f"[{traffic_item_name}] Successfully added the source and "
                "destination endpoints for this traffic item"
            )

            # Note: The traffic item could have several Endpoint sets/flow groups.
            # That is why config_element is a list
            config_element: "ConfigElement" = traffic_item_obj.ConfigElement.find()[0]
            # [STEP 4]: Configure all frame level parameters
            self.configure_frame_setup(config_element, traffic_item_info)
            self.logger.debug(
                f"[{traffic_item_name}] Successfully configured the frame "
                "level parameters for this traffic item"
            )

            custom_frame_payload = get_custom_frame_payload(traffic_item_name)
            if custom_frame_payload is not None:
                self.configure_custom_frame_payload(
                    config_element, custom_frame_payload
                )
                self.logger.info(
                    f"[{traffic_item_name}] Applied custom frame payload "
                    f"({len(custom_frame_payload) // 2} bytes) from registry"
                )

            # [STEP 5]: Configure all traffic rate related parameters
            self.configure_rate_setup(config_element, traffic_item_info)
            self.logger.debug(
                f"[{traffic_item_name}] Successfully configured the traffic "
                "rate parameters for this traffic item"
            )
            if traffic_item_info.packet_headers:
                self.modify_packet_headers(
                    traffic_item_obj, traffic_item_info.packet_headers
                )
            if traffic_item_info.traffic_type == ixia_types.TrafficType.IPV6:
                ip_address_family = ixia_types.IpAddressFamily.IPV6
            elif traffic_item_info.traffic_type == ixia_types.TrafficType.IPV4:
                ip_address_family = ixia_types.IpAddressFamily.IPV4
            else:
                ip_address_family = None
            # Set hoplimit (ttl) config
            if traffic_item_info.hoplimit_config:
                self.set_hoplimit(
                    config_element,
                    none_throws(ip_address_family),
                    traffic_item_info.hoplimit_config,
                )
                self.logger.info(
                    f"[{traffic_item_name}] Successfully configured the hoplimit "
                    "config for this traffic item"
                )
            if traffic_item_info.qos_config:
                self.configure_qos_config(
                    config_element,
                    traffic_item_info.qos_config,
                    none_throws(ip_address_family),
                )
                self.logger.debug(
                    f"[{traffic_item_name}] Successfully configured the QoS "
                    "Config for this traffic item"
                )

            if traffic_item_info.l4_protocol_config:
                # [STEP 6]: Configure the Transport layer L4 (TCP/UDP) protocol
                # stack on top of the IP (L3) layer
                self._create_l4_protocol_stack(
                    traffic_item_obj, traffic_item_info.l4_protocol_config
                )
                self.logger.debug(
                    f"[{traffic_item_name}] Successfully configured the L4 "
                    "protocol stack for this traffic item"
                )

            default_tracking_types_raw = (
                [
                    ixia_types.TRAFFIC_STATS_TRACKING_TYPE_MAP[
                        ixia_types.TrafficStatsTrackingType.FLOW_GROUP
                    ]
                ]
                if traffic_item_info.traffic_type != ixia_types.TrafficType.RAW
                and not traffic_item_info.traffic_flow_config.tracking_types
                else []
            )
            # [STEP 7]: Configure the type of traffic statistics tracking
            Ixia.configure_traffic_stats_tracking(
                traffic_item_obj,
                traffic_item_info.traffic_flow_config,
                default_tracking_types_raw,
            )
            self.logger.debug(
                f"[{traffic_item_name}] Successfully configured the traffic "
                "statistics tracking type for this tracking item"
            )
            # [STEP 9]: Regenerate traffic item
            if generate_traffic_items:
                traffic_item_obj.Generate()
                self.logger.debug(
                    f"[{traffic_item_name}] Successfully regenerated the traffic item"
                )
            else:
                self.logger.info(
                    f"[{traffic_item_name}] Deferred traffic generation until "
                    "the first traffic start after DUT setup"
                )
            traffic_item_obj.update(
                Enabled=(traffic_item_info.enabled if generate_traffic_items else False)
            )

            # [STEP 9]: Modify traffic options. This will enable the capture of
            # packet loss duration in ms while fetching the traffic statistics
            self.modify_traffic_options()

            if existing_traffic_item_obj:
                if generate_traffic_items:
                    existing_traffic_item_obj.remove()
                    traffic_item_obj.update(Name=traffic_item_name)
                    self.logger.info(
                        f"[{traffic_item_name}] Replaced the existing traffic item"
                    )
                else:
                    pending_replacements = [
                        replacement
                        for replacement in getattr(
                            self, "_deferred_traffic_item_replacements", ()
                        )
                        if replacement[0] != traffic_item_name
                    ]
                    pending_replacements.append(
                        (traffic_item_name, replacement_name)
                    )
                    self._deferred_traffic_item_replacements = pending_replacements
                    self._deferred_traffic_item_replacement_swaps_started = getattr(
                        self,
                        "_deferred_traffic_item_replacement_swaps_started",
                        set(),
                    )
                    self._deferred_traffic_item_replacement_swaps_started.discard(
                        (traffic_item_name, replacement_name)
                    )
                    self.logger.info(
                        f"[{traffic_item_name}] Kept the existing traffic item until "
                        "its deferred replacement is generated"
                    )
            self.logger.info(
                "[GLOBAL] Successfully configured all parameters for the "
                f"traffic item {traffic_item_name}"
            )

    def finalize_deferred_traffic_item_replacements(self) -> None:  # noqa: C901
        """Install generated replacements with an idempotent per-item retry path."""
        pending_replacements = list(
            dict.fromkeys(
                getattr(self, "_deferred_traffic_item_replacements", ())
            )
        )
        swaps_started = getattr(
            self,
            "_deferred_traffic_item_replacement_swaps_started",
            set(),
        )
        self._deferred_traffic_item_replacement_swaps_started = swaps_started
        resolved_replacements = []
        for traffic_item_name, replacement_name in pending_replacements:
            replacement_key = (traffic_item_name, replacement_name)
            previous_name = f"{replacement_name}__previous"
            replacement = self.ixnetwork.Traffic.TrafficItem.find(
                Name=rf"^{re.escape(replacement_name)}$"
            )
            previous_item = None
            previous_item_needs_rename = False
            installed_replacement = None
            if replacement_key in swaps_started:
                previous_item = self.ixnetwork.Traffic.TrafficItem.find(
                    Name=rf"^{re.escape(previous_name)}$"
                )
            if replacement and not previous_item:
                previous_item = self.ixnetwork.Traffic.TrafficItem.find(
                    Name=rf"^{re.escape(traffic_item_name)}$"
                )
                previous_item_needs_rename = bool(previous_item)
            elif not replacement and replacement_key in swaps_started:
                installed_replacement = self.ixnetwork.Traffic.TrafficItem.find(
                    Name=rf"^{re.escape(traffic_item_name)}$"
                )
            if not replacement and not installed_replacement:
                raise RuntimeError(
                    f"Deferred replacement {replacement_name} is missing for "
                    f"traffic item {traffic_item_name}"
                )
            if replacement and not previous_item:
                raise RuntimeError(
                    f"Original traffic item {traffic_item_name} is missing while "
                    f"installing deferred replacement {replacement_name}"
                )
            resolved_replacements.append(
                (
                    traffic_item_name,
                    replacement_name,
                    previous_name,
                    previous_item,
                    previous_item_needs_rename,
                    replacement,
                )
            )

        failures: list[tuple[str, Exception]] = []
        for (
            traffic_item_name,
            replacement_name,
            previous_name,
            previous_item,
            previous_item_needs_rename,
            replacement,
        ) in resolved_replacements:
            replacement_key = (traffic_item_name, replacement_name)
            if not replacement:
                try:
                    if previous_item:
                        previous_item.remove()
                except Exception as exc:
                    failures.append((traffic_item_name, exc))
                    continue
                self._deferred_traffic_item_replacements = [
                    pending
                    for pending in self._deferred_traffic_item_replacements
                    if pending != replacement_key
                ]
                swaps_started.discard(replacement_key)
                self.logger.info(
                    f"[{traffic_item_name}] Confirmed a deferred replacement "
                    "installed by the prior attempt"
                )
                continue
            if replacement is None or previous_item is None:
                raise RuntimeError(
                    f"Invalid deferred replacement state for {traffic_item_name}"
                )
            swaps_started.add(replacement_key)
            try:
                if previous_item_needs_rename:
                    previous_item.update(Name=previous_name)
                replacement.update(Name=traffic_item_name)
                previous_item.remove()
            except Exception as exc:
                failures.append((traffic_item_name, exc))
                continue
            self._deferred_traffic_item_replacements = [
                pending
                for pending in self._deferred_traffic_item_replacements
                if pending != replacement_key
            ]
            swaps_started.discard(replacement_key)
            self.logger.info(
                f"[{traffic_item_name}] Installed the generated deferred replacement"
            )
        if failures:
            failure_details = "; ".join(
                f"{name}: {error}" for name, error in failures
            )
            remaining_names = ", ".join(
                name for name, _ in self._deferred_traffic_item_replacements
            )
            raise RuntimeError(
                f"Failed to install deferred replacements: {failure_details}; "
                f"pending replacements: {remaining_names}"
            ) from failures[0][1]

    def _requires_post_setup_traffic_preparation(
        self,
        traffic_items: t.Sequence[ixia_types.TrafficItem],
    ) -> bool:
        routed_items = tuple(
            any(
                endpoint.network_group_index is not None
                for endpoint in (
                    *traffic_item.source_endpoints,
                    *traffic_item.dest_endpoints,
                )
            )
            for traffic_item in traffic_items
        )
        if any(routed_items) and not all(routed_items):
            self.logger.warning(
                "Mixed routed and directly connected IXIA traffic items defer "
                "preparation for the entire set"
            )
        return any(routed_items)

    def _is_deferred_routed_traffic_preparation_enabled(self) -> bool:
        if TAAC_OSS:
            return True
        return justknobs.check(
            "dne_pit/taac:enable_deferred_routed_traffic_preparation"
        )

    def modify_bgp_capabilities(
        self,
        bgp_peer_obj: t.Union["BgpIpv4Peer", "BgpIpv6Peer"],
        desired_capabilities: t.Sequence[ixia_types.BgpCapability],
    ) -> None:
        """
        Modifies the various BGP capabilities as set by the user in
        `ixia.thrift`.

        Args:
            bgp_peer_obj: An object of type either BgpIpv4Peer or BgpIpv6Peer
                which has the user-defined BGP capabilities defined.
            desired_capabilities: A list of type BgpCapability which is desired.
        """

        bgp_cap_obj_map = defaultdict()
        for capability in ixia_types.BgpCapability:
            if capability == ixia_types.BgpCapability.IpV4Unicast:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilityIpV4Unicast

            elif capability == ixia_types.BgpCapability.IpV6Unicast:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilityIpV6Unicast

            elif capability == ixia_types.BgpCapability.RouteRefresh:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilityRouteRefresh

            elif capability == ixia_types.BgpCapability.IpV4Multicast:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilityIpV4Multicast

            elif capability == ixia_types.BgpCapability.IpV4MulticastVpn:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilityIpV4MulticastVpn

            elif capability == ixia_types.BgpCapability.IpV4MplsVpn:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilityIpV4MplsVpn

            elif capability == ixia_types.BgpCapability.IpV6Mpls:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilityIpV6Mpls

            elif capability == ixia_types.BgpCapability.IpV6MplsVpn:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilityIpV6MplsVpn

            elif capability == ixia_types.BgpCapability.IpV6Multicast:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilityIpV6Multicast

            elif capability == ixia_types.BgpCapability.IpV6MulticastVpn:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilityIpV6MulticastVpn

            elif capability == ixia_types.BgpCapability.Ipv4UnicastAddPath:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilityIpv4UnicastAddPath

            elif capability == ixia_types.BgpCapability.Ipv6UnicastAddPath:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilityIpv6UnicastAddPath

            elif capability == ixia_types.BgpCapability.LinkStateNonVpn:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilityLinkStateNonVpn

            # fmt: off
            # BgpIpv4Peer does not have the Next Hop Encoding capability
            elif (
                capability == ixia_types.BgpCapability.NHEncodingCapabilities
                and _is_ipv6_bgp_peer(bgp_peer_obj)
            ):
                bgp_cap_obj_map[capability] = (
                    # pyrefly: ignore [missing-attribute]
                    bgp_peer_obj.CapabilityNHEncodingCapabilities
                )  # noqa
            # fmt: on

            elif capability == ixia_types.BgpCapability.RouteConstraint:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilityRouteConstraint

            elif capability == ixia_types.BgpCapability.SRTEPoliciesV4:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilitySRTEPoliciesV4

            elif capability == ixia_types.BgpCapability.SRTEPoliciesV6:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilitySRTEPoliciesV6

            elif capability == ixia_types.BgpCapability.Vpls:
                bgp_cap_obj_map[capability] = bgp_peer_obj.CapabilityVpls

            elif capability == ixia_types.BgpCapability.ipv4UnicastFlowSpec:
                bgp_cap_obj_map[capability] = bgp_peer_obj.Capabilityipv4UnicastFlowSpec

            elif capability == ixia_types.BgpCapability.ipv6UnicastFlowSpec:
                bgp_cap_obj_map[capability] = bgp_peer_obj.Capabilityipv6UnicastFlowSpec

        for bgp_capability, cap_obj in bgp_cap_obj_map.items():
            if bgp_capability in desired_capabilities:
                cap_obj.Single(True)
            else:
                cap_obj.Single(False)

    # IXIA defaults BgpIpv4/Ipv6Peer.LocalRouterID to the parent Ipv4 stack's
    # auto-allocator, which restarts at a low base on every new Device Group on
    # the same port and silently collides with router-ids already in use by
    # sibling DGs. For carved drain-pool peers (bgp_peer_name ends with
    # _DRAIN_PEER_NAME_SUFFIX) this collision prevents bgpcpp from establishing
    # the session while the main pool holds the colliding id. Setting an
    # explicit LocalRouterID base in a reserved range avoids the collision.
    # Main-pool peers are intentionally untouched here — preserving IXIA's
    # existing default behavior keeps all non-drain testconfigs byte-identical.
    _DRAIN_PEER_NAME_SUFFIX = "_DRAIN"
    _DRAIN_PEER_LOCAL_ROUTER_ID_BASE = "200.0.0.1"
    _DRAIN_PEER_LOCAL_ROUTER_ID_STEP = "0.0.0.1"

    def _maybe_set_drain_peer_local_router_id(
        self,
        bgp_peer_obj: t.Union["BgpIpv4Peer", "BgpIpv6Peer"],
        bgp_peer_config: ixia_types.BgpPeerConfig,
        port_identifier: str,
        desired_bgp_name: str,
    ) -> None:
        """Set an explicit LocalRouterID on carved drain-pool peers.

        See class-level _DRAIN_PEER_NAME_SUFFIX docstring above for why this
        is necessary. Main-pool peers (bgp_peer_name not ending in _DRAIN) are
        intentionally untouched — IXIA's default-allocator behavior is preserved
        so non-drain testconfigs remain byte-identical pre/post this change.
        """
        if (
            not bgp_peer_config.bgp_peer_name
            or not bgp_peer_config.bgp_peer_name.endswith(self._DRAIN_PEER_NAME_SUFFIX)
        ):
            return
        local_router_id = bgp_peer_obj.LocalRouterID
        increment = getattr(local_router_id, "Increment", None)
        applied = False
        if increment is not None:
            increment(
                start_value=self._DRAIN_PEER_LOCAL_ROUTER_ID_BASE,
                step_value=self._DRAIN_PEER_LOCAL_ROUTER_ID_STEP,
            )
            applied = True
        else:
            # BgpIpv4Peer/BgpIpv6Peer expose LocalRouterID as a plain value
            # list, not a Multivalue pattern: set one stepped value per
            # current entry, which is the Increment pattern spelled out
            # for a value list. The generated update() setter does not
            # accept this field in the loaded restpy version, so write
            # through _set_attribute, the primitive the generated setters
            # use; if neither write works, continue with IXIA defaults
            # rather than failing all of setup for one drain peer. The
            # stepped values are built inside the guarded block, so a
            # base/step the address parser rejects soft-fails the same
            # way; ip_address covers both address families.
            current = local_router_id if isinstance(local_router_id, list) else []
            values: list[str] = []

            def _read_values() -> list[str] | None:
                read = bgp_peer_obj.LocalRouterID
                if isinstance(read, (list, tuple)):
                    return [str(v) for v in read]
                if isinstance(read, str):
                    return [read]
                return None

            try:
                base = ipaddress.ip_address(self._DRAIN_PEER_LOCAL_ROUTER_ID_BASE)
                step = int(ipaddress.ip_address(self._DRAIN_PEER_LOCAL_ROUTER_ID_STEP))
                values = [
                    str(base + index * step)
                    for index in range(max(len(current), 1))
                ]
                wrote = False
                try:
                    t.cast(t.Any, bgp_peer_obj).update(LocalRouterID=values)
                    # update() may ignore an unaccepted field without
                    # raising: only a read-back proving the values landed
                    # counts as applied.
                    wrote = _read_values() == values
                except TypeError:
                    wrote = False
                if not wrote:
                    getattr(bgp_peer_obj, "_set_attribute")(
                        "localRouterID", values
                    )
                    wrote = _read_values() == values
                applied = wrote
            except Exception as e:  # noqa: BLE001 - defaults are the fallback
                self.logger.warning(
                    f"[{port_identifier}] Could not set explicit "
                    f"LocalRouterID {values} on drain peer "
                    f"{desired_bgp_name}: {e!r}; continuing with IXIA "
                    "defaults (drain router-id collision risk remains)"
                )
        # Only when a write applied: logging success after the soft-fail
        # warning above would contradict it.
        if applied:
            self.logger.info(
                f"[{port_identifier}] Set explicit LocalRouterID base "
                f"{self._DRAIN_PEER_LOCAL_ROUTER_ID_BASE} on drain peer "
                f"{desired_bgp_name} to avoid IXIA default-allocator "
                f"collision with main pool"
            )

    def _verify_bgp_tcp_window_readback(
        self,
        *,
        tcp_window_multivalue: t.Any,
        tcp_window_size_bytes: int,
        scope_label: str,
        desired_bgp_name: str,
        attempts: int = _BGP_TCP_WINDOW_READBACK_ATTEMPTS,
        retry_seconds: float = _BGP_TCP_WINDOW_READBACK_RETRY_SECONDS,
    ) -> t.Any:
        last_observed_value: t.Any | None = None
        last_readback_error: Exception | None = None
        for attempt in range(1, attempts + 1):
            current_value, readback_error = _read_ixia_single_pattern(
                tcp_window_multivalue
            )
            if readback_error is not None:
                last_readback_error = readback_error
            elif current_value is not None:
                last_observed_value = current_value
                if _ixia_value_equals(current_value, tcp_window_size_bytes):
                    return current_value
            if attempt < attempts and retry_seconds > 0:
                time.sleep(retry_seconds * 2 ** (attempt - 1))

        if last_observed_value is not None:
            error_suffix = (
                f"; last read error={last_readback_error!s}"
                if last_readback_error is not None
                else ""
            )
            self._raise_bgp_tcp_window_readback_error(
                f"[{scope_label}] BGP peer {desired_bgp_name!r} TCP window "
                f"readback mismatch after {attempts} attempt(s): "
                f"expected={tcp_window_size_bytes}, last observed="
                f"{last_observed_value!r}{error_suffix}",
                last_readback_error,
            )

        readback_detail = (
            str(last_readback_error)
            if last_readback_error is not None
            else "empty Pattern value"
        )
        self._raise_bgp_tcp_window_readback_error(
            f"[{scope_label}] Requested TcpWindowSizeInBytes="
            f"{tcp_window_size_bytes} on BGP peer {desired_bgp_name!r}, "
            f"but could not verify the readback after {attempts} attempt(s): "
            f"{readback_detail}",
            last_readback_error,
        )

    @staticmethod
    def _raise_bgp_tcp_window_readback_error(
        message: str,
        cause: Exception | None,
    ) -> t.NoReturn:
        if cause is None:
            raise _BgpPeerTcpWindowOperationError(message)
        raise _BgpPeerTcpWindowOperationError(message) from cause

    @staticmethod
    def _get_bgp_peer_tcp_window_multivalue(
        *,
        bgp_peer_obj: t.Union["BgpIpv4Peer", "BgpIpv6Peer"],
        scope_label: str,
        desired_bgp_name: str,
    ) -> t.Any:
        attribute_is_declared = True
        try:
            inspect.getattr_static(bgp_peer_obj, "TcpWindowSizeInBytes")
        except AttributeError:
            attribute_is_declared = False
        try:
            return bgp_peer_obj.TcpWindowSizeInBytes
        except AttributeError as error:
            if not attribute_is_declared:
                raise _BgpPeerTcpWindowUnsupportedError(
                    f"[{scope_label}] BGP peer {desired_bgp_name!r} does not "
                    "support TcpWindowSizeInBytes"
                ) from error
            raise _BgpPeerTcpWindowOperationError(
                f"[{scope_label}] Could not read TcpWindowSizeInBytes on BGP "
                f"peer {desired_bgp_name!r}: {error!s}"
            ) from error
        except (
            IxnIxNetworkError,
            UhdIxNetworkError,
            RequestException,
            IndexError,
            KeyError,
            TypeError,
            ValueError,
        ) as error:
            raise _BgpPeerTcpWindowOperationError(
                f"[{scope_label}] Could not read TcpWindowSizeInBytes on BGP "
                f"peer {desired_bgp_name!r}: {error!s}"
            ) from error

    def _set_and_verify_bgp_peer_tcp_window(
        self,
        *,
        bgp_peer_obj: t.Union["BgpIpv4Peer", "BgpIpv6Peer"],
        tcp_window_size_bytes: int,
        scope_label: str,
        desired_bgp_name: str,
        readback_attempts: int = _BGP_TCP_WINDOW_READBACK_ATTEMPTS,
        readback_retry_seconds: float = _BGP_TCP_WINDOW_READBACK_RETRY_SECONDS,
    ) -> None:
        try:
            validate_ixia_bgp_tcp_window_size_bytes(tcp_window_size_bytes)
        except (TypeError, ValueError) as error:
            raise RuntimeError(
                f"[{scope_label}] BGP peer {desired_bgp_name!r} has an invalid "
                f"TcpWindowSizeInBytes value: {error}"
            ) from error
        tcp_window_multivalue = self._get_bgp_peer_tcp_window_multivalue(
            bgp_peer_obj=bgp_peer_obj,
            scope_label=scope_label,
            desired_bgp_name=desired_bgp_name,
        )
        try:
            changed = _set_single_pattern_if_changed(
                tcp_window_multivalue, tcp_window_size_bytes
            )
        except (
            IxnIxNetworkError,
            UhdIxNetworkError,
            RequestException,
            AttributeError,
            IndexError,
            KeyError,
            TypeError,
            ValueError,
        ) as error:
            raise _BgpPeerTcpWindowOperationError(
                f"[{scope_label}] Could not set TcpWindowSizeInBytes="
                f"{tcp_window_size_bytes} on BGP peer {desired_bgp_name!r}: "
                f"{error!s}"
            ) from error
        if not changed:
            self.logger.info(
                f"[{scope_label}] Preserved TcpWindowSizeInBytes="
                f"{tcp_window_size_bytes} on BGP peer {desired_bgp_name!r}"
            )
            return
        observed_value = self._verify_bgp_tcp_window_readback(
            tcp_window_multivalue=tcp_window_multivalue,
            tcp_window_size_bytes=tcp_window_size_bytes,
            scope_label=scope_label,
            desired_bgp_name=desired_bgp_name,
            attempts=readback_attempts,
            retry_seconds=readback_retry_seconds,
        )
        self.logger.info(
            f"[{scope_label}] Set and verified TcpWindowSizeInBytes="
            f"{tcp_window_size_bytes} on BGP peer {desired_bgp_name!r}; "
            f"readback={observed_value!r}"
        )

    def _apply_bgp_peer_tcp_window(
        self,
        *,
        bgp_peer_obj: t.Union["BgpIpv4Peer", "BgpIpv6Peer"],
        tcp_window_size_bytes: int | None,
        scope_label: str,
        desired_bgp_name: str,
    ) -> None:
        """Apply a declared TCP window and preserve IXIA state when unset.

        An unset value preserves IXIA state. The declarative cache hash includes
        this field, so a changed declaration cannot reuse stale cached state.
        The imperative mutation API also requires session teardown. A declared
        value must apply and verify, or topology setup fails.
        """
        if tcp_window_size_bytes is None:
            return
        self._set_and_verify_bgp_peer_tcp_window(
            bgp_peer_obj=bgp_peer_obj,
            tcp_window_size_bytes=tcp_window_size_bytes,
            scope_label=scope_label,
            desired_bgp_name=desired_bgp_name,
        )

    def create_bgp_peer(
        self,
        port_identifier: str,
        ip_address_family: ixia_types.IpAddressFamily,
        bgp_peer_config: ixia_types.BgpPeerConfig,
        ip_addr_obj: t.Union["Ipv4", "Ipv6"],
    ) -> t.Union["BgpIpv4Peer", "BgpIpv6Peer"]:
        """API to create a BGP peer

        This API checks for the presence of a BGP IP peer
        in the topology. If the object is found, we use that
        else a new BGP peer object is created. This involes
        with populating the various BGP related properties.

        Args:
            port_identifier: Device name associated with the ixia port.
                For e.g., "rsw001.p004.f03.snc1" or
                "ixia01.netcastle.snc1.facebook.com_2_5" if ixia back to
                back port connection is used.
            ip_address_family: An object of type IpAddressFamily defining the IP
                version.
            bgp_peer_config: An object of type BgpPeerConfig defining the
                configs related to the BGP peer.
            ip_addr_obj: An object of type either Ipv4 or Ipv6.

        Returns:
            An object of type either BgpIpv4Peer or BgpIpv6Peer.

        Raises:
            RuntimeError: If a declared TCP window cannot be set and verified
                on either a new peer or an existing peer. This fail-closed
                behavior prevents false slow-peer test coverage.
        """
        if ip_address_family == ixia_types.IpAddressFamily.IPV4:
            desired_bgp_name: str = (
                bgp_peer_config.bgp_peer_name
                or DESIRED_BGP_V4_PEER_NAME.format(port_identifier=port_identifier)
            )
            bgp_peer_cls = ip_addr_obj.BgpIpv4Peer  # pyre-ignore

        elif ip_address_family == ixia_types.IpAddressFamily.IPV6:
            desired_bgp_name: str = (
                bgp_peer_config.bgp_peer_name
                or DESIRED_BGP_V6_PEER_NAME.format(port_identifier=port_identifier)
            )
            bgp_peer_cls = ip_addr_obj.BgpIpv6Peer  # pyre-ignore

        # This module and BgpPeerConfig use the same generated Thrift target.
        tcp_window_size_bytes = bgp_peer_config.tcp_window_size_bytes
        bgp_peer_obj: t.Union["BgpIpv4Peer", "BgpIpv6Peer"] = bgp_peer_cls.find(
            Name=desired_bgp_name
        )
        if bgp_peer_obj:
            self.logger.info(
                f"[{port_identifier}] There is already an existing IPv6 "
                f"instance of the BGP prefix {desired_bgp_name}. Hence "
                "not creating a new one!"
            )
            self._apply_bgp_peer_tcp_window(
                bgp_peer_obj=bgp_peer_obj,
                tcp_window_size_bytes=tcp_window_size_bytes,
                scope_label=port_identifier,
                desired_bgp_name=desired_bgp_name,
            )
            return bgp_peer_obj

        bgp_peer_obj: t.Union["BgpIpv4Peer", "BgpIpv6Peer"] = bgp_peer_cls.add(
            Name=desired_bgp_name
        )
        bgp_peer_obj.DutIp.Increment(
            start_value=bgp_peer_config.remote_peer_starting_ip,
            step_value=bgp_peer_config.remote_peer_increment_ip,
        )
        self._maybe_set_drain_peer_local_router_id(
            bgp_peer_obj=bgp_peer_obj,
            bgp_peer_config=bgp_peer_config,
            port_identifier=port_identifier,
            desired_bgp_name=desired_bgp_name,
        )
        bgp_peer_obj.Type.Single(
            ixia_types.BGP_PEER_TYPE_MAP[bgp_peer_config.peer_type]
        )
        bgp_peer_obj.LocalAs2Bytes.Increment(
            start_value=bgp_peer_config.local_as,
            step_value=bgp_peer_config.local_as_increment,
        )
        if bgp_peer_config.enable_4_byte_local_as:
            bgp_peer_obj.Enable4ByteAs.Single(value=True)
            bgp_peer_obj.LocalAs4Bytes.Increment(
                start_value=bgp_peer_config.local_as_4_bytes
                or bgp_peer_config.local_as,
                step_value=bgp_peer_config.local_as_increment,
            )
        # Set AS Set Mode - explicit setting takes precedence over is_confed
        # Use getattr for backward compatibility with older thrift types
        as_set_mode = getattr(bgp_peer_config, "as_set_mode", None)
        if as_set_mode is not None:
            as_set_mode_str = ixia_types.BGP_AS_SET_MODE_MAP.get(as_set_mode)
            if as_set_mode_str:
                self.logger.info(
                    f"[{port_identifier}] Setting AsSetMode to {as_set_mode_str}"
                )
                bgp_peer_obj.AsSetMode.Single(as_set_mode_str)
        elif bgp_peer_config.is_confed:
            self.logger.info(f"[{port_identifier}] Setting Confed")
            bgp_peer_obj.AsSetMode.Single("includelocalasasasseqconfederation")

        bgp_peer_obj.RestartTime.Single(bgp_peer_config.graceful_restart_timer)
        bgp_peer_obj.EnableGracefulRestart.Single(
            bgp_peer_config.enable_graceful_restart
        )

        bgp_peer_obj.AdvertiseEndOfRib.Single(bgp_peer_config.advertise_end_of_rib)

        if bgp_peer_config.hold_timer is not None:
            bgp_peer_obj.HoldTimer.Single(bgp_peer_config.hold_timer)
        if bgp_peer_config.keepalive_timer is not None:
            bgp_peer_obj.ConfigureKeepaliveTimer.Single(True)
            bgp_peer_obj.KeepaliveTimer.Single(bgp_peer_config.keepalive_timer)

        self._apply_bgp_peer_tcp_window(
            bgp_peer_obj=bgp_peer_obj,
            tcp_window_size_bytes=tcp_window_size_bytes,
            scope_label=port_identifier,
            desired_bgp_name=desired_bgp_name,
        )

        if bgp_peer_config.capabilities:
            self.modify_bgp_capabilities(bgp_peer_obj, bgp_peer_config.capabilities)

        if bgp_peer_config.peer_flap_config:
            # NOTE: Initially configuring the flap settings and disabling the
            # flap action. This will be enabled only on adhoc basis by
            # by calling the actual BGP peers flap method
            bgp_peer_obj.Flap.Single(value=True)
            bgp_peer_obj.UptimeInSec.Single(
                value=bgp_peer_config.peer_flap_config.uptime_in_sec
            )
            bgp_peer_obj.DowntimeInSec.Single(
                value=bgp_peer_config.peer_flap_config.downtime_in_sec
            )

        self.logger.info(
            f"[{port_identifier}] Successfully created BGP peer {desired_bgp_name}"
        )
        return bgp_peer_obj

    def check_valid_advertised_address(
        self,
        addresses: t.List[str],
        ip_version: ixia_types.IpAddressFamily,
        device_group_name: str,
    ) -> None:
        """
        For a given list of ip address, this function checks if the given addresses are part
        of the allowed_advertised ip prefixes. If not raises an exception

        Args:
            addresses: Address to be checked, could be a v6 or v4 address
            ip_verions: address family of the address v4 or v6
            device_group_name: Name of the device group to include while raising exception
        """
        if self.skip_advertised_prefixes_check:
            return

        if ip_version == ixia_types.IpAddressFamily.IPV4:
            allowed_advertisements = ALLOWED_IPV4_ADVERTISEMENTS
        elif ip_version == ixia_types.IpAddressFamily.IPV6:
            allowed_advertisements = ALLOWED_IPV6_ADVERTISEMENTS

        for addr in addresses:
            valid_address = False
            for allowed_advertisement in allowed_advertisements:
                if ipaddress.ip_address(addr) in allowed_advertisement:
                    valid_address = True
                    break
            if not valid_address:
                raise DangerousIxiaIPAdvertiseError(
                    f"Dangerous ip advertisement from device group {device_group_name}: {addr}"
                )

    def get_advertised_bgp_prefixes(self) -> t.List[str]:
        v4_v6_advertised_bgp_prefixes = []
        topologies = self.ixnetwork.Topology.find()
        for topology in topologies:
            for device_group in topology.DeviceGroup.find():
                for network_group in device_group.NetworkGroup.find():
                    for ip_prefix_pool in network_group.Ipv6PrefixPools.find():
                        v4_v6_advertised_bgp_prefixes += (
                            ip_prefix_pool.NetworkAddress.Values
                        )
                    for ip_prefix_pool in network_group.Ipv4PrefixPools.find():
                        v4_v6_advertised_bgp_prefixes += (
                            ip_prefix_pool.NetworkAddress.Values
                        )
        return v4_v6_advertised_bgp_prefixes

    def get_prefix_pools(
        self, regex: t.Optional[str] = None, ignore_case: bool = False
    ) -> t.List[t.Union["Ipv6PrefixPools", "Ipv4PrefixPools"]]:
        prefix_pools = []
        topologies = self.ixnetwork.Topology.find()
        for topology in topologies:
            for device_group in topology.DeviceGroup.find():
                self._collect_prefix_pools(device_group, prefix_pools)
        if regex:
            prefix_pools = [
                pool
                for pool in prefix_pools
                if re.search(regex, pool.Name, re.IGNORECASE if ignore_case else 0)
            ]
        return prefix_pools

    def _collect_prefix_pools(
        self,
        device_group: "DeviceGroup",
        prefix_pools: t.List[t.Union["Ipv6PrefixPools", "Ipv4PrefixPools"]],
    ) -> None:
        for network_group in device_group.NetworkGroup.find():
            prefix_pools.extend(network_group.Ipv6PrefixPools.find())
            prefix_pools.extend(network_group.Ipv4PrefixPools.find())
        for child_dg in device_group.DeviceGroup.find():
            self._collect_prefix_pools(child_dg, prefix_pools)

    def verify_ip_advertise_gating(self) -> None:
        """
        For a given Ixia session checks the presence of any IP prefix pools and
        verified if the IP addresses advertised by this pools is laong the expected
        The hierarchy of Ixia session is topology -> Device group -> Network group ->
        ip prefix pool -> Last network address
        Verify that ip network of these last network addresses are not outside the
        range, if not then raise the appropriate address
        """
        topologies = self.ixnetwork.Topology.find()
        for topology in topologies:
            for device_group in topology.DeviceGroup.find():
                for network_group in device_group.NetworkGroup.find():
                    for ip_prefix_pool in network_group.Ipv6PrefixPools.find():
                        self.check_valid_advertised_address(
                            # NetworkAddress is of type ixnetwork_restpy.multivalue.Multivalue
                            # Need to use .Values to find addresses
                            ip_prefix_pool.NetworkAddress.Values,
                            ixia_types.IpAddressFamily.IPV6,
                            device_group.Name,
                        )
                        self.check_valid_advertised_address(
                            ip_prefix_pool.LastNetworkAddress,
                            ixia_types.IpAddressFamily.IPV6,
                            device_group.Name,
                        )
                    for ip_prefix_pool in network_group.Ipv4PrefixPools.find():
                        self.check_valid_advertised_address(
                            # NetworkAddress is of type ixnetwork_restpy.multivalue.Multivalue
                            # Need to use .Values to find addresses
                            ip_prefix_pool.NetworkAddress.Values,
                            ixia_types.IpAddressFamily.IPV4,
                            device_group.Name,
                        )
                        self.check_valid_advertised_address(
                            ip_prefix_pool.LastNetworkAddress,
                            ixia_types.IpAddressFamily.IPV4,
                            device_group.Name,
                        )
        self.logger.info("Ixia IP advertisement verified for this session")

    def get_traffic_items(
        self, regex: t.Optional[str] = None
    ) -> t.List["IxiaTrafficItem"]:
        all_traffic_items = self.ixnetwork.Traffic.TrafficItem.find()
        if regex:
            return [
                traffic_item
                for traffic_item in all_traffic_items
                if re.search(regex, traffic_item.Name, re.IGNORECASE)
            ]
        return all_traffic_items

    @external_api
    def regenerate_traffic_items(self, regex: t.Optional[str] = None) -> None:
        self.logger.info("Regenerating traffic items...")
        traffic_running = self.is_traffic_running()
        if traffic_running:
            self.stop_traffic()
        traffic_items = self.get_traffic_items(regex)
        for traffic_item_obj in traffic_items:
            traffic_item_obj.Generate()
        self.logger.info(traffic_items)
        if traffic_running:
            self.start_traffic()

    @external_api
    def start_bgp_peers(
        self,
        start: bool,
        regex: t.Optional[str] = None,
        ignore_case: bool = False,
        vport_idx: t.Optional[str] = None,
        device_group_idx: t.Optional[int] = None,
        session_start_idx: int = 1,
        session_end_idx: t.Optional[int] = None,
        expected_peer_count: t.Optional[int] = None,
        validate_session_range: bool = False,
        verify_started: bool = False,
        verify_up_timeout_seconds: t.Optional[float] = None,
    ) -> None:
        """Start or stop a contiguous range of emulated BGP sessions.

        Args:
            start: True to Start the selected sessions, False to Stop them.
            regex: Regex matched against the BGP peer ``.Name``. Mutually
                exclusive with the vport/device-group selectors.
            ignore_case: Case-insensitive name match.
            vport_idx: Vport index, when selecting by position instead of name.
            device_group_idx: Device-group index within ``vport_idx``.
            session_start_idx: First session index (inclusive, 1-based).
            session_end_idx: Last session index (inclusive, 1-based). Defaults
                per peer to that peer's own ``Count``.
            verify_started: After a Start, wait until no session in the range is
                ``notStarted``, re-issuing Start for stragglers, and raise
                ``IxiaOperationStateError`` naming any that never start.
            verify_up_timeout_seconds: After a verified Start, wait up to this
                long for every session in the range to report ``up``, stopping
                and restarting stragglers, and raise ``IxiaOperationStateError``
                naming any still not up. Only for callers whose DUT is already
                configured for the started peers. Requires ``verify_started``.

        IXIA ``SessionIndices`` are 1-based; index 0 is not a valid session.
        A range starting at 0 leaves an IxNetwork-internal lock unreleased,
        stalling the session so that the next substantial operation against it
        hangs to the 600s gateway ceiling and returns 504 Gateway Timeout. It
        is rejected here rather than sent to the chassis.
        """
        assert regex or (
            device_group_idx and vport_idx,
            "Either regex or vport_idx and network_group_idx is required",
        )
        if session_start_idx < 1:
            raise ValueError(
                "start_bgp_peers: session_start_idx must be >= 1 (IXIA "
                f"SessionIndices are 1-based), got {session_start_idx}"
            )
        if session_end_idx is not None and session_end_idx < session_start_idx:
            raise ValueError(
                "start_bgp_peers: session_end_idx must be >= session_start_idx, "
                f"got [{session_start_idx}:{session_end_idx}]"
            )
        if verify_up_timeout_seconds is not None and not verify_started:
            raise ValueError(
                "start_bgp_peers: verify_up_timeout_seconds requires verify_started"
            )
        bgp_peers = self._select_bgp_peers(
            regex, ignore_case, vport_idx, device_group_idx
        )
        matched_names = [str(peer.Name) for peer in bgp_peers]
        self.logger.info(
            f"start_bgp_peers matched {len(bgp_peers)} peer object(s): {matched_names}"
        )
        if expected_peer_count is not None and len(bgp_peers) != expected_peer_count:
            raise ValueError(
                "start_bgp_peers expected "
                f"{expected_peer_count} peer object(s), got {len(bgp_peers)}: "
                f"{matched_names}"
            )
        started_ranges: list[t.Tuple[t.Any, int, int]] = []
        for bgp_peer in bgp_peers:
            # Compute the end index PER PEER. Must be a local -- reassigning
            # session_end_idx would lock it to the first peer's Count and apply
            # that (wrong) range to every subsequent peer, which breaks
            # multi-peer regex matches (e.g. ".*") across peers with differing
            # session counts.
            peer_end_idx = (
                session_end_idx if session_end_idx is not None else bgp_peer.Count
            )
            if validate_session_range:
                peer_count = int(bgp_peer.Count)
                if (
                    session_start_idx < 1
                    or peer_end_idx < session_start_idx
                    or peer_end_idx > peer_count
                ):
                    raise ValueError(
                        f"start_bgp_peers invalid session range "
                        f"{session_start_idx}-{peer_end_idx} for {bgp_peer.Name} "
                        f"with Count={peer_count}"
                    )
            if start:
                bgp_peer.Start(SessionIndices=f"{session_start_idx}-{peer_end_idx}")
                started_ranges.append((bgp_peer, session_start_idx, peer_end_idx))
            else:
                bgp_peer.Stop(SessionIndices=f"{session_start_idx}-{peer_end_idx}")
            self.logger.debug(
                f"Successfully {'started' if start else 'stopped'} BGP sessions {session_start_idx}-{peer_end_idx} on {bgp_peer.Name}"
            )
        if verify_started:
            self._ensure_bgp_sessions_started(started_ranges)
        if verify_up_timeout_seconds is not None and started_ranges:
            self._ensure_bgp_sessions_up(started_ranges, verify_up_timeout_seconds)

    def _select_bgp_peers(
        self,
        regex: t.Optional[str],
        ignore_case: bool,
        vport_idx: t.Optional[str],
        device_group_idx: t.Optional[int],
    ) -> list[t.Any]:
        if regex:
            return self.find_bgp_peers(regex, ignore_case)
        device_group_idx_obj = self.vport_indices[
            none_throws(vport_idx)
        ].device_group_indices[none_throws(device_group_idx)]
        bgp_peers = []
        for network_group_index in device_group_idx_obj.network_group_indices.values():
            if network_group_index.ipv4_bgp_peer:
                bgp_peers.append(network_group_index.ipv4_bgp_peer)
            if network_group_index.ipv6_bgp_peer:
                bgp_peers.append(network_group_index.ipv6_bgp_peer)
        return bgp_peers

    def _ensure_bgp_sessions_started(
        self, started_ranges: t.Sequence[t.Tuple[t.Any, int, int]]
    ) -> None:
        pending = self._bgp_sessions_not_started(started_ranges)
        restarts = 0
        deadline = time.monotonic() + _BGP_START_SETTLE_SECONDS
        while pending:
            if time.monotonic() < deadline:
                time.sleep(_BGP_START_POLL_SECONDS)
            elif restarts < _BGP_START_MAX_RESTARTS:
                restarts += 1
                for bgp_peer, indices in pending:
                    self.logger.warning(
                        f"{len(indices)} BGP session(s) on {bgp_peer.Name} still "
                        f"notStarted; re-issuing Start (attempt {restarts}): "
                        f"{_bgp_session_indices_spec(indices)}"
                    )
                    bgp_peer.Start(SessionIndices=_bgp_session_indices_spec(indices))
                deadline = time.monotonic() + _BGP_START_SETTLE_SECONDS
            else:
                raise IxiaOperationStateError(
                    "BGP sessions never left notStarted after "
                    f"{_BGP_START_MAX_RESTARTS} re-start(s): "
                    + "; ".join(
                        self._bgp_start_failure_detail(bgp_peer, indices)
                        for bgp_peer, indices in pending
                    )
                    + f"; Ixia server errors: {self._recent_ixia_server_errors()}"
                )
            pending = self._bgp_sessions_not_started(started_ranges)

    def _ensure_bgp_sessions_up(
        self,
        started_ranges: t.Sequence[t.Tuple[t.Any, int, int]],
        timeout_seconds: float,
    ) -> None:
        pending = self._bgp_sessions_not_up(started_ranges)
        restarts = 0
        deadline = time.monotonic() + timeout_seconds
        while pending:
            if time.monotonic() < deadline:
                time.sleep(_BGP_START_POLL_SECONDS)
            elif restarts < _BGP_START_MAX_RESTARTS:
                restarts += 1
                for bgp_peer, indices in pending:
                    spec = _bgp_session_indices_spec(indices)
                    self.logger.warning(
                        f"{len(indices)} BGP session(s) on {bgp_peer.Name} not up "
                        f"after {timeout_seconds}s; stopping and restarting "
                        f"(attempt {restarts}): {spec}"
                    )
                    bgp_peer.Stop(SessionIndices=spec)
                    bgp_peer.Start(SessionIndices=spec)
                deadline = time.monotonic() + timeout_seconds
            else:
                raise IxiaOperationStateError(
                    f"BGP sessions not up after {_BGP_START_MAX_RESTARTS} "
                    "restart(s): "
                    + "; ".join(
                        self._bgp_start_failure_detail(bgp_peer, indices, "not up")
                        for bgp_peer, indices in pending
                    )
                    + f"; Ixia server errors: {self._recent_ixia_server_errors()}"
                )
            pending = self._bgp_sessions_not_up(started_ranges)

    def recent_server_errors(self) -> list[str]:
        """Return the latest IxNetwork server errors and warnings, oldest first.

        A port whose CPU stops answering shows up here ("Port ... is not CPU
        ready") rather than in per-session state.
        """
        return self._recent_ixia_server_errors()

    def _recent_ixia_server_errors(self) -> list[str]:
        try:
            errors = [
                error
                for error in self.ixnetwork.Globals.AppErrors.find().Error.find()
                if error.ErrorLevel in _IXIA_SERVER_ERROR_LEVELS
            ]
        except Exception as error:
            return [f"unavailable ({type(error).__name__}: {error})"]
        errors.sort(key=lambda error: str(error.LastModified))
        return [
            f"{error.LastModified} [{error.ErrorLevel}] {error.Name}: "
            f"{error.Description}"
            for error in errors[-_BGP_START_FAILURE_SERVER_ERRORS:]
        ]

    @staticmethod
    def _bgp_sessions_not_started(
        started_ranges: t.Sequence[t.Tuple[t.Any, int, int]],
    ) -> list[t.Tuple[t.Any, list[int]]]:
        return Ixia._bgp_sessions_matching(
            started_ranges, lambda status: status == "notStarted"
        )

    @staticmethod
    def _bgp_sessions_not_up(
        started_ranges: t.Sequence[t.Tuple[t.Any, int, int]],
    ) -> list[t.Tuple[t.Any, list[int]]]:
        return Ixia._bgp_sessions_matching(
            started_ranges, lambda status: status != _BGP_UP_STATUS
        )

    @staticmethod
    def _bgp_sessions_matching(
        started_ranges: t.Sequence[t.Tuple[t.Any, int, int]],
        is_pending: t.Callable[[str], bool],
    ) -> list[t.Tuple[t.Any, list[int]]]:
        pending = []
        for bgp_peer, start_idx, end_idx in started_ranges:
            # restpy serves attributes from the snapshot taken when the peer was
            # fetched, so without refresh() every poll re-reads pre-Start state.
            bgp_peer.refresh()
            statuses = list(bgp_peer.SessionStatus)
            if end_idx > len(statuses):
                raise ValueError(
                    f"start_bgp_peers cannot verify sessions {start_idx}-{end_idx} "
                    f"on {bgp_peer.Name}: it reports {len(statuses)} session(s)"
                )
            indices = [
                index
                for index in range(start_idx, end_idx + 1)
                if is_pending(statuses[index - 1])
            ]
            if indices:
                pending.append((bgp_peer, indices))
        return pending

    @staticmethod
    def _bgp_start_failure_detail(
        bgp_peer: t.Any, indices: t.Sequence[int], state: str = "notStarted"
    ) -> str:
        sample = indices[:_BGP_START_FAILURE_SAMPLE_SIZE]
        try:
            infos = list(bgp_peer.SessionInfo)
            info = dict(Counter(infos[index - 1] for index in sample))
        except Exception as error:
            info = f"unavailable ({type(error).__name__})"
        try:
            active = [str(value).lower() for value in bgp_peer.Active.Values]
            inactive = [
                index
                for index in sample
                if active[0 if len(active) == 1 else index - 1] == "false"
            ]
        except Exception as error:
            inactive = f"unavailable ({type(error).__name__})"
        return (
            f"{bgp_peer.Name}: {len(indices)} {state} "
            f"[{_bgp_session_indices_spec(sample)}"
            f"{', ...' if len(indices) > len(sample) else ''}], "
            f"SessionInfo={info}, inactive={inactive}, "
            f"ip={Ixia._bgp_ip_layer_detail(bgp_peer, sample)}"
        )

    @staticmethod
    def _bgp_ip_layer_detail(bgp_peer: t.Any, sample: t.Sequence[int]) -> str:
        """Summarize the IP stack beneath `bgp_peer` for the sampled sessions.

        BGP Stop/Start leaves this layer alone, so a session whose gateway MAC
        never resolved stays down however often BGP restarts.
        """
        try:
            stack = bgp_peer.parent
            stack.refresh()
            ip_count, bgp_count = int(stack.Count), int(bgp_peer.Count)
            if ip_count != bgp_count:
                return f"unavailable (IP Count {ip_count} != BGP Count {bgp_count})"
            statuses = list(stack.SessionStatus)
            infos = list(stack.SessionInfo)
            macs = list(stack.ResolvedGatewayMac or [])
            status = dict(Counter(_sampled_session_values(statuses, sample)))
            info = dict(Counter(_sampled_session_values(infos, sample)))
            unresolved = [
                index
                for index in sample
                if index > len(macs) or not _is_resolved_gateway_mac(macs[index - 1])
            ]
        except Exception as error:
            return f"unavailable ({type(error).__name__}: {error})"
        return (
            f"{{SessionStatus={status}, SessionInfo={info}, "
            f"unresolved_gateways=[{_bgp_session_indices_spec(unresolved)}]}}"
        )

    @external_api
    def restore_bgp_peer_ranges(
        self,
        peer_ranges: t.Sequence[t.Mapping[str, t.Any]],
        apply_timeout_seconds: float = 60.0,
        abort_timeout_seconds: float = 10.0,
    ) -> None:
        """Enable complete peer containers, verify them, then start each range.

        This cleanup API intentionally restores every session row in each
        selected peer container to Active before issuing Start. Partial ranges
        are rejected so rows outside the requested range are never rewritten
        implicitly.
        """
        with self.mutation_transaction():
            plans = self._prepare_bgp_peer_range_restoration(peer_ranges)
            try:
                self._write_bgp_peer_active_baseline(plans)
                self.apply_changes_bounded(
                    apply_timeout_seconds,
                    abort_timeout_seconds=abort_timeout_seconds,
                )
                self._verify_bgp_peer_active_baseline(plans)
            except Exception as error:
                try:
                    self._rollback_bgp_peer_active_baseline(
                        plans,
                        apply_timeout_seconds=apply_timeout_seconds,
                        abort_timeout_seconds=abort_timeout_seconds,
                    )
                except Exception as rollback_error:
                    error.add_note(
                        "BGP peer Active rollback also failed: "
                        f"{type(rollback_error).__name__}: {rollback_error}"
                    )
                raise
            self._start_restored_bgp_peer_ranges(plans)

    def _prepare_bgp_peer_range_restoration(
        self, peer_ranges: t.Sequence[t.Mapping[str, t.Any]]
    ) -> tuple[_BgpPeerRangeRestoration, ...]:
        plans = []
        matched_peer_names: set[str] = set()
        for target in peer_ranges:
            label = str(target.get("label", target.get("regex", "<unknown>")))
            regex = str(target["regex"])
            start = int(target["session_start_idx"])
            end = int(target["session_end_idx"])
            expected_count = int(target["expected_peer_count"])
            peers = self._resolve_bgp_peer_restore_target(
                label, regex, expected_count
            )
            duplicate_names = matched_peer_names.intersection(
                str(peer.Name) for peer in peers
            )
            if duplicate_names:
                raise ValueError(
                    f"BGP peer-range restoration targets overlap: {sorted(duplicate_names)}"
                )
            matched_peer_names.update(str(peer.Name) for peer in peers)
            writes = tuple(
                self._prepare_bgp_peer_active_write(peer, start, end) for peer in peers
            )
            plans.append(
                _BgpPeerRangeRestoration(
                    label=label,
                    regex=regex,
                    session_start_idx=start,
                    session_end_idx=end,
                    expected_peer_count=expected_count,
                    writes=writes,
                )
            )
        if not plans:
            raise ValueError("BGP peer-range restoration requires at least one target")
        return tuple(plans)

    def _resolve_bgp_peer_restore_target(
        self, label: str, regex: str, expected_count: int
    ) -> tuple[t.Any, ...]:
        peers = tuple(self.find_bgp_peers(regex))
        names = [str(peer.Name) for peer in peers]
        self.logger.info(
            f"BGP peer-range restoration target {label} matched {names}"
        )
        if expected_count <= 0 or len(peers) != expected_count:
            raise ValueError(
                f"BGP peer-range restoration target {label} expected "
                f"{expected_count} peer object(s), got {len(peers)}: {names}"
            )
        if len(set(names)) != len(names):
            raise ValueError(
                f"BGP peer-range restoration target {label} has duplicate peer "
                f"names: {names}"
            )
        return peers

    def _prepare_bgp_peer_active_write(
        self, peer: t.Any, start: int, end: int
    ) -> _BgpPeerActiveWrite:
        peer_name = str(peer.Name)
        try:
            peer_count = int(peer.Count)
        except (AttributeError, TypeError, ValueError) as error:
            raise ValueError(
                f"BGP peer {peer_name} has invalid Count {getattr(peer, 'Count', None)!r}"
            ) from error
        if start < 1 or end < start or end > peer_count:
            raise ValueError(
                f"BGP peer-range restoration invalid session range {start}-{end} "
                f"for {peer_name} with Count={peer_count}"
            )
        if start != 1 or end != peer_count:
            raise ValueError(
                "BGP peer-range restoration requires the complete session "
                f"range 1-{peer_count} for {peer_name}, got {start}-{end}"
            )
        baseline = IxiaValueVector.capture(
            peer.Active,
            peer_count,
            f"{peer_name} peer Active baseline",
            compact_row_count=peer_count,
        )
        # Preserve each captured row's IXIA representation while enabling it;
        # deriving every row independently avoids projecting row zero's type
        # across a heterogeneous vector.
        expected = tuple(
            self._bgp_peer_active_value(baseline.baseline_value(row))
            for row in range(peer_count)
        )
        write = expected
        if all(value == expected[0] for value in expected[1:]):
            write = (expected[0],)
        return _BgpPeerActiveWrite(peer_name, baseline, expected, write)

    @staticmethod
    def _bgp_peer_active_value(value: t.Any) -> t.Any:
        if isinstance(value, bool):
            return True
        if isinstance(value, str) and value.lower() in {"true", "false"}:
            return "true"
        raise ValueError(f"IXIA peer Active has invalid value {value!r}")

    @staticmethod
    def _write_bgp_peer_active_baseline(
        plans: t.Sequence[_BgpPeerRangeRestoration],
    ) -> None:
        for plan in plans:
            for write in plan.writes:
                if len(write.write_active) == 1:
                    write.baseline.handle.Single(value=write.write_active[0])
                else:
                    write.baseline.write_fixed_count(write.write_active)

    def _verify_bgp_peer_active_baseline(
        self, plans: t.Sequence[_BgpPeerRangeRestoration]
    ) -> None:
        for plan in plans:
            fresh_by_name = self._fresh_bgp_restore_peers(plan)
            for write in plan.writes:
                fresh_active = IxiaValueVector.capture(
                    fresh_by_name[write.peer_name].Active,
                    write.baseline.expanded_row_count,
                    f"{write.peer_name} peer Active readback",
                    compact_row_count=write.baseline.compact_row_count,
                )
                fresh_active.assert_exact_fixed_count_readback(write.expected_active)

    def _rollback_bgp_peer_active_baseline(
        self,
        plans: t.Sequence[_BgpPeerRangeRestoration],
        *,
        apply_timeout_seconds: float,
        abort_timeout_seconds: float,
    ) -> None:
        failures = self._restore_bgp_peer_active_vectors(plans)
        try:
            self.apply_changes_bounded(
                apply_timeout_seconds,
                abort_timeout_seconds=abort_timeout_seconds,
            )
        except Exception as error:
            failures.append(f"apply: {type(error).__name__}: {error}")
        failures.extend(self._bgp_peer_active_rollback_readback_failures(plans))
        if failures:
            raise RuntimeError(
                "BGP peer Active rollback failed: " + "; ".join(failures)
            )

    @staticmethod
    def _restore_bgp_peer_active_vectors(
        plans: t.Sequence[_BgpPeerRangeRestoration],
    ) -> list[str]:
        failures = []
        for plan in plans:
            for write in plan.writes:
                try:
                    write.baseline.restore()
                except Exception as error:
                    failures.append(
                        f"{write.peer_name} write: {type(error).__name__}: {error}"
                    )
        return failures

    def _bgp_peer_active_rollback_readback_failures(
        self, plans: t.Sequence[_BgpPeerRangeRestoration]
    ) -> list[str]:
        failures = []
        for plan in plans:
            try:
                fresh_by_name = self._fresh_bgp_restore_peers(plan)
            except Exception as error:
                failures.append(
                    f"{plan.label} resolve: {type(error).__name__}: {error}"
                )
                continue
            for write in plan.writes:
                try:
                    fresh = IxiaValueVector.capture(
                        fresh_by_name[write.peer_name].Active,
                        write.baseline.expanded_row_count,
                        f"{write.peer_name} peer Active rollback readback",
                        compact_row_count=write.baseline.compact_row_count,
                    )
                    if (
                        fresh.values != write.baseline.values
                        or fresh.pattern != write.baseline.pattern
                    ):
                        raise RuntimeError("readback differs from baseline")
                except Exception as error:
                    failures.append(
                        f"{write.peer_name} readback: {type(error).__name__}: {error}"
                    )
        return failures

    def _fresh_bgp_restore_peers(
        self, plan: _BgpPeerRangeRestoration
    ) -> dict[str, t.Any]:
        fresh_by_name = {
            str(peer.Name): peer
            for peer in self._resolve_bgp_peer_restore_target(
                plan.label, plan.regex, plan.expected_peer_count
            )
        }
        if set(fresh_by_name) != {write.peer_name for write in plan.writes}:
            raise RuntimeError(
                f"BGP peer-range restoration target {plan.label} changed "
                "after preparation"
            )
        for write in plan.writes:
            observed_count = int(fresh_by_name[write.peer_name].Count)
            if observed_count != write.baseline.expanded_row_count:
                raise RuntimeError(
                    f"BGP peer {write.peer_name} Count changed from "
                    f"{write.baseline.expanded_row_count} to {observed_count}"
                )
        return fresh_by_name

    def _start_restored_bgp_peer_ranges(
        self, plans: t.Sequence[_BgpPeerRangeRestoration]
    ) -> None:
        failures = []
        successful_targets = []
        for plan in plans:
            try:
                peers = self._fresh_bgp_restore_peers(plan)
            except Exception as error:
                self.logger.exception(
                    f"Failed to restore BGP peer range {plan.label}"
                )
                failures.append(f"{plan.label}: {type(error).__name__}: {error}")
                continue
            target_failed = False
            for write in plan.writes:
                try:
                    peers[write.peer_name].Start(
                        SessionIndices=(
                            f"{plan.session_start_idx}-{plan.session_end_idx}"
                        )
                    )
                except Exception as error:
                    target_failed = True
                    self.logger.exception(
                        f"Failed to restore BGP peer range {plan.label}"
                    )
                    failures.append(
                        f"{plan.label}/{write.peer_name}: "
                        f"{type(error).__name__}: {error}"
                    )
            if not target_failed:
                successful_targets.append(plan.label)
        if failures:
            raise RuntimeError(
                "BGP peer-range restoration failed after attempting every target: "
                f"succeeded={successful_targets!r}; failed=" + "; ".join(failures)
            )

    @external_api
    def stop_bgp_keepalive(
        self,
        regex: str,
        session_index: t.Optional[int] = None,
        ignore_case: bool = False,
    ) -> None:
        """Stop sending KeepAlive on the matched IXIA BGP peer session(s).

        Unlike ``start_bgp_peers`` (which Stops/Starts the whole BGP FSM), this
        only suppresses KeepAlive on the given session so the peer goes silent
        while the TCP session and emulated router stay materialized. The DUT then
        hits its hold-timer expiry on that neighbor and originates a
        Hold-Timer-Expired NOTIFICATION, tearing the one session down -- the
        trigger for the 2.9.3 "NOTIFICATION to one peer -> group isolation" test.

        Args:
            regex: Regex matched against the BGP peer .Name. When
                ``session_index`` is given the regex must match exactly ONE peer
                object -- call once per AFI (the 2.9.3 playbook passes a per-AFI
                eBGP peer regex for v4, then again for v6).
            session_index: 1-based session to silence. ``None`` -> every session
                of the matched peer(s) (``1-Count``). Pass a single index to
                isolate ONE eBGP session.
            ignore_case: Case-insensitive name match.
        """
        bgp_peers = self.find_bgp_peers(regex, ignore_case)
        if not bgp_peers:
            raise ValueError(
                f"stop_bgp_keepalive: regex {regex!r} matched 0 BGP peer objects"
            )
        if session_index is not None and len(bgp_peers) != 1:
            raise ValueError(
                f"stop_bgp_keepalive: single session_index={session_index} requested "
                f"but regex {regex!r} matched {len(bgp_peers)} peer object(s) "
                f"({[p.Name for p in bgp_peers]}); pass a regex matching exactly one "
                f"peer object per AFI, or session_index=None for all."
            )
        for bgp_peer in bgp_peers:
            session_indices = (
                str(session_index)
                if session_index is not None
                else f"1-{bgp_peer.Count}"
            )
            bgp_peer.StopKeepAlive(SessionIndices=session_indices)
            self.logger.info(
                f"Stopped BGP KeepAlive on sessions {session_indices} of "
                f"{bgp_peer.Name}"
            )

    @external_api
    def resume_bgp_keepalive(
        self,
        regex: str,
        session_index: t.Optional[int] = None,
        ignore_case: bool = False,
    ) -> None:
        """Resume sending KeepAlive on the matched IXIA BGP peer session(s).

        The recovery counterpart to ``stop_bgp_keepalive``: the peer starts
        sending KeepAlive again so the DUT re-establishes the session and the
        update group re-syncs (2.9.3 recovery). Same ``regex`` / ``session_index``
        grammar as ``stop_bgp_keepalive`` (a per-AFI regex matching exactly one
        peer object when ``session_index`` is given).
        """
        bgp_peers = self.find_bgp_peers(regex, ignore_case)
        if not bgp_peers:
            raise ValueError(
                f"resume_bgp_keepalive: regex {regex!r} matched 0 BGP peer objects"
            )
        if session_index is not None and len(bgp_peers) != 1:
            raise ValueError(
                f"resume_bgp_keepalive: single session_index={session_index} requested "
                f"but regex {regex!r} matched {len(bgp_peers)} peer object(s) "
                f"({[p.Name for p in bgp_peers]}); pass a regex matching exactly one "
                f"peer object per AFI, or session_index=None for all."
            )
        for bgp_peer in bgp_peers:
            session_indices = (
                str(session_index)
                if session_index is not None
                else f"1-{bgp_peer.Count}"
            )
            bgp_peer.ResumeKeepAlive(SessionIndices=session_indices)
            self.logger.info(
                f"Resumed BGP KeepAlive on sessions {session_indices} of "
                f"{bgp_peer.Name}"
            )

    @staticmethod
    def _enabled_readback_matches(value: t.Any, enable: bool) -> bool:
        if isinstance(value, str):
            canonical = value.strip().lower()
            return (
                canonical in {"true", "enabled"}
                if enable
                else canonical in {"false", "disabled"}
            )
        if isinstance(value, bool):
            return value == enable
        try:
            integer_value = operator.index(value)
        except TypeError:
            return False
        return integer_value in {0, 1} and bool(integer_value) == enable

    def _verify_device_group_enabled_readback(
        self, device_groups: t.Sequence[t.Any], enable: bool
    ) -> None:
        mismatches = []
        missing_readbacks = []
        for device_group in device_groups:
            values = tuple(device_group.Enabled.Values)
            if not values:
                missing_readbacks.append(str(device_group.Name))
            elif any(
                not self._enabled_readback_matches(value, enable) for value in values
            ):
                mismatches.append(
                    f"{device_group.Name}={list(values)!r} (expected={enable!r})"
                )
        failures = []
        if missing_readbacks:
            failures.append(
                "Enabled readback missing for " + ", ".join(missing_readbacks)
            )
        if mismatches:
            failures.append("Enabled readback mismatch for " + ", ".join(mismatches))
        if failures:
            raise RuntimeError("toggle_device_groups: " + "; ".join(failures))

    @external_api
    def toggle_device_groups(
        self,
        enable: bool,
        device_group_name_regex: str,
        all_bgp_peers: bool = False,
        exception_device_groups: t.Optional[t.List[str]] = None,
        sleep_time_before_applying_change: int = 30,
        require_match: bool = False,
        verify_readback: bool = False,
        expected_match_count: t.Optional[int] = None,
    ) -> None:
        if expected_match_count is not None and (
            isinstance(expected_match_count, bool)
            or not isinstance(expected_match_count, int)
            or expected_match_count < 0
        ):
            raise ValueError("expected_match_count must be a non-negative integer")
        if exception_device_groups and not all_bgp_peers:
            raise ValueError("exception_device_groups requires all_bgp_peers=True")
        device_groups = list(self.find_device_groups(device_group_name_regex))
        selected_device_groups = [
            device_group
            for device_group in device_groups
            if not (
                all_bgp_peers
                and exception_device_groups
                and any(
                    exception in device_group.Name
                    for exception in exception_device_groups
                )
            )
        ]
        if require_match and not selected_device_groups:
            raise ValueError(
                "toggle_device_groups: regex "
                f"{device_group_name_regex!r} selected no device groups"
            )
        if (
            expected_match_count is not None
            and len(selected_device_groups) != expected_match_count
        ):
            raise ValueError(
                f"toggle_device_groups: regex {device_group_name_regex!r} matched "
                f"{len(selected_device_groups)} device groups after exclusions; "
                f"expected {expected_match_count}: "
                f"{[group.Name for group in selected_device_groups]}"
            )
        snapshots = _stage_device_group_toggle(
            selected_device_groups, enable, self.logger
        )
        self.logger.info(
            f"Waiting for {sleep_time_before_applying_change}s before applying change"
        )
        time.sleep(sleep_time_before_applying_change)
        _apply_and_verify_device_group_toggle(
            snapshots,
            selected_device_groups,
            enable,
            self.apply_changes,
        )
        if verify_readback:
            # Post-apply verification preserves the observed IXIA state for triage.
            self._verify_device_group_enabled_readback(selected_device_groups, enable)
        device_group_name = [
            device_group.Name for device_group in selected_device_groups
        ]
        self.logger.info(
            f"Successfully {'enabled' if enable else 'disabled'} device group {device_group_name}"
        )

    @external_api
    def start_device_groups(
        self,
        device_group_name_regex: str,
        require_match: bool = True,
        settle_time_after_start: int = 10,
    ) -> None:
        """Start the matched device groups and resolve their next-hops.

        ``toggle_device_groups(enable=True)`` only writes the ``Enabled``
        multivalue and applies it; the emulated session stays down until it is
        started. The ARP/NS pass is not optional either -- a freshly started
        device group does not answer the DUT's neighbor solicitation until it
        has sent its own, so without it the DUT cannot resolve the next-hops
        these routes point at and the routes never program.

        Scoped to the matched groups so an already-converged device group on
        another port is left alone, unlike a global ``StartAllProtocols``.

        Args:
            device_group_name_regex: Regex matched against device group names.
            require_match: Raise when the regex selects nothing.
            settle_time_after_start: Seconds to wait between the start and the
                ARP/NS pass, so the protocol stack is up before it is asked to
                transmit.
        """
        device_groups = self.find_device_groups(device_group_name_regex)
        if require_match and not device_groups:
            raise ValueError(
                "start_device_groups: regex "
                f"{device_group_name_regex!r} selected no device groups"
            )
        for device_group in device_groups:
            for network_group in device_group.NetworkGroup.find():
                network_group.Start()
            device_group.Start()
        self.logger.info(
            "Successfully started device group "
            f"{[device_group.Name for device_group in device_groups]}"
        )
        time.sleep(settle_time_after_start)
        for device_group in device_groups:
            self._send_arp_ns_on_device_group(device_group)

    @external_api
    def rename_device_groups(
        self,
        device_group_name_regex: str,
        old_tag_name: str,
        new_tag_name: str,
    ) -> None:
        """Rename device groups by replacing a tag name substring in their names.

        This API finds device groups matching the regex and replaces occurrences
        of old_tag_name with new_tag_name in their names. This is useful for
        dynamically updating device group tags during test execution.

        Args:
            device_group_name_regex: Regex pattern to match device group names.
            old_tag_name: The tag name substring to replace.
            new_tag_name: The new tag name to use as replacement.
        """
        device_groups = self.find_device_groups(device_group_name_regex)
        for device_group in device_groups:
            old_name = device_group.Name
            new_name = old_name.replace(old_tag_name, new_tag_name)
            device_group.Name = new_name
            self.logger.info(f"Renamed device group '{old_name}' -> '{new_name}'")
        # Update the tag_name_to_device_group_name_list mapping
        if old_tag_name in self.tag_name_to_device_group_name_list:
            old_device_group_names = self.tag_name_to_device_group_name_list.pop(
                old_tag_name
            )
            self.tag_name_to_device_group_name_list[new_tag_name] = [
                name.replace(old_tag_name, new_tag_name)
                for name in old_device_group_names
            ]
        self.apply_changes()

    @external_api
    def toggle_session_flapping(
        self,
        is_flap: bool,
        is_active: bool,
        bgp_peer_group_name_regex: str,
    ) -> None:
        self.logger.info(
            f"Attemping to set enable to flap to {is_flap} for {bgp_peer_group_name_regex} regexes"
        )
        bgp_peers = self.find_bgp_peers(bgp_peer_group_name_regex)
        for bgp_peer in bgp_peers:
            bgp_peer.Flap.Single(value=is_flap)
            self.logger.info(f"Setting Flap feature of {bgp_peer.Name} to {is_flap}")
        self.apply_changes()

    @external_api
    def toggle_prefix_flapping(
        self,
        is_flap: bool,
        network_group_name_regex: str,
        uptime_in_sec=None,
        downtime_in_sec=None,
    ) -> None:
        self.logger.info(
            f"Attemping to set enable to flap to {is_flap} for {network_group_name_regex} Network group regexes"
        )
        network_groups = self.find_network_groups(network_group_name_regex)
        prefix_pools = []
        for network_group in network_groups:
            prefix_pools.extend(network_group.Ipv6PrefixPools.find())
            prefix_pools.extend(network_group.Ipv4PrefixPools.find())
        self.logger.info(f"Prefix pools: {[pool.Name for pool in prefix_pools]}")
        for prefix_pool in prefix_pools:
            bgp_ip_route_property: "BgpIPRouteProperty" = (
                (prefix_pool.BgpIPRouteProperty.find())
                if _is_ipv4_prefix_pool(prefix_pool)
                else prefix_pool.BgpV6IPRouteProperty.find()
            )[0]
            bgp_ip_route_property.EnableFlapping.Single(value=is_flap)
            if is_flap:
                # if not uptime_in_sec or not downtime_in_sec:
                #     raise
                bgp_ip_route_property.Uptime.Single(value=uptime_in_sec)
                bgp_ip_route_property.Downtime.Single(value=downtime_in_sec)

            self.logger.info(
                f"Updated Flap setting to {'enabled' if is_flap else 'disabled'} for {prefix_pool.Name}"
            )
        self.apply_changes()

    @external_api
    def configure_traffic_item_src_mac_entry_count(
        self,
        src_mac_entry_count: int,
        traffic_item_name: str = "",
        traffic_item_regex: str = "",
    ) -> None:
        self.logger.info(
            f"Attempting to modify src_mac_entry_count to {src_mac_entry_count} "
            f"(name={traffic_item_name!r}, regex={traffic_item_regex!r})"
        )
        self.stop_traffic()
        if traffic_item_regex:
            traffic_item_obj = self.ixnetwork.Traffic.TrafficItem.find(
                Name=traffic_item_regex
            )
        else:
            traffic_item_obj = self.ixnetwork.Traffic.TrafficItem.find(
                Name=traffic_item_name
            )
        query = ixia_types.Query(
            regex="^ethernet$",
            query_type=ixia_types.QueryType.STACK_TYPE_ID,
        )
        fields = [
            ixia_types.Field(
                query=ixia_types.Query(regex="Source MAC Address"),
                attrs=[
                    ixia_types.Attr(
                        name="CountValue",
                        value=ixia_types.AttrValue(integer=src_mac_entry_count),
                    )
                ],
            ),
        ]
        packet_headers = [ixia_types.PacketHeader(query=query, fields=fields)]
        for packet_header in packet_headers:
            stack = self.find_or_create_stack(
                traffic_item_obj,
                query=packet_header.query,
                append_to_query=packet_header.append_to_query,
            )
            for header_field in none_throws(packet_header.fields):
                field_obj = stack.Field.find(
                    **{
                        ixia_types.QUERY_TYPE_MAP[
                            header_field.query.query_type
                        ]: header_field.query.regex
                    }
                )
                if not field_obj:
                    continue
                for attr in header_field.attrs:
                    if hasattr(field_obj, attr.name):
                        attr_value = attr.value.value
                        if attr.value.type in [
                            ixia_types.AttrValue.Type.integer_list,
                            ixia_types.AttrValue.Type.str_list,
                        ]:
                            attr_value = list(attr_value)  # pyre-ignore
                        setattr(field_obj, attr.name, attr_value)
            self.logger.info(
                f"Successfully created or modified packet header {packet_header.query.regex}"
            )
        traffic_item_obj.Enabled = True
        self.regenerate_traffic_items()
        self.start_traffic()

    def _vport_href_to_device_group_mac(self) -> t.Dict[str, str]:
        """Map each vport href to the Ethernet MAC of its first device group."""
        vport_macs: t.Dict[str, str] = {}
        for topology in self.ixnetwork.Topology.find():
            mac = None
            for device_group in topology.DeviceGroup.find():
                ethernet = device_group.Ethernet.find()
                values = list(ethernet.Mac.Values) if ethernet else []
                if values:
                    mac = values[0]
                    break
            vports = list(topology.Vports or [])
            if mac is None or len(vports) != 1:
                # One MAC can't be attributed to several ports; leave them out
                # so their RAW items are skipped rather than mislabelled.
                continue
            vport_macs[vports[0]] = mac
        return vport_macs

    @external_api
    def sync_raw_traffic_source_macs(
        self,
        traffic_item_regex: str = ".*",
        sync_destination_macs: bool = False,
    ) -> t.Dict[str, str]:
        """Rewrite RAW traffic MACs from the live endpoint device groups.

        RAW packet headers are built before IXIA assigns device-group MACs, so
        they carry a placeholder source MAC. A DUT that validates source MACs
        on L3 VLAN interfaces drops those frames at ingress. IXIA assigns
        device-group MACs per session in no stable order, so the MAC has to be
        read from the live session rather than hardcoded in the config.

        Args:
            traffic_item_regex: Only RAW traffic items whose name matches are
                rewritten.
            sync_destination_macs: Also rewrite the destination MAC to the rx
                port's device-group MAC. This is for peer-switched traffic;
                routed traffic should retain the DUT MAC.

        Returns:
            Map of rewritten traffic item name to the source MAC it now uses.
        """
        vport_macs = self._vport_href_to_device_group_mac()
        pattern = re.compile(traffic_item_regex)
        synced: t.Dict[str, str] = {}
        for traffic_item in self.ixnetwork.Traffic.TrafficItem.find():
            if traffic_item.TrafficType != "raw" or not pattern.search(
                traffic_item.Name
            ):
                continue
            tx_vports = {
                source.rsplit("/protocols", 1)[0]
                for endpoint_set in traffic_item.EndpointSet.find()
                for source in endpoint_set.Sources or []
            }
            source_macs = {
                vport_macs[vport] for vport in tx_vports if vport in vport_macs
            }
            if len(source_macs) != 1:
                self.logger.warning(
                    f"[{traffic_item.Name}] Skipping source MAC sync: expected one "
                    f"device-group MAC for tx vports {sorted(tx_vports)}, found "
                    f"{sorted(source_macs)}"
                )
                continue
            source_mac = source_macs.pop()
            destination_mac = None
            if sync_destination_macs:
                rx_vports = {
                    destination.rsplit("/protocols", 1)[0]
                    for endpoint_set in traffic_item.EndpointSet.find()
                    for destination in endpoint_set.Destinations or []
                }
                destination_macs = {
                    vport_macs[vport]
                    for vport in rx_vports
                    if vport in vport_macs
                }
                if len(destination_macs) != 1:
                    self.logger.warning(
                        f"[{traffic_item.Name}] Skipping MAC sync: expected one "
                        f"device-group MAC for rx vports {sorted(rx_vports)}, "
                        f"found {sorted(destination_macs)}"
                    )
                    continue
                destination_mac = destination_macs.pop()
            updated = False
            for config_element in traffic_item.ConfigElement.find():
                stack = config_element.Stack.find(StackTypeId="^ethernet$")
                source_field = (
                    stack.Field.find(DisplayName="^Source MAC Address$")
                    if stack
                    else None
                )
                destination_field = (
                    stack.Field.find(DisplayName="^Destination MAC Address$")
                    if stack and sync_destination_macs
                    else None
                )
                if not source_field or (
                    sync_destination_macs and not destination_field
                ):
                    self.logger.warning(
                        f"[{traffic_item.Name}] Config element has no Ethernet "
                        "MAC fields required for sync; leaving it unchanged"
                    )
                    continue
                source_field.update(
                    ValueType="singleValue", SingleValue=source_mac
                )
                if destination_field and destination_mac:
                    destination_field.update(
                        ValueType="singleValue", SingleValue=destination_mac
                    )
                updated = True
            if not updated:
                continue
            synced[traffic_item.Name] = source_mac
            self.logger.info(
                f"[{traffic_item.Name}] Source MAC set to {source_mac}"
                + (
                    f", destination MAC set to {destination_mac}"
                    if destination_mac
                    else ""
                )
            )
        if synced:
            traffic_running = self.is_traffic_running()
            self.regenerate_traffic_items()
            if not traffic_running:
                self.apply_traffic()
        return synced

    @external_api
    def configure_bgp_peers_flap(
        self,
        regex: str,
        enable: t.Optional[bool] = None,
        uptime_in_sec: t.Optional[int] = None,
        downtime_in_sec: t.Optional[int] = None,
    ) -> None:
        """API to configure Bgp peer flap settings.

        Note: When enabling flap with new uptime/downtime values, the timing
        values must be set BEFORE enabling the flap for them to take effect
        immediately. The per-peer worker below sets uptime/downtime first,
        then enables flap.

        Per-peer property PATCHes are issued concurrently via
        ThreadPoolExecutor (mirroring `_apply_as_positions_concurrently`).
        Failed peers are retried sequentially. At BAG013/plane-aware scale
        (N peer containers, 3 properties each) this turns an O(N) serial wall
        clock into ~O(N/max_workers).

        Pain #1 Lever E — skip-if-already-converged: each per-property
        PATCH is gated on a `.Values[0]` read first; if the chassis already
        holds the desired value (with type-coerce-safe comparison), the
        PATCH is skipped. Saves wall-clock on repeated stage invocations
        where the same flap settings are re-applied (common on plane-aware
        oscillation stages). A per-call summary line at end-of-call reports
        `skipped/total` so the optimization is observable in worker logs
        without needing Scuba instrumentation.
        """
        from concurrent.futures import as_completed, ThreadPoolExecutor

        bgp_peers = self.find_bgp_peers(regex)
        if not bgp_peers:
            self.logger.info(
                f"configure_bgp_peers_flap: no BGP peer containers matched regex "
                f"{regex!r}; nothing to do"
            )
            return

        # Thread-safe write/skip counters — accessed from worker threads.
        skipped_writes = 0
        total_writes = 0
        counter_lock = threading.Lock()

        def _set_peer_flap_props(bgp_peer: t.Any) -> None:
            nonlocal skipped_writes, total_writes
            local_skipped = 0
            local_total = 0
            try:
                # Set uptime/downtime BEFORE enabling flap so new values take
                # effect immediately when flapping starts.
                if uptime_in_sec is not None:
                    local_total += 1
                    if not _set_multivalue_if_changed(
                        bgp_peer.UptimeInSec, uptime_in_sec
                    ):
                        local_skipped += 1
                if downtime_in_sec is not None:
                    local_total += 1
                    if not _set_multivalue_if_changed(
                        bgp_peer.DowntimeInSec, downtime_in_sec
                    ):
                        local_skipped += 1
                if enable is not None:
                    local_total += 1
                    if not _set_multivalue_if_changed(bgp_peer.Flap, enable):
                        local_skipped += 1
            finally:
                # Merge counters in `finally` so partial-progress writes are
                # accounted even when a worker raises mid-property. Without
                # this, a worker that wrote 2 of 3 properties then raised
                # would lose those writes from the counter; the sequential
                # retry would then see them already-converged and erroneously
                # count them as "skipped — already converged", inflating the
                # skip metric in the summary log.
                if local_total:
                    with counter_lock:
                        total_writes += local_total
                        skipped_writes += local_skipped

        max_workers = 10
        self.logger.info(
            f"configure_bgp_peers_flap: applying to {len(bgp_peers)} peer "
            f"containers concurrently (max_workers={max_workers}, "
            f"uptime={uptime_in_sec}, downtime={downtime_in_sec}, enable={enable})"
        )

        # Errors carry the peer OBJECT (not just its Name) — IxNetwork allows
        # two distinct BgpIpv4/v6Peer containers under different DGs to share
        # a Name, so a name-keyed retry could collapse them.
        errors: t.List[t.Tuple[t.Any, str]] = []
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {
                executor.submit(_set_peer_flap_props, peer): peer for peer in bgp_peers
            }
            for future in as_completed(futures):
                peer = futures[future]
                try:
                    future.result()
                except Exception as e:
                    errors.append((peer, str(e)))

        if errors:
            self.logger.warning(
                f"configure_bgp_peers_flap: {len(errors)} peer(s) failed during "
                f"concurrent application, retrying sequentially..."
            )
            for peer, err in errors[:5]:
                self.logger.warning(f"  {peer.Name}: {err}")
            retry_failures: t.List[t.Tuple[str, str]] = []
            for peer, _ in errors:
                try:
                    _set_peer_flap_props(peer)
                except Exception as e:
                    retry_failures.append((peer.Name, str(e)))
                    self.logger.warning(f"  {peer.Name} still failed after retry: {e}")
            if retry_failures:
                raise RuntimeError(
                    f"configure_bgp_peers_flap: {len(retry_failures)} peer(s) "
                    f"failed even after sequential retry: {retry_failures[:5]}"
                )

        self.apply_changes()
        self.logger.info(
            "BGP peer flap configuration changes applied successfully "
            f"({skipped_writes}/{total_writes} writes skipped — already converged)"
        )

    @external_api
    def activate_deactivate_bgp_prefix(
        self,
        network_group_name_regex: str,
        active: bool,
    ) -> None:
        """API to activate/deactivate BGP prefix settings.

        This sets the Active flag on BGP IP Route Properties within network groups
        matching the regex pattern. Setting Active=True advertises routes (BGP UPDATE),
        setting Active=False withdraws routes (BGP WITHDRAW).

        Args:
            network_group_name_regex: Regex pattern to match network group names
            active: True to activate (advertise), False to deactivate (withdraw)
        """
        # Use get_prefix_pools_by_regexes (same as configure_random_mask_prefixes)
        prefix_pools = self.get_prefix_pools_by_regexes(
            network_group_regex=network_group_name_regex
        )
        self.logger.info(
            f"Found {len(prefix_pools)} prefix pools matching '{network_group_name_regex}'"
        )

        for prefix_pool in prefix_pools:
            self.logger.info(f"Processing prefix pool: {prefix_pool.Name}")

            # Try IPv6 route property first, then IPv4
            bgp_route_props = None
            if hasattr(prefix_pool, "BgpV6IPRouteProperty"):
                bgp_route_props = prefix_pool.BgpV6IPRouteProperty.find()
            if not bgp_route_props and hasattr(prefix_pool, "BgpIPRouteProperty"):
                bgp_route_props = prefix_pool.BgpIPRouteProperty.find()

            if bgp_route_props:
                # Iterate over ALL BGP route properties
                for prop in bgp_route_props:
                    prop.Active.Single(value=active)
                    self.logger.info(
                        f"Updated Active={active} for {prop.Name} in {prefix_pool.Name}"
                    )
            else:
                self.logger.warning(
                    f"No BGP route property found for prefix pool: {prefix_pool.Name}"
                )

        self.apply_changes()
        self.logger.info(
            f"Successfully applied Active={active} changes for pattern '{network_group_name_regex}'"
        )

    def configure_prefix_length(
        self,
        bgp_prefix_config: ixia_types.BgpPrefixConfig,
        ip_prefix_pool_obj: t.Union["Ipv4PrefixPools", "Ipv6PrefixPools"],
    ) -> None:
        """
        For bgp_prefixes being advertised from ixia, this function determines
        whether all the prefixes are supposed to have a single / same values
        for their prefix lengths, or different prefix length
        values are expected for different bgp_prefixes. If multiple prefix
        lengths are expected, ixia used custom distribution function to
        determine that values and their respective weights.

        Refer https://pxl.cl/1VLDW to visualize how distributed function
        works.
        """
        # Use bgp_prefix_config.prefix_length when only a single value prefix is required.
        # Matching on prefix_length = 0 to support default route prefix
        if bgp_prefix_config.prefix_length or bgp_prefix_config.prefix_length == 0:
            ip_prefix_pool_obj.PrefixLength.Single(bgp_prefix_config.prefix_length)
        # When multiple value custom distribution is required use
        # bgp_prefix_config.distributed_prefix_length_config.prefix_length
        # Refer struct definitions in ixia_config_thrift.thrift for more details.
        elif (
            # pyre-ignore[16]: `Optional` has no attribute `prefix_length_value_weight_map`
            bgp_prefix_config.distributed_prefix_length_config.prefix_length_value_weight_map
        ):
            values_list = []
            # pyrefly: ignore [not-iterable]
            for val in bgp_prefix_config.distributed_prefix_length_config.prefix_length_value_weight_map:
                values_list.append(
                    (
                        val,
                        # pyrefly: ignore [bad-index]
                        bgp_prefix_config.distributed_prefix_length_config.prefix_length_value_weight_map[
                            val
                        ],
                    )
                )
            ip_prefix_pool_obj.PrefixLength.Distributed(
                algorithm=ixia_types.PREFIX_LENGTH_DISTRIBUTED_ALGORITHM_MAP[
                    # pyre-ignore[16]: `Optional` has no attribute `algorithm`.
                    bgp_prefix_config.distributed_prefix_length_config.algorithm
                ],
                mode=ixia_types.PREFIX_LENGTH_DISTRIBUTED_MODE_MAP[
                    # pyre-ignore[16]: `Optional` has no attribute `mode`.
                    bgp_prefix_config.distributed_prefix_length_config.mode
                ],
                values=values_list,
            )
        else:
            self.logger.critical(
                "No prefix length detail provided. Either provide prefix length or provide prefix_length_values along with alogrithm and mode for custom distribution"
            )

    @external_api
    def configure_advertised_prefixes(
        self,
        starting_ip: t.Optional[str] = None,
        prefix_length: t.Optional[int] = None,
        increment_ip: t.Optional[str] = None,
        network_group_regex: t.Optional[str] = None,
        prefix_pool_regex: t.Optional[str] = None,
    ) -> None:
        assert starting_ip or prefix_length or increment_ip, (
            "At least one of 'starting_ip', 'prefix_length' or 'increment_ip' is required"
        )
        prefix_pools = self.get_prefix_pools_by_regexes(
            network_group_regex, prefix_pool_regex
        )
        for prefix_pool in prefix_pools:
            if starting_ip or increment_ip:
                network_address = prefix_pool.NetworkAddress
                network_address.Pattern
                prefix_pool.NetworkAddress.Increment(
                    start_value=starting_ip
                    or network_address._properties["counter"]["start"],
                    step_value=increment_ip
                    or network_address._properties["counter"]["step"],
                )
                if starting_ip:
                    self.logger.debug(
                        f"Updated starting prefix for prefix pool {prefix_pool.Name} to {starting_ip}"
                    )
                if increment_ip:
                    self.logger.debug(
                        f"Updated increment ip prefix for prefix pool {prefix_pool.Name} to {increment_ip}"
                    )
            if prefix_length:
                prefix_pool.PrefixLength.Single(prefix_length)
                self.logger.debug(
                    f"Updated prefix length for prefix pool {prefix_pool.Name} to {prefix_length}"
                )
        self.apply_changes()

    @external_api
    def configure_random_mask_prefixes(
        self,
        fixed_value: str,
        mask_value: str,
        seed: int = 1,
        prefix_count: int = 1,
        prefix_length: t.Optional[int] = None,
        network_group_regex: t.Optional[str] = None,
        prefix_pool_regex: t.Optional[str] = None,
    ) -> None:
        """Configure prefixes using Random Mask pattern for non-contiguous distribution.

        This method sets the NetworkAddress pattern to RandomMask, which generates
        random prefixes based on fixed value and mask parameters. This is useful
        for simulating non-contiguous prefix distributions in production.

        Args:
            fixed_value: Fixed prefix value (e.g., "6000:0:0:0:0:0:0:0")
            mask_value: Mask determining which parts are randomized
                       (e.g., "0:ffff:ffff:0:0:0:0:0" for /48)
            seed: Random seed for reproducibility (default: 1)
            prefix_count: Number of prefixes to generate (default: 1)
            prefix_length: Prefix length/mask (e.g., 48, 64, 80, 128)
            network_group_regex: Regex to filter network groups
            prefix_pool_regex: Regex to filter prefix pools

        Example IXIA GUI equivalent:
            BGP IP Route Range -> Address -> Pattern: Random Mask
            Fixed: 6000:0:0:0:0:0:0:0
            Mask: 0:ffff:ffff:0:0:0:0:0
            Seed: 1
            Count: 1
        """
        prefix_pools = self.get_prefix_pools_by_regexes(
            network_group_regex, prefix_pool_regex
        )
        for prefix_pool in prefix_pools:
            network_address = prefix_pool.NetworkAddress
            network_address.RandomMask(
                fixed_value=fixed_value,
                mask_value=mask_value,
                seed=seed,
                count=prefix_count,
            )
            self.logger.debug(
                f"Set Random Mask pattern for prefix pool {prefix_pool.Name}: "
                f"fixed={fixed_value}, mask={mask_value}, seed={seed}, count={prefix_count}"
            )
            if prefix_length:
                prefix_pool.PrefixLength.Single(prefix_length)
                self.logger.debug(
                    f"Updated prefix length for prefix pool {prefix_pool.Name} to {prefix_length}"
                )
        self.apply_changes()

    @external_api
    def configure_bgp_prefixes_flap(
        self,
        network_group_regex: t.Optional[str] = None,
        prefix_pool_regex: t.Optional[str] = None,
        enable_flap: t.Optional[bool] = None,
        uptime_in_sec: t.Optional[int] = None,
        downtime_in_sec: t.Optional[int] = None,
    ) -> None:
        """API to configure Bgp prefix flap settings"""
        prefix_pools = self.get_prefix_pools_by_regexes(
            network_group_regex, prefix_pool_regex
        )
        for prefix_pool in prefix_pools:
            bgp_ip_route_property = prefix_pool.BgpIPRouteProperty.find()[0]
            if enable_flap is not None:
                bgp_ip_route_property.EnableFlapping.Single(value=enable_flap)
                self.logger.info(
                    f"Updated Flap setting to {'enabled' if enable_flap else 'disabled'} for {prefix_pool.Name}"
                )
            if uptime_in_sec is not None:
                bgp_ip_route_property.Uptime.Single(value=uptime_in_sec)
                self.logger.info(
                    f"Updated Flap uptime to {uptime_in_sec} seconds for {prefix_pool.Name}"
                )
            if downtime_in_sec is not None:
                bgp_ip_route_property.Downtime.Single(value=downtime_in_sec)
                self.logger.info(
                    f"Updated Flap downtime to {downtime_in_sec} seconds for {prefix_pool.Name}"
                )
        self.apply_changes()

    @external_api
    def bounce_bgp_next_hop_attribute(
        self,
        network_group_regex: t.Optional[str] = None,
        prefix_pool_regex: t.Optional[str] = None,
        enable: t.Optional[bool] = None,
    ) -> None:
        """API to configure Nexthop attribute enable/disable settings"""
        prefix_pools = self.get_prefix_pools_by_regexes(
            network_group_regex, prefix_pool_regex
        )
        for prefix_pool in prefix_pools:
            bgp_ip_route_property: "BgpIPRouteProperty" = (
                (prefix_pool.BgpIPRouteProperty.find())
                if _is_ipv4_prefix_pool(prefix_pool)
                else prefix_pool.BgpV6IPRouteProperty.find()
            )[0]
            if enable is not None:
                bgp_ip_route_property.EnableNextHop.Single(value=enable)
                self.logger.info(
                    f"Updated Enable Nexthop setting to {'enabled' if enable else 'disabled'} for {prefix_pool.Name}"
                )
        self.apply_changes()

    def get_prefix_pools_by_regexes(
        self,
        network_group_regex: t.Optional[str] = None,
        prefix_pool_regex: t.Optional[str] = None,
    ) -> t.List[t.Union["Ipv6PrefixPools", "Ipv4PrefixPools"]]:
        assert network_group_regex or prefix_pool_regex, (
            "At least one of network_group_regex and prefix_pool_regex is required"
        )
        prefix_pools_from_regex = []
        prefix_pools_from_network_groups = []
        if prefix_pool_regex:
            prefix_pools_from_regex = self.get_prefix_pools(prefix_pool_regex)
        if network_group_regex:
            network_groups = self.find_network_groups(network_group_regex)
            for network_group in network_groups:
                prefix_pools_from_network_groups.extend(
                    network_group.Ipv6PrefixPools.find()
                )
                prefix_pools_from_network_groups.extend(
                    network_group.Ipv4PrefixPools.find()
                )
        if network_group_regex and prefix_pool_regex:
            names_from_regex = {pool.Name for pool in prefix_pools_from_regex}
            names_from_network_groups = {
                pool.Name for pool in prefix_pools_from_network_groups
            }
            # Find the intersection of names
            common_names = names_from_regex.intersection(names_from_network_groups)
            prefix_pools = [
                pool
                for pool in prefix_pools_from_regex + prefix_pools_from_network_groups
                if pool.Name in common_names
            ]
        else:
            prefix_pools = prefix_pools_from_regex + prefix_pools_from_network_groups
        seen_names = set()
        unique_prefix_pools = [
            pool
            for pool in prefix_pools
            if pool.Name not in seen_names and not seen_names.add(pool.Name)
        ]
        return unique_prefix_pools

    @external_api
    def configure_bgp_prefixes(
        self,
        network_group_regex: t.Optional[str] = None,
        prefix_pool_regex: t.Optional[str] = None,
        prefix_count: t.Optional[int] = None,
        enable: t.Optional[bool] = None,
        session_start_idx: int = 1,
        session_end_idx: t.Optional[int] = None,
    ) -> None:
        # IXIA SessionIndices are 1-based; a range starting at 0 wedges the
        # IxNetwork session (later 504 on operations/select). A range starting
        # below 1, and an inverted one, are both rejected before the mutation
        # rather than sent. Mirrors start_bgp_peers, which has the detail.
        if session_start_idx < 1:
            raise ValueError(
                "configure_bgp_prefixes: session_start_idx must be >= 1 (IXIA "
                f"SessionIndices are 1-based), got {session_start_idx}"
            )
        if session_end_idx is not None and session_end_idx < session_start_idx:
            raise ValueError(
                "configure_bgp_prefixes: session_end_idx must be >= "
                f"session_start_idx, got [{session_start_idx}:{session_end_idx}]"
            )
        prefix_pools = self.get_prefix_pools_by_regexes(
            network_group_regex, prefix_pool_regex
        )
        for prefix_pool in prefix_pools:
            if enable is not None:
                bgp_ip_route_property: "BgpIPRouteProperty" = (
                    (prefix_pool.BgpIPRouteProperty.find())
                    if _is_ipv4_prefix_pool(prefix_pool)
                    else prefix_pool.BgpV6IPRouteProperty.find()
                )[0]
                # Resolved per pool: assigning back to session_end_idx would
                # pin every later pool to the first pool's Count, silently
                # applying the wrong range across a multi-pool regex match.
                pool_end_idx = (
                    session_end_idx
                    if session_end_idx is not None
                    else bgp_ip_route_property.Count
                )
                if enable:
                    bgp_ip_route_property.Start(
                        SessionIndices=f"{session_start_idx}-{pool_end_idx}"
                    )
                else:
                    bgp_ip_route_property.Stop(
                        SessionIndices=f"{session_start_idx}-{pool_end_idx}"
                    )
            if prefix_count:
                prefix_pool.NumberOfAddresses = prefix_count
                self.logger.debug(
                    f"Updated prefix pool {prefix_pool.Name} prefix count to {prefix_count}"
                )
        self.apply_changes()

    def toggle_device_group(self, device_group, sleep_time_between_toggle_s) -> None:
        """Restart a device group and resolve its neighbors.

        Device-group ``Enabled`` is a staged multivalue. Writing False and
        True before an apply collapses to the final True value, so the old
        implementation never actually stopped the running group. This is
        particularly important after resizing a group: newly-created sessions
        remain down until the resized configuration is applied and the group
        is explicitly restarted.
        """
        device_group.Enabled.Single(False)
        self.apply_changes()
        self.logger.info(
            f"Waiting {sleep_time_between_toggle_s} seconds for {device_group.Name} to disable"
        )
        time.sleep(sleep_time_between_toggle_s)
        device_group.Enabled.Single(True)
        self.apply_changes()
        for network_group in device_group.NetworkGroup.find():
            network_group.Start()
        device_group.Start()
        self.logger.info(
            f"Waiting {sleep_time_between_toggle_s} seconds for {device_group.Name} to enable"
        )
        time.sleep(sleep_time_between_toggle_s)
        self._send_arp_ns_on_device_group(device_group)

    def get_bgp_device_group_name(
        self, all_device_groups: t.List["DeviceGroup"]
    ) -> t.List[str]:
        bgp_device_group_name = []
        for device_group in all_device_groups:
            for ethernet in device_group.Ethernet.find():
                for ipv6 in ethernet.Ipv6.find():
                    bgp_peer = ipv6.BgpIpv6Peer.find()
                    if bgp_peer:
                        # Skip updating the ipv6 stack which has bgp sessions in it
                        bgp_device_group_name.append(device_group.Name)
                for ipv4 in ethernet.Ipv4.find():
                    bgp_peer = ipv4.BgpIpv4Peer.find()
                    if bgp_peer:
                        # Skip updating the ipv6 stack which has bgp sessions in it
                        bgp_device_group_name.append(device_group.Name)
        return bgp_device_group_name

    @external_api
    def configure_ipv6_entries(
        self,
        device_group_regex: t.Optional[str] = None,
        prefix_count: t.Optional[int] = None,
        toggle_all_ipv6_ipv4_only_protocol: bool = False,
        toggle_matching_device_group: bool = False,
        sleep_time_between_toggle_s: int = 30,
    ) -> None:
        """API to configure IPv6 entries"""
        matching_device_groups = []
        if device_group_regex:
            # ignore_case: same trap as configure_ipv4_entries — callers pass
            # DUT interface names but device groups are named with upper-cased
            # port identifiers, so a case-sensitive match silently no-ops.
            device_groups = self.find_device_groups(
                device_group_regex, ignore_case=True
            )
            for device_group in device_groups:
                for ethernet in device_group.Ethernet.find():
                    for ipv6 in ethernet.Ipv6.find():
                        bgp_peer = ipv6.BgpIpv6Peer.find()
                        if bgp_peer:
                            # Skip updating the ipv6 stack which has bgp sessions in it
                            continue
                        if prefix_count:
                            self.logger.info(
                                f"Updating {device_group.Name} device multiplier to {prefix_count}"
                            )
                            device_group.update(Multiplier=prefix_count)
                            matching_device_groups.append(device_group)
            # Commit the resized topology before restarting it. Otherwise the
            # toggle targets the old session population and newly-added IPv6
            # sessions never send NS.
            self.apply_changes()
            if toggle_matching_device_group:
                for device_group in matching_device_groups:
                    self.toggle_device_group(
                        device_group, sleep_time_between_toggle_s
                    )

        if not toggle_all_ipv6_ipv4_only_protocol:
            return
        all_device_groups = self.find_device_groups()
        bgp_device_group_name = self.get_bgp_device_group_name(all_device_groups)
        for device_group in all_device_groups:
            if device_group.Name not in bgp_device_group_name:
                self.toggle_device_group(device_group, sleep_time_between_toggle_s)

        self.apply_changes()

    @external_api
    def configure_ipv4_entries(
        self,
        device_group_regex: str,
        prefix_count: t.Optional[int] = None,
        toggle_all_ipv6_ipv4_only_protocol: bool = False,
        toggle_matching_device_group: bool = True,
        sleep_time_between_toggle_s: int = 30,
    ) -> None:
        """API to configure IPv6 entries"""
        matching_device_groups = []
        # ignore_case: callers pass DUT interface names (e.g. "eth1/31/1")
        # but device groups are named with upper-cased port identifiers
        # ("DEVICE_GROUP_D1_<DUT>:ETH1/31/1") — a case-sensitive match makes
        # the whole call a silent no-op.
        device_groups = self.find_device_groups(device_group_regex, ignore_case=True)
        for device_group in device_groups:
            for ethernet in device_group.Ethernet.find():
                for ipv4 in ethernet.Ipv4.find():
                    bgp_peer = ipv4.BgpIpv4Peer.find()
                    if bgp_peer:
                        # Skip updating the ipv6 stack which has bgp sessions in it
                        continue

                    if prefix_count:
                        self.logger.info(
                            f"Updating {device_group.Name} device multiplier to {prefix_count}"
                        )
                        device_group.update(Multiplier=prefix_count)
                        matching_device_groups.append(device_group)

        # Apply the new population before restarting the group so every newly
        # created IPv4 session participates in ARP resolution.
        self.apply_changes()
        if toggle_matching_device_group:
            for device_group in matching_device_groups:
                self.toggle_device_group(device_group, sleep_time_between_toggle_s)
        if not toggle_all_ipv6_ipv4_only_protocol:
            return
        all_device_groups = self.find_device_groups(
            device_group_regex, ignore_case=True
        )
        bgp_device_group_name = self.get_bgp_device_group_name(all_device_groups)
        for device_group in all_device_groups:
            if device_group.Name not in bgp_device_group_name:
                self.toggle_device_group(device_group, sleep_time_between_toggle_s)

        self.apply_changes()

    def create_bgp_prefixes(
        self,
        port_identifier: str,
        ip_address_family: ixia_types.IpAddressFamily,
        bgp_prefix_configs: t.Sequence[ixia_types.BgpPrefixConfig],
        device_group_obj: "DeviceGroup",
        device_group_index: DeviceGroupIndex,
    ) -> None:
        """Creates the BGP prefixes which would be advertised

        This checks for the presence of any existing NetworkGroup in
        associated with the given port identifier and prefix name. If
        found, it returns the IP instance of the BGP prefix else creates
        a new one. This involves addition of IP prefix pool and BGP IP
        route property. Various user-defined parameters, if present, are
        populated in the network group object.

        Args:
            port_identifier: Device name associated with the ixia port.
                For e.g., "rsw001.p004.f03.snc1" or
                "ixia01.netcastle.snc1.facebook.com_2_5" if ixia back to back
                port connection is used.
            ip_address_family: An object of type IpAddressFamily defining the IP
                version.
            bgp_prefix_configs: A list of type BgpPrefixConfig defining the
                various user-defined parameters to be populated into the topology.
            device_group_obj: A DeviceGroup object to which the Network Group is
                associated with.
            bgp_peer_obj: An object of type either BgpIpv4Peer or BgpIpv6Peer.
            update_network_object: A boolean flag to indicate if the existing
             network object needs to be updated or not.
        """

        for bgp_prefix_config in bgp_prefix_configs:
            """
            If the address type is given in the bgp prefix config, the network group
            and the ip_prefix_pools will be of the type mentioned in the bgp_prefix_config
            else address type will be pulled BGPConfig
            This is mainly doen to support advertising v4 prefixes over v6 peers and to support
            reverse compatibility
            """
            bgp_prefix_port_identifier = (
                f"N{bgp_prefix_config.network_group_index}_{port_identifier}"
            )

            bgp_prefix_family_type = (
                bgp_prefix_config.ip_address_family
                if bgp_prefix_config.ip_address_family
                else ip_address_family
            )
            if bgp_prefix_family_type == ixia_types.IpAddressFamily.IPV4:
                desired_bgp_prefix_name = DESIRED_V4_BGP_PREFIX_NAME.format(
                    port_identifier=bgp_prefix_port_identifier
                )
                prefix_pool_attr = "Ipv4PrefixPools"
            elif bgp_prefix_family_type == ixia_types.IpAddressFamily.IPV6:
                desired_bgp_prefix_name = DESIRED_V6_BGP_PREFIX_NAME.format(
                    port_identifier=bgp_prefix_port_identifier
                )
                prefix_pool_attr = "Ipv6PrefixPools"
            else:
                raise ValueError("Unsupported BGP prefix family type")

            if not (
                network_group_obj := device_group_obj.NetworkGroup.find(
                    Name=desired_bgp_prefix_name
                )
            ):
                network_group_obj = device_group_obj.NetworkGroup.add(
                    Multiplier=bgp_prefix_config.multiplier,
                    Name=desired_bgp_prefix_name,
                )
            network_group_index = NetworkGroupIndex(network_group=network_group_obj)
            device_group_index.network_group_indices[
                bgp_prefix_config.network_group_index
            ] = network_group_index
            self.logger.debug(
                f"Created a new {bgp_prefix_family_type.name} instance of the BGP prefix {desired_bgp_prefix_name}"
            )
            ip_prefix_pool_cls = getattr(network_group_obj, prefix_pool_attr)

            ip_prefix_pool_obj: t.Union["Ipv4PrefixPools", "Ipv6PrefixPools"] = (
                ip_prefix_pool_cls.add(NumberOfAddresses=bgp_prefix_config.count)
            )
            if bgp_prefix_config.prefix_pool_name:
                ip_prefix_pool_obj.Name = bgp_prefix_config.prefix_pool_name
            ip_prefix_pool_obj.NetworkAddress.Increment(
                start_value=bgp_prefix_config.starting_ip,
                step_value=bgp_prefix_config.increment_ip,
            )

            self.configure_prefix_length(bgp_prefix_config, ip_prefix_pool_obj)
            route_prop_obj: "BgpIPRouteProperty" = (
                (ip_prefix_pool_obj.BgpIPRouteProperty.find())
                if ip_address_family == ixia_types.IpAddressFamily.IPV4
                else (ip_prefix_pool_obj.BgpV6IPRouteProperty.find())
            )
            # IxNetwork defaults NextHopIPType to 'ipv4' on newly-added
            # BgpV6IPRouteProperty. An IPv6-Unicast peer (capabilities=[IpV6Unicast])
            # can't emit MP_REACH_NLRI with a v4 next-hop, so it silently skips
            # advertising the route range — peers stay Established with 0 routes
            # sent. Match the ip_address_family here so v6 route ranges get an
            # v6 next-hop (same pattern used by the import-CSV path below).
            route_prop_obj.NextHopIPType.Single(ip_address_family.name.lower())
            if bgp_prefix_config.set_next_hop_type is not None:
                route_prop_obj.NextHopType.Single(
                    ixia_types.SET_NEXT_HOP_TYPE_MAP[
                        bgp_prefix_config.set_next_hop_type
                    ]
                )

            if bgp_prefix_config.prefix_flap_config:
                route_prop_obj.EnableFlapping.Single(value=True)
                route_prop_obj.Uptime.Single(
                    value=bgp_prefix_config.prefix_flap_config.uptime_in_sec
                )
                route_prop_obj.Downtime.Single(
                    value=bgp_prefix_config.prefix_flap_config.downtime_in_sec
                )
            # Add BGP community and related parameters, if present.
            bgp_ip_route_property = self.get_bgp_ip_route_property(
                desired_bgp_prefix_name,
                bgp_prefix_family_type,
                device_group_obj,
                ip_address_family,
            )
            if bgp_prefix_config.bgp_communities:
                # Enable the BGP community for the identified route property object
                self.change_bgp_community_state(
                    bgp_ip_route_property, bgp_community_flag=True
                )

                self.set_bgp_community_parameters(
                    bgp_ip_route_property,
                    bgp_prefix_port_identifier,
                    desired_bgp_prefix_name,
                    bgp_prefix_config.bgp_communities,
                    ip_address_family,
                )
                self.logger.debug(
                    f"[{bgp_prefix_port_identifier}] Successfully created the BGP "
                    f"community for {desired_bgp_prefix_name}"
                )

            # Add extended BGP community parameters, if present.
            if bgp_prefix_config.extended_bgp_communities:
                self.set_bgp_extended_community_parameters(
                    bgp_ip_route_property,
                    bgp_prefix_port_identifier,
                    desired_bgp_prefix_name,
                    bgp_prefix_config.extended_bgp_communities,
                    ip_address_family,
                )
                self.logger.debug(
                    f"[{bgp_prefix_port_identifier}] Successfully configured extended BGP "
                    f"communities for {desired_bgp_prefix_name}"
                )

            # Add AS Path prepend and related parameters, if present.
            if bgp_prefix_config.as_path_prepends:
                self.configure_as_path_prepends(
                    bgp_ip_route_property,
                    bgp_prefix_port_identifier,
                    desired_bgp_prefix_name,
                    bgp_prefix_config.as_path_prepends,
                    ip_address_family,
                )
                self.logger.debug(
                    f"[{bgp_prefix_port_identifier}] Successfully added the AS Path prepend "
                    f"attribute for {desired_bgp_prefix_name}"
                )

            self.logger.debug(
                f"[{bgp_prefix_port_identifier}] Successfully created the BGP prefix "
                f"{desired_bgp_prefix_name}"
            )
        self.logger.info(
            f"[{port_identifier}] Successfully created all the "
            f"{ip_address_family.name.upper()} BGP prefixes"
        )

    def flap_bgp_prefix(
        self,
        port_identifier: str,
        prefix_name: str,
        enable: bool,
        ip_version: ixia_types.IpAddressFamily,
    ) -> None:
        """
        Enables or disables network groups associated with BGP prefixes that are to
        be flapped to either withdraw or re-advertise. If enable is set, we enable
        the network group and advertise the associated prefixes in the network group.

        Args:
            port_identifier: Device name associated with the ixia port. For e.g.,
                "rsw001.p004.f03.snc1" or "ixia01.netcastle.snc1.facebook.com_2_5"
                if ixia back to back port connection is used.
            prefix_name: Name of the prefix pool to act on.
            enable: A boolean value representing whether to advertise or withdraw
                the prefixes associated with a network group with true representing
                advertise.
            ip_version: An enum defining the IP version. For e.g., ipv4 or ipv6.
        """

        prefix_action: str = "Advertising" if enable else "Withdrawing"
        network_group_action: str = "enabling" if enable else "disabling"

        device_group: "DeviceGroup" = self.find_device_group(port_identifier)

        network_group_name = self.get_network_group_name(
            port_identifier, prefix_name, ip_version
        )

        # Find Network Group object from Device Group object
        network_group = self.find_network_group(
            network_group_name,
            device_group,
        )
        # Enable or disable the network group object thereby advertising
        # or withdrawing the routes in the prefix pool associated with it
        network_group.Enabled.Single(value=enable)
        self.logger.info(
            f"{prefix_action} prefixes in {prefix_name} by {network_group_action} "
            f"{network_group_name}"
        )

    def find_network_group(
        self,
        network_group_name: str,
        device_group: "DeviceGroup",
    ) -> "NetworkGroup":
        """Finds the Network Group present for a given Device Group.

        This finds the Network Group associated with the given Device
        Group for a given IP version, port identifier and prefix name.
        """
        network_group: "NetworkGroup" = device_group.NetworkGroup.find(
            Name=network_group_name
        )
        if not network_group:
            raise NetworkGroupNotFoundError(
                "Network group object not found for the network group "
                f"name '{network_group_name}'"
            )
        return network_group

    def modify_network_group_multipliers(
        self,
        device_group: "DeviceGroup",
        network_group_name_to_multiplier_map: t.Dict[str, int],
    ) -> None:
        """Modifies network group multipliers within a device group.

        This method performs the following steps:
        1. Disables the device group
        2. Updates the network group multipliers based on the provided map
        3. Re-enables the device group

        Args:
            device_group: The DeviceGroup object containing the network groups
                to be modified.
            network_group_name_to_multiplier_map: Dictionary mapping network group
                names to their new multiplier values.

        Example:
            >>> device_group = self.find_device_group(port_identifier)
            >>> self.modify_network_group_multipliers(
            ...     device_group=device_group,
            ...     network_group_name_to_multiplier_map={
            ...         "network_group_3": 10,
            ...         "network_group_4": 20,
            ...     }
            ... )
        """
        device_group_name: str = device_group.Name

        # Step 1: Disable the device group
        self.logger.info(f"Disabling device group: {device_group_name}")
        device_group.Enabled.Single(False)
        self.apply_changes()

        # Wait for the device group to be disabled
        time.sleep(5)

        # Step 2: Update multipliers for specified network groups
        self.logger.info(
            f"Updating network group multipliers for device group: {device_group_name}"
        )
        for (
            network_group_name,
            new_multiplier,
        ) in network_group_name_to_multiplier_map.items():
            for network_group in device_group.NetworkGroup.find():
                if network_group.Name == network_group_name:
                    old_multiplier = network_group.Multiplier
                    self.logger.info(
                        f"Updating {network_group_name} multiplier from "
                        f"{old_multiplier} to {new_multiplier}"
                    )
                    network_group.Multiplier = new_multiplier
                    break
            else:
                self.logger.warning(
                    f"Network group '{network_group_name}' not found in "
                    f"device group '{device_group_name}'"
                )

        # Step 3: Re-enable the device group
        self.logger.info(f"Re-enabling device group: {device_group_name}")
        device_group.Enabled.Single(True)
        self.apply_changes()

        self.logger.info(
            f"Successfully updated network group multipliers for "
            f"device group: {device_group_name}"
        )

    def modify_network_group_ecmp_width(
        self,
        network_group_name_regex: str,
        ecmp_width: int,
        network_group_multiplier: t.Optional[int] = None,
    ) -> None:
        """Modify the ECMP width (and optionally the multiplier) of every network
        group whose Name matches ``network_group_name_regex`` across all
        topologies.

        Mirrors ``modify_network_group_multipliers``: for each affected device
        group it disables the device group, edits its matching network groups in
        place, then re-enables it so the routes re-advertise with the new
        width/multiplier.

        ``ecmp_width`` is the per-prefix next-hop count — the ``count`` of the
        top-level Custom increment on both the prefix-pool ``NetworkAddress`` and
        the BGP ``Ipv6NextHop`` multivalues. restpy exposes no in-place count
        edit, so this re-applies the ``Custom`` pattern preserving the existing
        ``start``/``step``/``value`` and only changing the count (see
        ``_set_custom_increment_count``). When ``network_group_multiplier`` is
        given, the network group Multiplier is also reset (groups =
        multiplier / width) — e.g. to grow the member-table footprint for
        member-utilization testing.
        """
        pattern = re.compile(network_group_name_regex)

        # Collect matching network groups per device group so each device group
        # is disabled/re-enabled exactly once.
        dg_to_network_groups: t.Dict["DeviceGroup", t.List["NetworkGroup"]] = {}
        for topology in self.ixnetwork.Topology.find():
            for device_group in topology.DeviceGroup.find():
                matched_ngs = [
                    ng
                    for ng in device_group.NetworkGroup.find()
                    if pattern.search(ng.Name)
                ]
                if matched_ngs:
                    dg_to_network_groups[device_group] = matched_ngs

        if not dg_to_network_groups:
            self.logger.warning(
                "modify_network_group_ecmp_width: no network group matched "
                f"regex '{network_group_name_regex}'"
            )
            return

        for device_group, network_groups in dg_to_network_groups.items():
            # Step 1: Disable the device group.
            self.logger.info(f"Disabling device group: {device_group.Name}")
            device_group.Enabled.Single(False)
            self.apply_changes()
            time.sleep(5)

            # Step 2: Update width (+ optional multiplier) for each network group.
            for network_group in network_groups:
                if network_group_multiplier is not None:
                    self.logger.info(
                        f"Updating {network_group.Name} multiplier from "
                        f"{network_group.Multiplier} to {network_group_multiplier}"
                    )
                    network_group.Multiplier = network_group_multiplier

                for prefix_pool in network_group.Ipv6PrefixPools.find():
                    # Width = `count` of the Custom increment on the prefix-pool
                    # NetworkAddress and on each BGP route NextHop.
                    self._set_custom_increment_count(
                        prefix_pool.NetworkAddress, ecmp_width
                    )
                    for route_prop in prefix_pool.BgpV6IPRouteProperty.find():
                        self._set_custom_increment_count(
                            route_prop.Ipv6NextHop, ecmp_width
                        )
                self.logger.info(f"Set {network_group.Name} ecmp_width to {ecmp_width}")

            # Step 3: Re-enable the device group.
            self.logger.info(f"Re-enabling device group: {device_group.Name}")
            device_group.Enabled.Single(True)
            self.apply_changes()

    def _set_custom_increment_count(self, multivalue, count: int) -> None:
        """Change only the ``count`` of a Custom-pattern multivalue's top-level
        increment, preserving its ``start``/``step``/``value``.

        restpy's ``Custom`` is a setter (``Custom(start_value, step_value,
        increments=[(value, count, [])])``) with no in-place count edit, and the
        current pattern is stored under ``_properties["custom"]`` as
        ``{"start", "step", "increment": [{"value", "count", "increment"}]}``
        (see ixnetwork_restpy/multivalue.py). So read the existing start/step/
        value (forcing a fetch via the ``Pattern`` getter first) and re-apply
        the Custom pattern with the new count. Assumes a single top-level
        increment with no nested children (matches the ECMP-resource configs).
        """
        # ``Pattern`` getter populates ``_properties`` from the server.
        multivalue.Pattern
        custom = multivalue._properties["custom"]
        start_value = custom["start"]
        step_value = custom["step"]
        increment_value = custom["increment"][0]["value"]
        multivalue.Custom(
            start_value=start_value,
            step_value=step_value,
            increments=[(increment_value, count, [])],
        )

    def configure_custom_network_groups(
        self,
        custom_network_groups: t.List["ixia_types.CustomNetworkGroupConfig"],
        device_group_obj: "DeviceGroup",
        device_group_index: DeviceGroupIndex,
    ) -> None:
        """Configures custom network groups with ECMP width and nexthop settings.

        This method creates/updates network groups within a device group with
        custom prefix and nexthop configurations for ECMP testing. If a network
        group does not exist, it will be created with the specified configuration.

        Args:
            custom_network_groups: List of CustomNetworkGroupConfig configurations
                specifying the device group name, network group name, multiplier,
                prefix, nexthop, and ECMP width settings.
            device_group_obj: The DeviceGroup object to configure network groups in.
            device_group_index: DeviceGroupIndex to associate the network
                group with for traffic endpoint lookup.

        Example:
            >>> custom_configs = [
            ...     ixia_types.CustomNetworkGroupConfig(
            ...         device_group_name="test_device_group",
            ...         network_group_name="test_name",
            ...         network_group_multiplier=2048,
            ...         prefix_start_value="6000:ee:0:0:0:0:0:0",
            ...         prefix_length=64,
            ...         nexthop_start_value="2401:db00:e50d:1101:a:0:0:a000",
            ...         nexthop_increments="::1",
            ...         ecmp_width=63,
            ...         network_group_index=0,
            ...     ),
            ... ]
            >>> self.configure_custom_network_groups(custom_configs, device_group, device_group_index)
        """
        device_group_name: str = device_group_obj.Name
        for config in custom_network_groups:
            self.logger.info(
                f"Configuring custom network groups for device group: {device_group_name}"
            )

            network_groups = device_group_obj.NetworkGroup.find(
                Name=config.network_group_name
            )

            if not network_groups:
                # Create new network group if it doesn't exist
                self.logger.info(
                    f"Network group '{config.network_group_name}' not found in "
                    f"device group '{device_group_name}'. Creating new network group."
                )
                network_group = self._create_custom_network_group(
                    device_group_obj, config, device_group_index
                )
            else:
                # Update existing network group(s)
                for network_group in network_groups:
                    self._update_custom_network_group(network_group, config)

            self.logger.info(
                f"Configured network group '{config.network_group_name}' with "
                f"multiplier={config.network_group_multiplier}, "
                f"ecmp_width={config.ecmp_width}"
            )

    def _create_custom_network_group(
        self,
        device_group: "DeviceGroup",
        config: "ixia_types.CustomNetworkGroupConfig",
        device_group_index: DeviceGroupIndex,
    ) -> "NetworkGroup":
        """Creates a new custom network group with prefix pool and BGP route property.

        Args:
            device_group: The DeviceGroup object to create the network group in.
            config: CustomNetworkGroup configuration.
            device_group_index: DeviceGroupIndex to associate the network
                group with for traffic endpoint lookup.

        Returns:
            The created NetworkGroup object.
        """
        # Create network group
        network_group = device_group.NetworkGroup.add(
            Multiplier=config.network_group_multiplier,
            Name=config.network_group_name,
        )

        # Associate network group with device group index for traffic endpoint lookup
        network_group_index = NetworkGroupIndex(network_group=network_group)
        device_group_index.network_group_indices[config.network_group_index] = (
            network_group_index
        )

        # Create IPv6 prefix pool
        ip_prefix_pool = network_group.Ipv6PrefixPools.add(
            NumberOfAddresses=config.number_of_addresses_per_row
        )

        # Configure prefix pool network address with custom ECMP configuration.
        # Use zero step when multiple addresses per row so all devices in the
        # DG multiplier share the same prefix pool.
        prefix_step = getattr(
            config,
            "prefix_address_step",
            "::" if config.number_of_addresses_per_row > 1 else "0:0:1:0:0:0:0:0",
        )
        ip_prefix_pool.NetworkAddress.Custom(
            start_value=config.prefix_start_value,
            step_value=prefix_step,
            increments=[("::", config.ecmp_width, [])],
        )

        # Configure prefix length
        ip_prefix_pool.PrefixLength.Single(config.prefix_length)

        # Reuse the BGP V6 IP Route Property if one is already present.
        #
        # On IxNetwork >= 26.4.4101.8, `Ipv6PrefixPools.add()` under a
        # BGP-enabled device group AUTO-CREATES a bgpV6IPRouteProperty. Calling
        # `.add()` unconditionally then tries to create a second one and the
        # commit is rejected:
        #     400 code 5500  Unable to add .../bgpV6IPRouteProperty:L100
        #         code 10000 Commit operation failed
        # The call passes no payload, so the failure is invariant to every value
        # configured here — which is what made it look like a config problem.
        # Older builds (e.g. 26.0.2601.3) do not auto-create it, so the same
        # code works there; this find-or-create handles both.
        existing_route_props = ip_prefix_pool.BgpV6IPRouteProperty.find()
        bgp_route_prop = (
            existing_route_props[0]
            if existing_route_props
            else ip_prefix_pool.BgpV6IPRouteProperty.add()
        )

        # Configure next hop settings
        bgp_route_prop.NextHopType.Single(config.next_hop_type)
        bgp_route_prop.NextHopIPType.Single(config.next_hop_ip_type)
        bgp_route_prop.NextHopIncrementMode.Single(config.next_hop_increment_mode)

        # Configure IPv6 next hop with custom ECMP configuration
        bgp_route_prop.Ipv6NextHop.Custom(
            start_value=config.nexthop_start_value,
            step_value="0:0:0:0:0:0:0:1",
            increments=[
                (
                    config.nexthop_increments,
                    config.ecmp_width,
                    [],
                )
            ],
        )

        # Configure BGP communities if provided
        if config.community_list:
            bgp_route_prop.EnableCommunity.Single(True)
            bgp_route_prop.NoOfCommunities = len(config.community_list)

            bgp_community_objs = bgp_route_prop.BgpCommunitiesList.find()

            if bgp_community_objs:
                for community_index, community_value in enumerate(
                    config.community_list
                ):
                    if community_index < len(bgp_community_objs):
                        bgp_community_obj = bgp_community_objs[community_index]

                        # Parse community value (e.g., "65001:100")
                        if ":" in community_value:
                            as_number, last_two_octets = community_value.split(":", 1)
                            bgp_community_obj.Type.Single("manual")
                            bgp_community_obj.AsNumber.Single(int(as_number))
                            bgp_community_obj.LastTwoOctets.Single(int(last_two_octets))
                        else:
                            self.logger.warning(
                                f"Invalid community format '{community_value}'. "
                                f"Expected format: 'AS:VALUE'"
                            )

        self.logger.debug(
            f"Created custom network group '{config.network_group_name}' with "
            f"prefix pool and BGP route property"
        )

        return network_group

    def _update_custom_network_group(
        self,
        network_group: "NetworkGroup",
        config: "ixia_types.CustomNetworkGroupConfig",
    ) -> None:
        """Updates an existing network group with custom ECMP configuration.

        Args:
            network_group: The NetworkGroup object to update.
            config: CustomNetworkGroup configuration.
        """
        # Update multiplier
        network_group.Multiplier = config.network_group_multiplier

        # Get IPv6 prefix pools
        ipv6_prefix_pools = network_group.Ipv6PrefixPools.find()

        for prefix_pool in ipv6_prefix_pools:
            # Set the network address custom configuration.
            # Use zero step when multiple addresses per row so all devices
            # in the DG multiplier share the same prefix pool.
            prefix_step = getattr(
                config,
                "prefix_address_step",
                "::" if config.number_of_addresses_per_row > 1 else "0:0:1:0:0:0:0:0",
            )
            prefix_pool.NetworkAddress.Custom(
                start_value=config.prefix_start_value,
                step_value=prefix_step,
                increments=[("::", config.ecmp_width, [])],
            )

            # Get BGP route property (assuming only one RouteObject)
            bgp_route_props = prefix_pool.BgpV6IPRouteProperty.find()
            if bgp_route_props:
                bgp_route_prop = bgp_route_props[0]
                # Set the IPv6 next hop custom configuration
                bgp_route_prop.Ipv6NextHop.Custom(
                    start_value=config.nexthop_start_value,
                    step_value="0:0:0:0:0:0:0:1",
                    increments=[
                        (
                            config.nexthop_increments,
                            config.ecmp_width,
                            [],
                        )
                    ],
                )

    def _find_ip_prefix_pool(
        self,
        network_group: "NetworkGroup",
        network_group_name: str,
        ip_version: ixia_types.IpAddressFamily,
    ) -> t.Union["Ipv4PrefixPools", "Ipv6PrefixPools"]:
        """Finds the IP Prefix Pool present in a given Network Group.

        This finds the IP Prefix Pool associated with a given Network
        Group for a given IP version.

        Args:
            network_group: Given NetworkGroup object.
            network_group_name: String defining the name of the given NetworkGroup
                object.
            ip_version: An enum defining the IP version. For e.g., ipv4 or ipv6.

        Returns:
            ip_prefix_pool: An object either of type Ipv4PrefixPools or
                Ipv6PrefixPools depending on the given IP version.
        """

        ip_prefix_pool: t.Union["Ipv4PrefixPools", "Ipv6PrefixPools"] = (
            network_group.Ipv6PrefixPools.find()
            if ip_version == ixia_types.IpAddressFamily.IPV6
            else network_group.Ipv4PrefixPools.find()
        )

        if not ip_prefix_pool:
            raise IpPrefixPoolsNotFoundError(
                f"{ip_version.name.upper()} Prefix Pool not "
                f"found for the network group name '{network_group_name}'"
            )

        return ip_prefix_pool

    def get_network_group_name(
        self,
        port_identifier: str,
        prefix_name: str,
        ip_version: ixia_types.IpAddressFamily,
    ) -> str:
        network_group_name = (
            DESIRED_BGP_V6_PREFIX_NAME.format(
                port_identifier=port_identifier.upper(), prefix_name=prefix_name
            )
            if ip_version == ixia_types.IpAddressFamily.IPV6
            else DESIRED_BGP_V4_PREFIX_NAME.format(
                port_identifier=port_identifier.upper(), prefix_name=prefix_name
            )
        )
        return network_group_name

    def _find_bgp_route_property(
        self,
        device_group: "DeviceGroup",
        network_group_name: str,
        ip_version: ixia_types.IpAddressFamily,
        bgp_ip_route_property_addr_family: t.Optional[
            ixia_types.IpAddressFamily
        ] = None,
    ) -> t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"]:
        """Finds the BGP IP Route Property for a given device group,
          network_group_name and IP version.

        Helps to find the BGP IP Route Property present under the IP prefix
        pool for a network group attached to a device group for a given IP
        version.

        Args:
            device_group: An object of DeviceGroup type.
            network_group_name: Name of the prefix pool to act on.
            ip_version: An enum defining the IP version of network_group and ip_prefix_pool. For e.g., ipv4 or ipv6.
            bgp_ip_route_property_addr_family: An enum defining the IP version of the bgp_ip_route object for the prefix_pool

        Returns:
            bgp_ip_route_property: An object either of type BgpIPRouteProperty or
                BgpV6IPRouteProperty depending on the given IP version.
        """
        if not bgp_ip_route_property_addr_family:
            bgp_ip_route_property_addr_family = ip_version

        network_group = self.find_network_group(
            network_group_name,
            device_group,
        )

        # Find the IP Prefix Pool in the Network Group.
        ip_prefix_pool: t.Union["Ipv4PrefixPools", "Ipv6PrefixPools"] = (
            self._find_ip_prefix_pool(network_group, network_group_name, ip_version)
        )

        # Find the BGP IP route property in the IP prefix pool.
        bgp_ip_route_property: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"] = (
            ip_prefix_pool.BgpV6IPRouteProperty.find()
            if bgp_ip_route_property_addr_family == ixia_types.IpAddressFamily.IPV6
            else ip_prefix_pool.BgpIPRouteProperty.find()
        )
        if not bgp_ip_route_property:
            raise BgpIPRoutePropertyNotFoundError(
                "BGP IP Route Property not found for network group name "
                f"'{network_group_name}' and {ip_version.name.upper()} "
                f"prefix pool '{ip_prefix_pool}'"
            )

        return bgp_ip_route_property

    def change_bgp_community_state(
        self,
        bgp_ip_route_property: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        bgp_community_flag: bool,
    ) -> None:
        """Changes the BGP community state for a given BGP IP route property object

        For the given bgp route obj, it will enable/disable the BGP community based on
            bool arg given

        Args:
            bgp_ip_route_property: BGP route property obj on which communit will enabled or disabled
            bgp_community_flag: If true, it enables the BGP community in the network
                group, else disables it.
        """

        if bgp_community_flag:
            bgp_ip_route_property.EnableCommunity.Single(True)
        else:
            bgp_ip_route_property.EnableCommunity.Single(False)

    def get_bgp_ip_route_property(
        self,
        prefix_name: str,
        ip_version: ixia_types.IpAddressFamily,
        device_group_obj: "DeviceGroup",
        bgp_ip_route_property_addr_family: t.Optional[
            ixia_types.IpAddressFamily
        ] = None,
    ) -> t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"]:
        """
        Args:
            port_identifier: Device name associated with the ixia port. For e.g.,
                "rsw001.p004.f03.snc1" or "ixia01.netcastle.snc1.facebook.com_2_5"
                if ixia back to back port connection is used.
            prefix_name: Name of the prefix pool to act on.
            ip_version: An enum defining the IP version of the network group and ip prefix pools. For e.g., ipv4 or ipv6.
            bgp_ip_route_property_addr_family: An enum defining the IP version of the bgp_ip_route object for the prefix_pool
        """
        if not bgp_ip_route_property_addr_family:
            bgp_ip_route_property_addr_family = ip_version
        return self._find_bgp_route_property(
            device_group_obj,
            prefix_name,
            ip_version,
            bgp_ip_route_property_addr_family,
        )

    def set_bgp_community_parameters(
        self,
        bgp_ip_route_property: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        port_identifier: str,
        prefix_name: str,
        bgp_communities_config: t.Sequence[ixia_types.BgpCommunity],
        ip_version: ixia_types.IpAddressFamily,
    ) -> None:
        """Sets the BGP community parameters - Type, AS number and last two octets for
            a given network group within a topology.

        Sets the BGP community parameters (type, AS number and last two octets) for the
        given bgp_ip_route_property of network group present in the device group for a topology.

        Args:
            bgp_ip_route_property: bgp_ip_route_property for which the communities need to be set
            port_identifier: Device name associated with the ixia port. For e.g.,
                "rsw001.p004.f03.snc1" or "ixia01.netcastle.snc1.facebook.com_2_5"
                if ixia back to back port connection is used.
            prefix_name: Name of the prefix pool to act on.
            bgp_community_type: Defines the community type (Possible values- manual,
                noexport, noadvertised, noexport_subconfed, llgr_stale, no_llgr)
            as_number: Integer value AS number (eg., '65000' in '65000:100')
            last_two_octets: Integer value last two octets (eg., '100' in '65000:100')
            ip_version: An enum defining the IP version. For e.g., ipv4 or ipv6.
        """
        # Sets the BGP community list count for identified route property object
        bgp_ip_route_property.NoOfCommunities = len(bgp_communities_config)

        bgp_community_objs = bgp_ip_route_property.BgpCommunitiesList.find()

        if not bgp_community_objs:
            raise BgpCommunitiesListNotFoundError(
                "BGP Communities t.List associated with "
                f"{ip_version.name.upper()} not found for "
                f"port identifier '{port_identifier}' and prefix name "
                f"'{prefix_name}'"
            )

        # Updating the community values to the community objects
        for bgp_community, bgp_community_obj in zip(
            bgp_communities_config, bgp_community_objs
        ):
            bgp_community_obj.AsNumber.Single(bgp_community.as_number)
            bgp_community_obj.LastTwoOctets.Single(bgp_community.last_two_octets)
            bgp_community_obj.Type.Single(
                ixia_types.BGP_COMMUNITY_TYPE_MAP[bgp_community.bgp_community_type]
            )

        self.logger.info(
            f"[{port_identifier}] Successfully set the BGP community "
            "parameters - Type, AS number and last two octets associated "
            f"with {ip_version.name.upper()} for the port "
            f"identifier '{port_identifier}' and prefix_name '{prefix_name}' "
            "as requested by the user!"
        )

    def set_bgp_extended_community_parameters(
        self,
        bgp_ip_route_property: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        port_identifier: str,
        prefix_name: str,
        bgp_ext_communities_config: t.Sequence[ixia_types.ExtendedBgpCommunity],
        ip_version: ixia_types.IpAddressFamily,
    ) -> None:
        """Sets the BGP extended community parameters for a given network group within a topology.

        Configures extended BGP communities (e.g. Link Bandwidth) on the
        bgp_ip_route_property of a network group present in the device group for a topology.

        The IXIA BgpExtendedCommunitiesList REST API exposes these Multivalue properties
        per extended community type:
            Link Bandwidth (sub_type=0x04):
                Type            -> "administratoras2octet"
                SubType         -> "linkbandwidth"
                AsNumber2Bytes  -> 2-octet Global Administrator (AS number)
                LinkBandwidth   -> 4-octet Local Administrator (bytes/sec, IEEE 754 float32)

        Args:
            bgp_ip_route_property: bgp_ip_route_property for which the extended
                communities need to be set.
            port_identifier: Device name associated with the ixia port.
            prefix_name: Name of the prefix pool to act on.
            bgp_ext_communities_config: Sequence of ExtendedBgpCommunity structs
                to configure on the route property.
            ip_version: An enum defining the IP version (ipv4 or ipv6).
        """
        bgp_ip_route_property.EnableExtendedCommunity.Single(True)

        # Pre-allocate extended community objects on the IXIA server, then
        # retrieve them with .find() — same pattern as NoOfCommunities for
        # regular communities (line 3619) and attribute profiles (line 6689).
        bgp_ip_route_property.NoOfExternalCommunities = len(bgp_ext_communities_config)
        bgp_ext_community_objs = bgp_ip_route_property.BgpExtendedCommunitiesList.find()

        if not bgp_ext_community_objs:
            raise BgpCommunitiesListNotFoundError(
                f"BGP Extended Communities List associated with "
                f"{ip_version.name.upper()} not found for "
                f"port identifier '{port_identifier}' and prefix name "
                f"'{prefix_name}'"
            )

        for ext_community, bgp_ext_comm_obj in zip(
            bgp_ext_communities_config, bgp_ext_community_objs
        ):
            if ext_community.type == ixia_types.ExtendedBgpCommunityType.LINK_BW:
                bgp_ext_comm_obj.Type.Single("administratoras2octetlinkbw")
                bgp_ext_comm_obj.SubType.Single(
                    _SUBTYPE_MAP.get(
                        ext_community.sub_type, str(ext_community.sub_type)
                    )
                )
                bgp_ext_comm_obj.AsNumber2Bytes.Single(ext_community.global_as_number)
                bgp_ext_comm_obj.LinkBandwidth.Single(ext_community.local_bw_value)

        self.logger.info(
            f"[{port_identifier}] Successfully set BGP extended community "
            f"parameters associated with {ip_version.name.upper()} for the port "
            f"identifier '{port_identifier}' and prefix_name '{prefix_name}'"
        )

    def configure_as_path_prepends(
        self,
        bgp_ip_route_property: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        port_identifier: str,
        prefix_name: str,
        as_path_prepend_configs: t.Sequence[ixia_types.AsPathPrepend],
        ip_version: ixia_types.IpAddressFamily,
    ) -> None:
        """Enables AS Path prepending for bgp_ip_route_property of a given IP prefix pool.

        Args:
            bgp_ip_route_property: bgp_ip_route_property for which AS path prependong needs to be enabled
            port_identifier: Device name associated with the ixia port. For e.g.,
                "rsw001.p004.f03.snc1" or "ixia01.netcastle.snc1.facebook.com_2_5"
                if ixia back to back port connection is used.
            prefix_name: Name of the prefix pool to act on.
            as_numbers: Defines the AS numbers to be added in the AS path list.
                For e.g., [65000, 65000]. If list is empty, AsPathValuesNotFoundError
                is raised.
            ip_version: An enum defining the IP version. For e.g., ipv4 or ipv6.
        """

        # Set the flag as True to enable the AS Path Prepending
        self._configure_as_path_prepend(
            bgp_ip_route_property,
            port_identifier,
            prefix_name,
            ip_version,
            as_path_prepend_flag=True,
            as_path_prepend_configs=as_path_prepend_configs,
        )
        self.logger.info(
            f"[{port_identifier}] Successfully enabled the AS Path prepending "
            f"associated with {ip_version.name.upper()} "
            f"for the port identifier '{port_identifier}' and "
            f"prefix_name '{prefix_name}' as requested by the user!"
        )

    def _configure_as_path_prepend(
        self,
        bgp_ip_route_property: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        port_identifier: str,
        prefix_name: str,
        ip_version: ixia_types.IpAddressFamily,
        as_path_prepend_flag: bool,
        as_path_prepend_configs: t.Optional[
            t.Sequence[ixia_types.AsPathPrepend]
        ] = None,
    ) -> None:
        """Changes the AS Path prepend for a given Network Group within a topology if
            as_path_prepend_flag is set to True and configures the given AS numbers,
            if present. Else, disables AS Path prepending.

        Sets the AS path prepend attribute of the BGP using the length of as_numbers
        and as_numbers itself, if as_path_prepend_flag is True else disbles it for the given bgp_ip_route_property.

        Args:
            bgp_ip_route_property: bgp_ip_route_property for which AS path prependong needs to be changed
            port_identifier: Device name associated with the ixia port. For e.g.,
                "rsw001.p004.f03.snc1" or "ixia01.netcastle.snc1.facebook.com_2_5"
                if ixia back to back port connection is used.
            prefix_name: Name of the prefix pool to act on.
            as_numbers: Defines the AS numbers to be added in the AS path prepend list.
                For e.g., [65000, 65000]. If list is empty, AsPathValuesNotFoundError
                is raised. Only present for enabling AS Path prepending.
            ip_version: An enum defining the IP version. For e.g., ipv4 or ipv6.
            as_path_prepend_flag: A boolean flag if set to True, sets the AS Path prepend
                attribute else disables it.

        Raises:
            AsPathValuesNotFoundError: Raised when AS numbers which need to be added for
                AS Path Prepending are not given.
        """
        if not as_path_prepend_flag:
            # Disable the AS Path segment
            bgp_ip_route_property.EnableAsPathSegments.Single(False)
        else:
            if not as_path_prepend_configs:
                raise AsPathValuesNotFoundError(
                    "AS Prepend Configs are not given, found an empty list! Please "
                    "ensure that atleast one AS number is provided in the "
                    "list of as_path_prepend_configs."
                )
            # Enable the AS Path segment
            bgp_ip_route_property.EnableAsPathSegments.Single(True)
            bgp_ip_route_property.NoOfASPathSegmentsPerRouteRange = len(
                as_path_prepend_configs
            )
            # Find the BGP AS Path Segment t.List in the BGP IP Route Property Group.
            bgp_as_path_segment_list = bgp_ip_route_property.BgpAsPathSegmentList.find()

            if not bgp_as_path_segment_list:
                raise BgpAsPathSegmentListNotFoundError(
                    "BGP AS Path Segment t.List associated with "
                    f"{ip_version.name.upper()} not "
                    f"found for port identifier '{port_identifier}' "
                    f"and prefix name '{prefix_name}'"
                )
            for i, as_path_prepend_config in enumerate(as_path_prepend_configs):
                bgp_as_path_segment = bgp_as_path_segment_list[i]
                as_numbers = as_path_prepend_config.as_numbers
                # Set segment type to AS_SEQUENCE instead of AS_SET
                # AS_SEQUENCE = ordered list (65403 64901)
                # AS_SET = unordered set {65403, 64901}
                bgp_as_path_segment.SegmentType.Single("asseq")
                bgp_as_path_segment.NumberOfAsNumberInSegment = len(as_numbers)
                # Add the AS Numbers in the AS Path prepend list.
                bgp_as_number_list = bgp_as_path_segment.BgpAsNumberList.find()
                for j, value in enumerate(as_numbers):
                    (bgp_as_number_list[j].AsNumber.Single(value))

    def create_bgp_stacks(
        self,
        port_identifier: str,
        bgp_config: ixia_types.BgpConfig,
        device_group_obj: "DeviceGroup",
        ip_address_obj: t.Union["Ipv4", "Ipv6"],
        device_group_index: DeviceGroupIndex,
        custom_network_group_configs: t.Optional[
            t.List["ixia_types.CustomNetworkGroupConfig"]
        ] = None,
    ) -> None:
        self.create_bgp_peer(
            port_identifier,
            bgp_config.ip_address_family,
            bgp_config.bgp_peer_config,
            ip_address_obj,
        )
        # If custom_network_group_configs is provided, use it and ignore bgp_prefix_configs
        if custom_network_group_configs:
            self.configure_custom_network_groups(
                custom_network_group_configs,
                device_group_obj,
                device_group_index=device_group_index,
            )
        elif bgp_config.bgp_prefix_configs:
            self.create_bgp_prefixes(
                port_identifier,
                bgp_config.ip_address_family,
                bgp_config.bgp_prefix_configs,
                device_group_obj,
                device_group_index=device_group_index,
            )
        if bgp_config.import_bgp_routes_params_list:
            self.import_bgp_routes(
                port_identifier,
                bgp_config.ip_address_family,
                bgp_config.import_bgp_routes_params_list,
                device_group_obj,
                device_group_index=device_group_index,
            )

    def is_traffic_running(self) -> bool:
        """API to get the current traffic state

        True is returned if the traffic has been started and is running
        through IXIA. Else, False is returned.

        Returns:
            A boolean to indicate the current traffic state.
        """

        traffic_flow_state: bool = self.ixnetwork.Traffic.IsTrafficRunning
        return traffic_flow_state

    @retryable(num_tries=100, sleep_time=2)
    @require_traffic_item
    def validate_traffic_flow_state(self, running: bool) -> None:
        """API used to validate the traffic flow state in a topology

        This API validates the traffic flow state in the topology
        by getting the current traffic state from the Ixia session
        and checking it against the expected state.
        """
        is_traffic_running = self.is_traffic_running()
        if running:
            assert is_traffic_running, "Traffic is not STARTED"
        else:
            assert not is_traffic_running, " Traffic is not STOPPED"

    @external_api
    @require_traffic_item
    @retryable(num_tries=15, sleep_time=5, debug=True)
    def start_traffic(self, regenerate_traffic_items: bool = False) -> None:
        """Controls starting the traffic items"""
        # If the traffic has already been started
        if self.is_traffic_running():
            self.logger.debug("[GLOBAL] Traffic has already been started and running!")  # noqa
            return
        regenerate_traffic_items and self.regenerate_traffic_items()
        self.apply_traffic()
        # If we call regular StartTraffic() and immediately the script for verifying
        # stats, the stats are not ready yet because the traffic has not completely
        # started yet.
        self.ixnetwork.Traffic.Start()
        self.validate_traffic_flow_state(running=True)
        self._traffic_start_time = time.time()
        self.logger.debug(
            "[GLOBAL] Successfully started all the traffic items in the IXIA setup!"
        )

    @external_api
    def get_traffic_start_time(self) -> float:
        return self._traffic_start_time

    @external_api
    @require_traffic_item
    @retryable(num_tries=3, sleep_time=10, debug=True)
    def stop_traffic(self) -> None:
        """Controls stopping the traffic items with and/or without delays"""
        self.ixnetwork.Traffic.Stop()
        self.validate_traffic_flow_state(running=False)
        self.logger.info(
            "[GLOBAL] Successfully stopped all the traffic items in the IXIA setup!"
        )

    @require_traffic_item
    @retryable(num_tries=5, sleep_time=2, debug=False)
    @external_api
    def clear_traffic_stats(self, wait_for_refresh: bool = True) -> None:
        """
        API used to clear the port and traffic statistics
        Args:
            wait_for_refresh: do not return until there is a confirmation
            that all counters are cleared. It may take about 10 seconds to get
            refreshed counters.
        """

        kwargs = {"Arg1": ["waitForTrafficStatsRefresh"]} if wait_for_refresh else {}
        self.ixnetwork.ClearPortsAndTrafficStats(**kwargs)
        self.logger.info(
            "[GLOBAL] All the port and traffic statistics have been "
            "successfully cleared!"
        )

    @retryable(num_tries=3, sleep_time=2, debug=False)
    @external_api
    def clear_bgp_stats(self) -> None:
        """
        Clear BGP protocol statistics.

        This method clears all BGP protocol statistics, including updates sent/received,
        routes advertised/received, etc. It should be called before starting a BGP test
        to ensure that the statistics collected are only for the current test.
        """
        try:
            # Clear protocol statistics
            self.ixnetwork.ClearProtocolStats()
            self.logger.info(
                "[GLOBAL] All BGP protocol statistics have been successfully cleared!"
            )
        except Exception as e:
            self.logger.error(f"Error clearing BGP statistics: {str(e)}")

    def tear_down(self) -> None:
        """Remove a known, run-owned session; never remove a retained session
        unless only a statistics read retains it."""
        if self._teardown_complete:
            return
        fence = self._lifecycle_fence
        if self.teardown_session:
            try:
                self.seal_lifecycle_for_teardown()
            except IxiaSessionQuarantinedError:
                if self.remove_statistics_retained_session():
                    return
                raise
        with self._sdk_admission_lock(), fence.cleanup() if fence is not None else nullcontext():
            self._tear_down_session()

    def remove_statistics_retained_session(self) -> bool:
        """Remove the run-owned session that only a statistics read retains.

        Statistics reads change no traffic or protocol state, so removing the
        session this run created contains it and frees its IXIA ports. Returns
        whether that session is gone.
        """
        fence = self._lifecycle_fence
        if (
            fence is None
            or not fence.retained_idle_by_statistics()
            or self.session_quarantined_nonblocking()
            or self.is_existing_session
            or not self.teardown_session
            or self.is_uhd_chassis
        ):
            return False
        if not self._teardown_complete:
            session = self.session.Session
            remove_session(self._independent_test_platform(), session.Id, session.Name)
            self._teardown_complete = True
            self.logger.warning(
                f"{_YELLOW}[IXIA]{_RESET} Removed session {session.Id} "
                f"({session.Name}), which only a statistics read retained"
            )
        return True

    @staticmethod
    def fetch_ixia_credentials(secret_name: str, secret_group: str) -> t.Optional[str]:
        """Fetch IXIA credentials through the environment-selected provider."""
        if TAAC_OSS:
            from taac.utils.meta_internal_bridge_client import (
                bridge_enabled,
                fetch_ixia_password,
            )

            if bridge_enabled():
                return fetch_ixia_password(secret_name, secret_group)
            from taac.utils.oss_ixia_utils import (
                get_oss_ixia_password,
            )

            _username, password = get_oss_ixia_password()
            return password

        from taac.internal.ixia_credentials import (
            fetch_ixia_password_internal,
        )

        return fetch_ixia_password_internal(secret_name, secret_group)

    def configure_l1_settings(
        self,
        vport: t.Union["Vport", str],
        l1_config: ixia_types.L1Config,
    ) -> None:
        """Configures the L1 settings for the given vport"""
        if isinstance(vport, str):
            port_identifier = self.get_port_identifier(vport)
            desired_vport_name = DESIRED_VPORT_NAME.format(
                port_identifier=port_identifier
            )
            vport = self.ixnetwork.Vport.find(Name=desired_vport_name)
        else:
            port_identifier = vport.Name
        if l1_config.enable_fcoe:
            # pyrefly: ignore [missing-attribute]
            if "Fcoe" not in vport.L1Config.CurrentType:
                # pyrefly: ignore [missing-attribute]
                new_current_type = vport.L1Config.CurrentType + "Fcoe"
                # pyrefly: ignore [missing-attribute]
                vport.L1Config.CurrentType = new_current_type
                self.logger.debug(
                    f"Successfully configured L1Config CurrentType for {port_identifier} as {new_current_type}"
                )
            if l1_config.flow_control_config:
                fcoe = getattr(
                    # pyrefly: ignore [missing-attribute]
                    vport.L1Config,
                    (
                        # pyrefly: ignore [missing-attribute]
                        vport.L1Config.CurrentType[0].upper()
                        + vport.L1Config.CurrentType[1:]  # pyrefly: ignore [missing-attribute]
                    ).replace("Fcoe", ""),
                ).Fcoe
                self.apply_flow_control_config(fcoe, l1_config.flow_control_config)
        else:
            # pyrefly: ignore [missing-attribute]
            if "Fcoe" in vport.L1Config.CurrentType:
                # pyrefly: ignore [missing-attribute]
                new_current_type = vport.L1Config.CurrentType.replace("Fcoe", "")
                # pyrefly: ignore [missing-attribute]
                vport.L1Config.CurrentType = new_current_type
                self.logger.debug(
                    f"Successfully configured L1Config CurrentType for {port_identifier} as {new_current_type}"
                )
        # getattr: enable_rs_fec rolls out via a configerator thrift change and
        # the fbcode-generated types lag the mirror sync; stay green on both.
        # NOTE: this only drives the FEC knobs on the vport's current L1
        # family. It cannot change the family itself: on some modes the
        # chassis re-asserts the connect-time personality (e.g. the FCoE
        # variant on 100G-R4 NRZ), and post-connect switches do not stick.
        if getattr(l1_config, "enable_rs_fec", False):
            # pyrefly: ignore [missing-attribute]
            current_type = vport.L1Config.CurrentType
            family_attr = current_type.replace("Fcoe", "")
            family_attr = family_attr[0].upper() + family_attr[1:]
            # pyrefly: ignore [missing-attribute]
            l1_family = getattr(vport.L1Config, family_attr, None)
            if l1_family is not None and hasattr(l1_family, "EnableRsFec"):
                l1_family.update(
                    IeeeL1Defaults=False,
                    EnableRsFec=True,
                    RsFecForceOn=True,
                )
                self.logger.debug(
                    f"Successfully configured RS-FEC for {port_identifier} as {family_attr}"
                )

    def start_and_verify_protocols(self) -> None:
        """Starts and verifies the protocols"""
        self.start_protocols()
        self._send_arp_and_ns()
        self.verify_protocols()

    def _send_arp_and_ns(self) -> None:
        """Send ARP (IPv4) and NS (IPv6) on all device group interfaces.

        After StartAllProtocols(), IXIA device groups may not respond to
        ARP requests from the DUT until explicit SendArp/SendNs is called.
        This ensures L2 address resolution completes for both V4 and V6.
        """
        for topology in self.ixnetwork.Topology.find():
            for device_group in topology.DeviceGroup.find():
                self._send_arp_ns_on_device_group(device_group)

    def _send_arp_ns_on_device_group(self, device_group: "DeviceGroup") -> None:
        """Send ARP/NS on a device group and its children recursively."""
        dg_name = device_group.Name
        enabled_values = tuple(
            _normalize_ixia_boolean(value) for value in device_group.Enabled.Values
        )
        if enabled_values and all(value is False for value in enabled_values):
            self.logger.debug(f"[{dg_name}] Skipping ARP/NS for disabled device group")
            return
        for ethernet in device_group.Ethernet.find():
            for ipv4 in ethernet.Ipv4.find():
                try:
                    ipv4.SendArp()
                    self.logger.info(f"[{dg_name}] Sent ARP on IPv4 stack")
                except Exception as e:
                    self.logger.warning(f"[{dg_name}] SendArp failed (non-fatal): {e}")
            for ipv6 in ethernet.Ipv6.find():
                try:
                    ipv6.SendNs()
                    self.logger.info(f"[{dg_name}] Sent NS on IPv6 stack")
                except Exception as e:
                    self.logger.warning(f"[{dg_name}] SendNs failed (non-fatal): {e}")
        # Recurse into child device groups
        for child_dg in device_group.DeviceGroup.find():
            self._send_arp_ns_on_device_group(child_dg)

    @external_api
    def refresh_and_verify_gateway_resolution(
        self,
        device_group_names: t.Sequence[str],
        timeout_seconds: float = _GATEWAY_RESOLUTION_TIMEOUT_SECONDS,
    ) -> None:
        """Re-send ARP/NS on the named device groups and require every gateway MAC.

        `start_and_verify_protocols` sends ARP/NS once, right after
        StartAllProtocols, when some sessions may not have started yet and the
        DUT may not own the gateway addresses. Call this after the DUT owns
        them. IXIA refuses ARP/NS on a session that has not started, so this
        first waits up to `timeout_seconds` for every IP session to leave
        notStarted, as re-enabled device groups need. ARP/NS is then sent once
        per stack and never re-sent. Raises `IxiaOperationStateError` naming
        the sessions that never started, or whose gateway MAC is still
        unresolved `timeout_seconds` after ARP/NS.
        """
        gateway_stacks = self._gateway_stacks(device_group_names)
        stale = self._wait_for_started_ip_sessions(gateway_stacks, timeout_seconds)
        if stale:
            self.logger.warning(
                "Gateway MACs unresolved before ARP/NS refresh: "
                + "; ".join(
                    f"{gateway_stack.device_group_name} {gateway_stack.family} "
                    f"{len(indices)}/{count} "
                    f"[{_bgp_session_indices_spec(indices)}]"
                    for gateway_stack, count, indices in stale
                )
            )
        for gateway_stack in gateway_stacks:
            self._send_gateway_resolution_request(gateway_stack)
        deadline = time.monotonic() + timeout_seconds
        unresolved = self._unresolved_gateways(gateway_stacks)
        while unresolved:
            if time.monotonic() >= deadline:
                raise IxiaOperationStateError(
                    f"Gateway MACs unresolved {timeout_seconds}s after ARP/NS: "
                    + "; ".join(
                        self._gateway_resolution_failure_detail(
                            gateway_stack, count, indices
                        )
                        for gateway_stack, count, indices in unresolved
                    )
                    + f"; Ixia server errors: {self._recent_ixia_server_errors()}"
                )
            time.sleep(_GATEWAY_RESOLUTION_POLL_SECONDS)
            unresolved = self._unresolved_gateways(gateway_stacks)
        self.logger.info(
            f"Resolved every gateway MAC on {', '.join(device_group_names)} "
            f"({len(gateway_stacks)} IP stack(s))"
        )

    def refresh_and_verify_all_gateway_resolution(
        self,
        timeout_seconds: float = _GATEWAY_RESOLUTION_TIMEOUT_SECONDS,
        attempts: int = 3,
    ) -> None:
        """`refresh_and_verify_gateway_resolution` on every enabled device group.

        For ports that went down and came back (e.g. the DUT linecard behind
        them re-initialized): IXIA keeps its stale neighbor state, so the next
        traffic regenerate drops every flow and Apply fails. A port can come
        up a little after the rest, so ARP/NS is resent up to `attempts`
        times before the last failure is raised.
        """
        names = sorted(
            {
                str(device_group.Name)
                for device_group in self.find_device_groups()
                if any(
                    _normalize_ixia_boolean(value) is True
                    for value in device_group.Enabled.Values
                )
            }
        )
        for attempt in range(1, attempts + 1):
            try:
                self.refresh_and_verify_gateway_resolution(names, timeout_seconds)
                return
            except IxiaOperationStateError as error:
                if attempt == attempts:
                    raise
                self.logger.warning(
                    f"Gateway resolution attempt {attempt}/{attempts} failed, "
                    f"resending ARP/NS: {error}"
                )

    def _gateway_stacks(
        self, device_group_names: t.Sequence[str]
    ) -> list[_GatewayStack]:
        if not device_group_names:
            raise ValueError("device_group_names must name at least one device group")
        device_groups_by_name: dict[str, list[t.Any]] = defaultdict(list)
        for device_group in self.find_device_groups():
            device_groups_by_name[str(device_group.Name)].append(device_group)
        gateway_stacks = []
        for name in device_group_names:
            matches = device_groups_by_name.get(name, [])
            if len(matches) != 1:
                raise IxiaOperationStateError(
                    f"Expected one device group named {name}, found {len(matches)}"
                )
            stacks = [
                _GatewayStack(name, family, stack)
                for ethernet in matches[0].Ethernet.find()
                for family, family_stacks in (
                    ("IPv4", ethernet.Ipv4.find()),
                    ("IPv6", ethernet.Ipv6.find()),
                )
                for stack in family_stacks
            ]
            if not stacks:
                raise IxiaOperationStateError(
                    f"Device group {name} has no IPv4 or IPv6 stack"
                )
            gateway_stacks.extend(stacks)
        return gateway_stacks

    def _send_gateway_resolution_request(self, gateway_stack: _GatewayStack) -> None:
        if gateway_stack.family == "IPv4":
            gateway_stack.stack.SendArp()
            request = "ARP"
        else:
            gateway_stack.stack.SendNs()
            request = "NS"
        self.logger.info(
            f"[{gateway_stack.device_group_name}] Re-sent {request} on "
            f"{gateway_stack.family} stack"
        )

    @staticmethod
    def _unresolved_gateways(
        gateway_stacks: t.Sequence[_GatewayStack],
    ) -> list[t.Tuple[_GatewayStack, int, list[int]]]:
        unresolved = []
        for gateway_stack in gateway_stacks:
            stack = gateway_stack.stack
            # restpy serves attributes from the snapshot taken by find().
            stack.refresh()
            count = int(stack.Count)
            indices = Ixia._unresolved_gateway_indices(stack, count)
            if indices:
                unresolved.append((gateway_stack, count, indices))
        return unresolved

    @staticmethod
    def _unresolved_gateway_indices(stack: t.Any, count: int) -> list[int]:
        macs = list(stack.ResolvedGatewayMac or [])
        return [
            index
            for index in range(1, count + 1)
            if index > len(macs) or not _is_resolved_gateway_mac(macs[index - 1])
        ]

    def _wait_for_started_ip_sessions(
        self,
        gateway_stacks: t.Sequence[_GatewayStack],
        timeout_seconds: float,
    ) -> list[t.Tuple[_GatewayStack, int, list[int]]]:
        """Wait until no IP session of the stacks is notStarted.

        Returns the gateways that are unresolved once every session has
        started. Raises `IxiaOperationStateError` naming the sessions still
        notStarted after `timeout_seconds`.
        """
        deadline = time.monotonic() + timeout_seconds
        waiting_logged = False
        while True:
            not_started = []
            unresolved = []
            for gateway_stack in gateway_stacks:
                stack = gateway_stack.stack
                # restpy serves attributes from the snapshot taken by find().
                stack.refresh()
                count = int(stack.Count)
                statuses = _sampled_session_values(
                    list(stack.SessionStatus or []), range(1, count + 1)
                )
                pending = [
                    index
                    for index, status in enumerate(statuses, start=1)
                    if status == "notStarted"
                ]
                if pending:
                    not_started.append((gateway_stack, count, pending))
                indices = self._unresolved_gateway_indices(stack, count)
                if indices:
                    unresolved.append((gateway_stack, count, indices))
            if not not_started:
                return unresolved
            summary = "; ".join(
                f"{waiting.device_group_name} {waiting.family} "
                f"{len(waiting_indices)}/{total} notStarted "
                f"[{_bgp_session_indices_spec(waiting_indices[:_GATEWAY_RESOLUTION_FAILURE_SAMPLE_SIZE])}"
                f"{', ...' if len(waiting_indices) > _GATEWAY_RESOLUTION_FAILURE_SAMPLE_SIZE else ''}]"
                for waiting, total, waiting_indices in not_started
            )
            if time.monotonic() >= deadline:
                raise IxiaOperationStateError(
                    f"IP sessions not started {timeout_seconds}s into the "
                    f"gateway check: {summary}; Ixia server errors: "
                    f"{self._recent_ixia_server_errors()}"
                )
            if not waiting_logged:
                self.logger.info(
                    f"Waiting for IP sessions to start before ARP/NS: {summary}"
                )
                waiting_logged = True
            time.sleep(_GATEWAY_RESOLUTION_POLL_SECONDS)

    @staticmethod
    def _gateway_resolution_failure_detail(
        gateway_stack: _GatewayStack, count: int, indices: t.Sequence[int]
    ) -> str:
        stack = gateway_stack.stack
        sample = indices[:_GATEWAY_RESOLUTION_FAILURE_SAMPLE_SIZE]

        def sampled(read: t.Callable[[], t.Any]) -> list[str] | str:
            try:
                return _sampled_session_values(list(read()), sample)
            except Exception as error:
                return f"unavailable ({type(error).__name__}: {error})"

        def counted(read: t.Callable[[], t.Any]) -> dict[str, int] | str:
            values = sampled(read)
            return values if isinstance(values, str) else dict(Counter(values))

        return (
            f"{gateway_stack.device_group_name} {gateway_stack.family}: "
            f"{len(indices)}/{count} unresolved "
            f"[{_bgp_session_indices_spec(sample)}"
            f"{', ...' if len(indices) > len(sample) else ''}], "
            f"Address={sampled(lambda: stack.Address.Values)}, "
            f"GatewayIp={sampled(lambda: stack.GatewayIp.Values)}, "
            f"ResolvedGatewayMac={sampled(lambda: stack.ResolvedGatewayMac)}, "
            f"SessionStatus={counted(lambda: stack.SessionStatus)}, "
            f"SessionInfo={counted(lambda: stack.SessionInfo)}"
        )

    def apply_flow_control_config(
        self, fcoe: "Fcoe", flow_control_config: ixia_types.FlowControlConfig
    ):
        if flow_control_config.flow_control_type:
            fcoe.FlowControlType = ixia_types.FLOW_CONTROL_TYPE_MAP[
                flow_control_config.flow_control_type
            ]
        if flow_control_config.enable_pfc_pause_delay:
            fcoe.EnablePFCPauseDelay = flow_control_config.enable_pfc_pause_delay
        if flow_control_config.pfc_prority_groups_config:
            fcoe.PfcPriorityGroups = [
                ixia_types.PFC_QUEUE_MAP[pfc_queue]
                for _, pfc_queue in flow_control_config.pfc_prority_groups_config
            ]

    def create_device_groups(
        self,
        port_identifier: str,
        device_group_configs: t.Sequence[ixia_types.DeviceGroupConfig],
        topology: "Topology",
    ) -> t.List["DeviceGroup"]:
        device_groups = []
        created_dgs_by_index: t.Dict[int, "DeviceGroup"] = {}

        # Get port index for unique MAC generation
        port_index = len(self.vport_indices)
        for idx, existing_port in enumerate(self.vport_indices.keys()):
            if existing_port == port_identifier:
                port_index = idx
                break

        for device_group_config in device_group_configs:
            device_group_port_identifier = (
                f"D{device_group_config.device_group_index}_{port_identifier}"
            )
            if device_group_config.tag_name:
                device_group_port_identifier += (
                    f"_{device_group_config.tag_name.upper()}"
                )
                self.tag_name_to_device_group_name_list[
                    device_group_config.tag_name
                ].append(device_group_port_identifier)

            # Detect chained device group pattern: tag_name contains
            # "CHAINED_N" where N is the parent DG index.
            parent_device_group = None
            chained_parent_idx = None
            tag_upper = (device_group_config.tag_name or "").upper()
            match = re.search(r"CHAINED_(\d+)", tag_upper)
            if match:
                chained_parent_idx = int(match.group(1))
                parent_device_group = created_dgs_by_index.get(chained_parent_idx)
                if parent_device_group is None:
                    self.logger.warning(
                        f"[{port_identifier}] Chained DG references parent index "
                        f"{chained_parent_idx} but it has not been created yet. "
                        f"Creating as a top-level DG instead."
                    )

            # NDP handler pattern: create DG with multiplier=1 but IPv6
            # with multiplier=N. This allows a single device to handle NDP
            # for N IPv6 addresses, avoiding issues where multiplied devices
            # don't respond to NDP probes.
            is_ndp_handler = (
                device_group_config.tag_name
                and "NDP_HANDLER" in device_group_config.tag_name.upper()
            )
            dg_multiplier = 1 if is_ndp_handler else device_group_config.multiplier
            ipv6_multiplier = device_group_config.multiplier if is_ndp_handler else None
            device_group: "DeviceGroup" = self.create_device_group(
                device_group_port_identifier,
                dg_multiplier,
                topology,
                device_group_config.enable,
                device_group_config.device_group_name,
                parent_device_group=parent_device_group,
            )
            created_dgs_by_index[device_group_config.device_group_index] = device_group
            device_group_index = DeviceGroupIndex(device_group=device_group)
            self.vport_indices[port_identifier].device_group_indices[
                device_group_config.device_group_index
            ] = device_group_index

            ethernet: "Ethernet" = self.create_ethernet_group(
                device_group_port_identifier, device_group
            )

            # For chained DGs, set the Connector to point to the parent's
            # Ethernet stack so the chained DG uses the parent's resolved
            # L2/L3 sessions.
            if chained_parent_idx is not None and parent_device_group is not None:
                parent_dg_idx = self.vport_indices[
                    port_identifier
                ].device_group_indices.get(chained_parent_idx)
                if parent_dg_idx and parent_dg_idx.ethernet:
                    parent_ethernet = none_throws(parent_dg_idx.ethernet)
                    connector = ethernet.Connector.find()
                    if connector:
                        connector.update(ConnectedTo=parent_ethernet.href)
                    else:
                        ethernet.Connector.add(ConnectedTo=parent_ethernet.href)
                    self.logger.info(
                        f"[{port_identifier}] Chained DG "
                        f"{device_group_config.device_group_index} connector set "
                        f"to parent DG {chained_parent_idx} Ethernet stack"
                    )

            # Explicit mac_address pins the Ethernet stack MAC (FDB
            # forwarding); otherwise multiplied groups get Increment MACs.
            # Use unique starting MAC per port/DG to avoid collisions
            if device_group_config.mac_address:
                ethernet.Mac.Single(device_group_config.mac_address)
                self.logger.info(
                    f"[{port_identifier}] Device group "
                    f"{device_group_config.device_group_index} Ethernet "
                    f"MAC pinned to {device_group_config.mac_address}"
                )
            elif device_group_config.multiplier > 1:
                # Generate unique starting MAC based on port and DG index
                # Format: 00:11:PP:DD:00:01 where PP=port_index, DD=dg_index
                dg_idx = device_group_config.device_group_index
                start_mac = f"00:11:{port_index:02x}:{dg_idx:02x}:00:01"
                if is_ndp_handler:
                    # NDP handler: single device responds for multiple IPs
                    ethernet.Mac.Increment(
                        start_value=start_mac,
                        step_value="00:00:00:00:00:00",
                    )
                else:
                    # Multiple devices: each needs unique MAC
                    ethernet.Mac.Increment(
                        start_value=start_mac,
                        step_value="00:00:00:00:00:01",
                    )
            # vlan_id pins the DG Ethernet stack VLAN (absent = untagged).
            if device_group_config.vlan_id is not None:
                ethernet.VlanCount = 1
                vlans = ethernet.Vlan.find()
                if vlans:
                    vlans[0].VlanId.Single(device_group_config.vlan_id)
                self.logger.info(
                    f"[{port_identifier}] Device group "
                    f"{device_group_config.device_group_index} VLAN pinned "
                    f"to {device_group_config.vlan_id}"
                )
            device_group_index.ethernet = ethernet
            ip_addr_res = None
            if device_group_config.l2_only:
                # L2-only: no IP stack -- skip IP assignment (bgp_config
                # is None, so the BGP block below is skipped too).
                self.logger.info(
                    f"{_CYAN}[IXIA]{_RESET}       L2-only device group "
                    f"— skipping IP addresses"
                )
            elif device_group_config.ip_addresses_config:
                self.logger.info(
                    f"{_CYAN}[IXIA]{_RESET}       Configuring IP addresses"
                )
                ip_addr_res = self.assign_ip_adddress(
                    device_group_port_identifier,
                    device_group_config.ip_addresses_config,
                    ethernet,
                    device_group_index,
                    ipv6_multiplier=ipv6_multiplier,
                )
                if (
                    (bgp_config := device_group_config.bgp_config)
                    and not bgp_config.bgp_v4_config
                    and not bgp_config.bgp_v6_config
                ):
                    self.logger.info(
                        f"{_CYAN}[IXIA]{_RESET}       IP-only stack — applying configs"
                    )

                    ipv4 = self.ixnetwork.Globals.Topology.Ipv4
                    ipv4.Name = "Ipv4GlobalAndPortData"
                    ipv4.SuppressArpForDuplicateGateway.Single(False)

                    ipv6 = self.ixnetwork.Globals.Topology.Ipv6
                    ipv6.Name = "Ipv6GlobalAndPortData"
                    ipv6.SuppressNsForDuplicateGateway.Single(False)

                    self.apply_changes()
            if device_group_config.bgp_config:
                ip_addr_res = none_throws(ip_addr_res)
                if bgp_v4_config := device_group_config.bgp_config.bgp_v4_config:
                    bgp_v4_as = getattr(bgp_v4_config.bgp_peer_config, "local_as", "?")
                    self.logger.info(
                        f"{_CYAN}[IXIA]{_RESET}       BGPv4 peer (AS {bgp_v4_as})"
                    )
                    self.create_bgp_stacks(
                        device_group_port_identifier,
                        bgp_v4_config,
                        device_group,
                        ip_addr_res.ipv4,
                        device_group_index,
                        custom_network_group_configs=(
                            list(bgp_v4_config.custom_network_group_configs)
                            if bgp_v4_config.custom_network_group_configs
                            else None
                        ),
                    )
                if bgp_v6_config := device_group_config.bgp_config.bgp_v6_config:
                    bgp_v6_as = getattr(bgp_v6_config.bgp_peer_config, "local_as", "?")
                    self.logger.info(
                        f"{_CYAN}[IXIA]{_RESET}       BGPv6 peer (AS {bgp_v6_as})"
                    )
                    self.create_bgp_stacks(
                        device_group_port_identifier,
                        bgp_v6_config,
                        device_group,
                        ip_addr_res.ipv6,
                        device_group_index,
                        custom_network_group_configs=(
                            list(bgp_v6_config.custom_network_group_configs)
                            if bgp_v6_config.custom_network_group_configs
                            else None
                        ),
                    )
            device_groups.append(device_group)
        self.logger.info(
            f"{_DIM}[IXIA] Tag -> DG mapping: "
            f"{dict(self.tag_name_to_device_group_name_list)}{_RESET}"
        )
        return device_groups

    def _remove_orphaned_session(
        self, orphan_id
    ) -> t.Tuple[bool, t.Optional[Exception]]:
        """Best-effort ``Sessions.remove()`` of ``orphan_id``, verified server-side.

        ``Sessions.remove()`` has a failure mode that makes a naive
        retry-on-the-same-object a FALSE SUCCESS: on a non-transient server
        error it clears the local object's property list first and then raises
        a plain string (surfacing as TypeError), so a second ``remove()``
        iterates an empty list, issues no HTTP call, and returns cleanly.
        Therefore re-find the session by id on a fresh handle each attempt, and
        trust only the server's word (absence from ``find``) as success.

        Returns ``(destroyed, last_exception)``.
        """
        last_exc = None
        for attempt in (1, 2):
            try:
                stale = self.session.TestPlatform.Sessions.find(Id=orphan_id)
                if len(stale) == 0:
                    return True, last_exc
                stale.remove()
            except Exception as exc:
                last_exc = exc
            try:
                if len(self.session.TestPlatform.Sessions.find(Id=orphan_id)) == 0:
                    return True, last_exc
            except Exception as exc:
                last_exc = exc
            if attempt == 1:
                self.logger.warning(
                    f"{_YELLOW}[IXIA]{_RESET} Session {orphan_id} still present "
                    f"after remove attempt"
                    + (f" ({type(last_exc).__name__})" if last_exc else "")
                    + " — retrying in 5s"
                )
                time.sleep(5)
        return False, last_exc

    def _tombstone_orphaned_session(self, orphan_id) -> t.Optional[str]:
        """Rename an undestroyable session so it self-identifies in the session list.

        The rename is a platform-metadata PATCH (linux API server only —
        elsewhere the setter just warns), so verify by reading the name back
        rather than trusting the setter. Returns the applied name, or ``None``
        if the rename failed or is unsupported.
        """
        tombstone = (
            f"STALE-ORPHANED-{self.session_name or 'unnamed'}-{int(time.time())}"
        )
        try:
            test_platform = self.session.TestPlatform
            if test_platform.Platform != "linux":
                return None
            stale = test_platform.Sessions.find(Id=orphan_id)
            if not len(stale):
                return None
            stale.Name = tombstone
            if test_platform.Sessions.find(Id=orphan_id).Name == tombstone:
                return tombstone
        except Exception:
            return None
        return None

    def _destroy_orphaned_session(self, orphan_id) -> None:
        """Destroy the session a previous failed setup attempt left behind.

        Orphaned "Active" sessions cost API-server memory and count against the
        API server's concurrent-session cap; enough of them and NEW session
        creation starts 5xx-ing, which feeds the very retry path that calls
        this — so a destroy failure must never be silent.
        """
        # `session_id` can come from the constructor while `session` is still
        # None: there is then no handle to reach the API server with, and this
        # object never created a session of its own to orphan.
        if self.session is None:
            return
        # Use warning level so messages pass through suppress_console_logs
        self.logger.warning(
            f"{_YELLOW}[IXIA]{_RESET} Destroying session "
            f"{_YELLOW}{orphan_id}{_RESET} from previous failed attempt "
            f"before retry"
        )
        destroyed, last_exc = self._remove_orphaned_session(orphan_id)
        if destroyed:
            return
        tombstone = self._tombstone_orphaned_session(orphan_id)
        self.logger.error(
            f"[IXIA] Could not destroy session {orphan_id} from the previous "
            f"failed attempt"
            + (
                f" (last error {type(last_exc).__name__}: {last_exc})"
                if last_exc
                else ""
            )
            + ". It is now ORPHANED on the API server"
            + (
                f" (tombstone-renamed to {tombstone!r})"
                if tombstone
                else " (tombstone rename also failed/unsupported)"
            )
            + f" — clean up manually via /api/v1/sessions/{orphan_id}."
        )

    def _start_protocols_with_retained_session_recovery(self) -> None:
        try:
            self.start_and_verify_protocols()
        except Exception as exc:
            # An interrupted mutation can leave a retained IxNetwork session
            # with unapplied changes. Starting protocols then fails with this
            # explicit CPF response even though the topology is otherwise
            # reusable. Commit that pending state once and retry; preserve all
            # other setup errors unchanged.
            if not self.is_existing_session or "Apply Changes is required" not in str(
                exc
            ):
                raise
            self.logger.warning(
                "[IXIA] Retained session has pending changes; applying them "
                "before retrying protocol startup"
            )
            self.apply_changes()
            self.start_and_verify_protocols()

    @timeit
    @retryable(num_tries=3, sleep_time=30, print_ex=True)
    def _create_basic_setup(
        self,
        trial_traffic_interval_s=60,
    ) -> None:
        """
        Does the IXIA basic setup creation by connecting to an
        IXIA session or creates a new one followed by topology
        creation.
        """

        setup_start = time.time()
        configured_traffic_items = (
            self.ixia_config.traffic_items if self.ixia_config else ()
        )
        self._deferred_traffic_item_replacements = []
        self._deferred_traffic_item_replacement_swaps_started = set()
        self._defer_traffic_preparation = (
            self._is_deferred_routed_traffic_preparation_enabled()
            and self._requires_post_setup_traffic_preparation(configured_traffic_items)
        )
        # Use warning level so messages pass through suppress_console_logs
        _log = self.logger.warning

        # Reset the in-band-recovery budget for THIS attempt of
        # `_create_basic_setup`. The outer `@retryable(num_tries=3)` may call
        # us up to 3 times; on each call we get a fresh budget so a recovered
        # chassis isn't denied recovery on a later transient 5xx.
        self._ixia_recovery_attempts_remaining = (
            self.ixia_recovery.max_attempts if self.ixia_recovery else 1
        )

        # If a previous retry attempt created a session, destroy it before
        # starting fresh.  Reusing the same session via NewConfig() causes a
        # race condition: the old Connection's in-flight PATCH operations may
        # still be committing server-side when NewConfig() wipes the SDM
        # registry, leading to NullReferenceException in IxNetwork.
        if self.session_id and not self.is_existing_session:
            self._destroy_orphaned_session(self.session_id)
            self.session_id = None
            self.vport_indices = {}
            self.tag_name_to_device_group_name_list = defaultdict(list)
            self.ptp_configured = False

        _log(f"{_BG_BLUE}{_WHITE}{_BOLD} IXIA SETUP {_RESET}")

        # ── Step 1: Connect ──────────────────────────────────────
        _log(f"{_CYAN}{_BOLD}[1/7] Connecting to IXIA chassis...{_RESET}")
        _step_start = time.time()
        self.connect()
        self.configure_tx_rx_sync()
        _log(f"{_GREEN}[IXIA]{_RESET} Connected in {time.time() - _step_start:.0f}s")

        # if we connected to existing session, and didn't clean it up
        # check traffic to ensure it's not running
        if not self.cleanup_config and self.is_traffic_running():
            _log(f"{_YELLOW}[IXIA]{_RESET} Traffic was running — stopping it")
            self.stop_traffic()

        # If session ID of an existing session has been provided, following steps can be skipped
        if not self.is_existing_session:
            port_configs: t.Optional[t.Sequence[ixia_types.PortConfig]] = none_throws(
                self.ixia_config
            ).port_configs

            # ── Step 2: Assign ports ─────────────────────────────
            _log(
                # pyrefly: ignore [bad-argument-type]
                f"{_CYAN}{_BOLD}[2/7] Assigning {len(port_configs)} port(s)...{_RESET}"
            )
            _step_start = time.time()
            # pyrefly: ignore [bad-argument-type]
            self.assign_ports(port_configs)
            self.configure_nrz_100g_rs_fec(port_configs or ())
            _log(
                f"{_GREEN}[IXIA]{_RESET} Ports assigned in {time.time() - _step_start:.0f}s"
            )

            # ── Step 3: Topologies & device groups ───────────────
            _log(
                # pyrefly: ignore [bad-argument-type]
                f"{_CYAN}{_BOLD}[3/7] Creating topologies & device groups "
                f"({len(port_configs)} port(s))...{_RESET}"
            )
            _step_start = time.time()
            # pyrefly: ignore [bad-argument-type]
            self._build_topologies_and_device_groups(port_configs, _log)
            _log(
                f"{_GREEN}[IXIA]{_RESET} Topologies & device groups created in "
                f"{time.time() - _step_start:.0f}s"
            )

            # ── Step 4: PTP & chassis config ─────────────────────
            _log(f"{_CYAN}{_BOLD}[4/7] PTP setup & chassis configuration...{_RESET}")
            _step_start = time.time()
            self.create_ptp_setup()
            _log(
                f"{_GREEN}[IXIA]{_RESET} PTP setup done in {time.time() - _step_start:.0f}s"
            )
            _step_start = time.time()
            self.configure_ixia_chassis()
            _log(
                f"{_GREEN}[IXIA]{_RESET} Chassis configured in {time.time() - _step_start:.0f}s"
            )
        else:
            try:
                port_configs = none_throws(self.ixia_config).port_configs
                self.rehydrate_vport_indices(port_configs)
            except Exception as exc:
                raise IxiaSetupError(
                    f"Retained IXIA session {self.session_id} does not match "
                    f"the requested topology: {exc}"
                ) from exc
            _log(
                f"{_DIM}[IXIA] Steps 2-4 skipped — "
                f"reusing existing session ID {self.session_id}; local topology "
                f"index rehydrated{_RESET}"
            )

        # ── Step 5: Verify & start protocols ─────────────────────
        _log(f"{_CYAN}{_BOLD}[5/7] Verifying IP ranges & starting protocols...{_RESET}")
        _step_start = time.time()
        self.verify_ip_advertise_gating()
        _log(
            f"{_GREEN}[IXIA]{_RESET} IP range verification done in "
            f"{time.time() - _step_start:.0f}s"
        )
        _step_start = time.time()
        self._start_protocols_with_retained_session_recovery()
        _log(
            f"{_GREEN}[IXIA]{_RESET} Protocols started and verified in "
            f"{time.time() - _step_start:.0f}s"
        )

        ixia_config = self.ixia_config
        if (
            ixia_config
            and ixia_config.traffic_items
            and
            # Traffic items for an existing session are already present
            (not self.is_existing_session or self.override_traffic_items)
        ):
            # ── Step 6: Traffic items ────────────────────────────
            traffic_items = ixia_config.traffic_items
            num_items = len(traffic_items)
            _log(f"{_CYAN}{_BOLD}[6/7] Creating {num_items} traffic item(s)...{_RESET}")
            _step_start = time.time()
            self.create_traffic_items(
                traffic_items,
                override_traffic_items=self.override_traffic_items,
                generate_traffic_items=not self._defer_traffic_preparation,
            )
            _log(
                f"{_GREEN}[IXIA]{_RESET} {num_items} traffic item(s) created in "
                f"{time.time() - _step_start:.0f}s"
            )

            # ── Step 7: Trial traffic ────────────────────────────
            if self._defer_traffic_preparation:
                _log(
                    f"{_DIM}[IXIA] Step 7 deferred — routed traffic will be "
                    "generated and applied after post-IXIA DUT setup"
                    f"{_RESET}"
                )
            else:
                _log(
                    f"{_CYAN}{_BOLD}[7/7] Trial traffic for ARP/NDP resolution "
                    f"({trial_traffic_interval_s}s)...{_RESET}"
                )
                _step_start = time.time()
                self.start_traffic()
                _log(f"{_DIM}[IXIA] Waiting {trial_traffic_interval_s}s...{_RESET}")
                time.sleep(trial_traffic_interval_s)
                self.stop_traffic()
                _log(
                    f"{_GREEN}[IXIA]{_RESET} Trial traffic complete in "
                    f"{time.time() - _step_start:.0f}s"
                )
        else:
            _log(f"{_DIM}[IXIA] Steps 6-7 skipped — no traffic items to create{_RESET}")

        total_elapsed = time.time() - setup_start
        _log(
            f"\n{_GREEN}{_BOLD}[IXIA] Setup complete in {total_elapsed:.0f}s{_RESET}\n"
        )

    def configure_tx_rx_sync(self) -> None:
        """Set the traffic clock policy immediately after session connect.

        This deliberately runs before ports, topologies, TrafficItem Generate,
        and Traffic.Apply. Single-chassis sessions without a physical primary
        clock can opt out; the legacy default remains enabled.
        """
        self.ixnetwork.Traffic.UseTxRxSync = self.use_tx_rx_sync
        self.logger.info(
            f"[IXIA] Inter-chassis Tx/Rx synchronization "
            f"{'enabled' if self.use_tx_rx_sync else 'disabled'}"
        )

    def _build_topologies_and_device_groups(
        self,
        port_configs: t.Sequence[ixia_types.PortConfig],
        _log: t.Callable[[str], None],
    ) -> None:
        """Build topologies, device groups, and optional L1 settings in order.

        RestPy mutates one shared IxNetwork session object graph, so separate
        vports are not independent mutation domains. A partial build is not
        idempotent; propagate failures so the outer setup retry can replace the
        entire session.
        """
        for port in port_configs:
            port_identifier: str = Ixia.get_port_identifier(port.port_name)
            _log(f"{_MAGENTA}[IXIA]{_RESET} Port {_BOLD}{port_identifier}{_RESET}")
            desired_vport_name: str = DESIRED_VPORT_NAME.format(
                port_identifier=port_identifier
            )
            vport = self.ixnetwork.Vport.find(Name=desired_vport_name)
            topology = self.create_topology(port_identifier, vport)
            self.vport_indices[port_identifier].topology_name = topology.Name
            dg_configs = none_throws(port.device_group_configs)
            _log(
                f"{_CYAN}[IXIA]{_RESET}   "
                f"Creating {_YELLOW}{len(dg_configs)}{_RESET} device group(s) "
                f"for {port_identifier}..."
            )
            _dg_start = time.time()
            self.create_device_groups(port_identifier, dg_configs, topology)
            _log(
                f"{_GREEN}[IXIA]{_RESET}   "
                f"Device groups for {port_identifier} created in "
                f"{time.time() - _dg_start:.0f}s"
            )
            if port.l1_config:
                _log(
                    f"{_CYAN}[IXIA]{_RESET}   Configuring L1 settings "
                    f"for {port_identifier}"
                )
                self.configure_l1_settings(vport, port.l1_config)

    def create_basic_setup(self) -> None:
        """Creates the basic IXIA setup"""

        try:
            self._create_basic_setup()
        except IxiaCandidateSetupError:
            if self.cleanup_failed_setup and not self.is_existing_session:
                try:
                    self.tear_down()
                except Exception as cleanup_ex:
                    self.logger.exception(
                        f"Failed to clean up partial IXIA setup: {cleanup_ex}"
                    )
            raise
        except Exception as ex:
            if self.cleanup_failed_setup and not self.is_existing_session:
                try:
                    self.tear_down()
                except Exception as cleanup_ex:
                    self.logger.exception(
                        f"Failed to clean up partial IXIA setup: {cleanup_ex}"
                    )
            raise IxiaSetupError(
                f"IXIA setup configuration failed with the following error: {ex}"
            ) from ex

    def find_network_groups(
        self, regex: t.Optional[str] = None, ignore_case: bool = False
    ) -> t.List["NetworkGroup"]:
        network_groups = []
        topologies = self.ixnetwork.Topology.find()
        for topology in topologies:
            for device_group in topology.DeviceGroup.find():
                self._collect_network_groups(device_group, network_groups)
        if regex:
            network_groups = [
                network_group
                for network_group in network_groups
                if re.search(
                    regex, network_group.Name, re.IGNORECASE if ignore_case else 0
                )
            ]
        return network_groups

    def _collect_network_groups(
        self,
        device_group: "DeviceGroup",
        network_groups: t.List["NetworkGroup"],
    ) -> None:
        for network_group in device_group.NetworkGroup.find():
            network_groups.append(network_group)
        for child_dg in device_group.DeviceGroup.find():
            self._collect_network_groups(child_dg, network_groups)

    def find_device_groups(
        self, regex: t.Optional[str] = None, ignore_case: bool = False
    ) -> t.List["DeviceGroup"]:
        device_groups = []
        topologies = self.ixnetwork.Topology.find()
        for topology in topologies:
            for device_group in topology.DeviceGroup.find():
                self._collect_device_groups(device_group, device_groups)
        if regex:
            device_groups = [
                device_group
                for device_group in device_groups
                if re.search(
                    regex, device_group.Name, re.IGNORECASE if ignore_case else 0
                )
            ]
        return device_groups

    def _collect_device_groups(
        self,
        device_group: "DeviceGroup",
        device_groups: t.List["DeviceGroup"],
    ) -> None:
        device_groups.append(device_group)
        for child_dg in device_group.DeviceGroup.find():
            self._collect_device_groups(child_dg, device_groups)

    def find_bgp_peers(
        self, regex: t.Optional[str] = None, ignore_case: bool = False
    ) -> t.List[t.Union["BgpIpv6Peer", "BgpIpv4Peer"]]:
        """Finds BGP peers in the IXIA setup"""
        all_device_groups = self.find_device_groups()
        bgp_peers = []
        for device_group in all_device_groups:
            for ethernet in device_group.Ethernet.find():
                for ipv6 in ethernet.Ipv6.find():
                    bgp_peer = ipv6.BgpIpv6Peer.find()
                    if not bgp_peer:
                        continue
                    bgp_peers.append(bgp_peer)
                for ipv4 in ethernet.Ipv4.find():
                    bgp_peer = ipv4.BgpIpv4Peer.find()
                    if not bgp_peer:
                        continue
                    bgp_peers.append(bgp_peer)
        self.logger.info(
            f"Prefilter BGP Peer: {[bgp_peer.Name for bgp_peer in bgp_peers]}"
        )
        if regex:
            bgp_peers = [
                bgp_peer
                for bgp_peer in bgp_peers
                if re.search(regex, bgp_peer.Name, re.IGNORECASE if ignore_case else 0)
            ]
            self.logger.info(
                f"Postfilter BGP Peer: {[bgp_peer.Name for bgp_peer in bgp_peers]}"
            )
        return bgp_peers

    @staticmethod
    def _validate_bgp_session_address_range(
        session_start_index: int,
        session_count: int,
    ) -> None:
        for name, value in (
            ("session_start_index", session_start_index),
            ("session_count", session_count),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise ValueError(f"{name} must be a positive integer; got {value!r}")

    @staticmethod
    def _bgp_session_addresses_for_peer(
        peer: t.Any,
        session_start_index: int,
        session_count: int,
    ) -> t.List[t.Tuple[str, str]]:
        peer_ips = list(peer.parent.Address.Values)
        dut_ips = list(peer.DutIp.Values)
        start = session_start_index - 1
        stop = start + session_count
        if stop > len(peer_ips) or stop > len(dut_ips):
            end_index = session_start_index + session_count - 1
            raise ValueError(
                f"Session range {session_start_index}-{end_index} is out of range for "
                f"peer {peer.Name!r}: {len(peer_ips)} peer address(es), "
                f"{len(dut_ips)} DUT IP(s)"
            )
        addresses = list(zip(peer_ips[start:stop], dut_ips[start:stop]))
        return [(str(peer_ip), str(dut_ip)) for peer_ip, dut_ip in addresses]

    def get_bgp_session_addresses_bulk(
        self,
        regex: str,
        session_start_index: int,
        session_count: int,
        ignore_case: bool = False,
    ) -> t.List[t.Tuple[str, str]]:
        """Resolve one contiguous session range with a single topology scan."""
        self._validate_bgp_session_address_range(
            session_start_index,
            session_count,
        )
        peers = self.find_bgp_peers(regex, ignore_case)
        if len(peers) != 1:
            raise ValueError(
                f"Expected exactly one BGP peer matching {regex!r}; got "
                f"{[peer.Name for peer in peers]!r}"
            )
        peer = peers[0]
        addresses = self._bgp_session_addresses_for_peer(
            peer,
            session_start_index,
            session_count,
        )
        self.logger.info(
            f"Resolved {len(addresses)} BGP sessions for {peer.Name!r} "
            f"starting at index {session_start_index}"
        )
        return addresses

    @classmethod
    def _validated_bgp_session_address_request(
        cls,
        request: t.Any,
        context: str,
        flags: int,
    ) -> t.Tuple[str, re.Pattern[str], int, int]:
        if not isinstance(request, tuple) or len(request) != 3:
            raise ValueError(
                f"BGP session address {context} must be a "
                "(regex, session_start_index, session_count) tuple"
            )
        regex, session_start_index, session_count = request
        if not isinstance(regex, str) or not regex:
            raise ValueError(
                f"BGP session address {context} has invalid regex {regex!r}"
            )
        try:
            pattern = re.compile(regex, flags)
        except re.error as error:
            raise ValueError(
                f"BGP session address {context} has invalid regex {regex!r}: {error}"
            ) from error
        try:
            cls._validate_bgp_session_address_range(
                session_start_index,
                session_count,
            )
        except ValueError as error:
            raise ValueError(
                f"BGP session address {context} for {regex!r}: {error}"
            ) from error
        return regex, pattern, session_start_index, session_count

    @staticmethod
    def _exact_bgp_peer_for_address_request(
        peers: t.Sequence[t.Any],
        regex: str,
        pattern: re.Pattern[str],
        context: str,
    ) -> t.Any:
        matches = [peer for peer in peers if pattern.search(peer.Name)]
        if len(matches) != 1:
            raise ValueError(
                f"BGP session address {context} expected exactly one BGP peer "
                f"matching {regex!r}; got {[peer.Name for peer in matches]!r}"
            )
        return matches[0]

    def get_bgp_session_address_ranges(
        self,
        requests: t.Sequence[t.Tuple[str, int, int]],
        ignore_case: bool = False,
        *,
        request_label: str = "requests",
    ) -> t.List[t.List[t.Tuple[str, str]]]:
        """Resolve ordered peer session ranges with one topology scan."""
        if not requests:
            raise ValueError("BGP session address requests must not be empty")
        if not request_label:
            raise ValueError("BGP session address request_label must not be empty")
        flags = re.IGNORECASE if ignore_case else 0
        validated_requests = [
            (
                f"{request_label}[{index}]",
                *self._validated_bgp_session_address_request(
                    request,
                    f"{request_label}[{index}]",
                    flags,
                ),
            )
            for index, request in enumerate(requests)
        ]
        peers = self.find_bgp_peers()
        resolved: t.List[t.List[t.Tuple[str, str]]] = []
        for (
            context,
            regex,
            pattern,
            session_start_index,
            session_count,
        ) in validated_requests:
            peer = self._exact_bgp_peer_for_address_request(
                peers,
                regex,
                pattern,
                context,
            )
            try:
                addresses = self._bgp_session_addresses_for_peer(
                    peer,
                    session_start_index,
                    session_count,
                )
            except ValueError as error:
                raise ValueError(
                    f"BGP session address {context} for {regex!r}: {error}"
                ) from error
            resolved.append(addresses)
            self.logger.info(
                f"Resolved {len(addresses)} BGP sessions for {peer.Name!r} "
                f"starting at index {session_start_index}"
            )
        return resolved

    def get_bgp_session_addresses(
        self, regex: str, session_idx: int, ignore_case: bool = False
    ) -> t.Tuple[str, str]:
        """Resolve the ``(peer_ip, dut_ip)`` pair for a 1-based BGP session index.

        For the first BGP peer (device group) whose name matches ``regex``,
        returns the addresses for session ``session_idx``:
          - ``peer_ip``: the IXIA-side neighbor address -- the UPDATE *destination*
            when the DUT dumps routes to the peer,
          - ``dut_ip``: the DUT-side address the peer points at -- the UPDATE
            *source*.

        These are used to scope a packet capture to a single DUT->peer direction,
        which is required to compare exactly what the DUT sent each peer (an IXIA
        vport carries every session on the link, plus the peers' own
        advertisements back to the DUT).
        """
        peers = self.find_bgp_peers(regex, ignore_case)
        if not peers:
            raise ValueError(f"No BGP peer matches regex {regex!r}")
        peer = peers[0]
        idx = session_idx - 1
        if idx < 0:
            raise ValueError(f"session_idx must be >= 1; got {session_idx}")
        # DutIp lives on the BGP peer; the peer's own address lives on the parent
        # IP (Ipv6/Ipv4) stack. Both are Multivalues with one entry per session.
        dut_ips = list(peer.DutIp.Values)
        ip_stack = peer.parent
        peer_ips = list(ip_stack.Address.Values)
        if idx >= len(dut_ips) or idx >= len(peer_ips):
            raise ValueError(
                f"session_idx {session_idx} out of range for peer {peer.Name!r}: "
                f"{len(peer_ips)} session address(es), {len(dut_ips)} DUT IP(s)"
            )
        peer_ip, dut_ip = peer_ips[idx], dut_ips[idx]
        self.logger.info(
            f"BGP session {session_idx} of {peer.Name!r}: "
            f"DUT {dut_ip} -> peer {peer_ip}"
        )
        return peer_ip, dut_ip

    def get_bgp_session_addresses_range(
        self,
        regex: str,
        start_idx: int,
        end_idx: int,
        ignore_case: bool = False,
    ) -> t.List[t.Tuple[str, str]]:
        """Resolve ``(peer_ip, dut_ip)`` for an INCLUSIVE 1-based session index range.

        A BATCHED form of ``get_bgp_session_addresses``: for the first BGP peer
        (device group) whose name matches ``regex``, walk ``find_bgp_peers`` ONCE
        (an expensive full device-group tree walk) and slice the peer's per-session
        ``DutIp`` / ``Address`` Multivalue lists for ``[start_idx, end_idx]`` --
        instead of re-walking the whole tree once per index (calling the single
        accessor N times is O(N * whole_topology) and dominates a large-scale
        membership check). Returns the pairs in ascending session order; each
        ``peer_ip`` is the IXIA-side neighbor address, ``dut_ip`` the DUT-side
        address the peer points at.
        """
        if start_idx < 1 or end_idx < start_idx:
            raise ValueError(
                f"require 1 <= start_idx <= end_idx; got [{start_idx}, {end_idx}]"
            )
        peers = self.find_bgp_peers(regex, ignore_case)
        if not peers:
            raise ValueError(f"No BGP peer matches regex {regex!r}")
        peer = peers[0]
        dut_ips = list(peer.DutIp.Values)
        ip_stack = peer.parent
        peer_ips = list(ip_stack.Address.Values)
        if end_idx > len(dut_ips) or end_idx > len(peer_ips):
            raise ValueError(
                f"session range [{start_idx}, {end_idx}] out of range for peer "
                f"{peer.Name!r}: {len(peer_ips)} session address(es), "
                f"{len(dut_ips)} DUT IP(s)"
            )
        pairs = [
            (peer_ips[i - 1], dut_ips[i - 1]) for i in range(start_idx, end_idx + 1)
        ]
        self.logger.info(
            f"Resolved {len(pairs)} BGP session address(es) of {peer.Name!r} "
            f"range [{start_idx}, {end_idx}] in ONE walk"
        )
        return pairs

    def find_bgp_ipv6_peer(self, port_identifier: str) -> t.Optional["BgpIpv6Peer"]:
        """Finds the BGP peer in the IXIA setup"""
        ipv6 = self.find_ipv6(port_identifier)
        if not ipv6:
            return
        bgp_peer = ipv6.BgpIpv6Peer.find(
            Name=DESIRED_BGP_V6_PEER_NAME.format(port_identifier=port_identifier)
        )
        if bgp_peer:
            return bgp_peer[0]

    def restart_bgp_peers(self, regexes: t.Optional[t.List[str]] = None) -> None:
        bgp_peers_to_restart = []
        all_bgp_peers = self.find_bgp_peers()
        if regexes:
            for bgp_peer in all_bgp_peers:
                for regex in regexes:
                    if re.match(regex, bgp_peer.Name):
                        bgp_peers_to_restart.append(bgp_peer)
        else:
            bgp_peers_to_restart = all_bgp_peers
        self.logger.info(
            f"Restarting BGP peers {[bgp_peer.Name for bgp_peer in bgp_peers_to_restart]} as requested by the user."
        )
        for bgp_peer in bgp_peers_to_restart:
            bgp_peer.Stop(SessionIndices=f"1-{bgp_peer.Count}")
            bgp_peer.Start(SessionIndices=f"1-{bgp_peer.Count}")

    def get_bgp_session_addresses(self, regex: str) -> t.List[str]:
        """IXIA-side session addresses of every BGP peer whose name matches ``regex``."""
        return [
            str(ip_address(address))
            for bgp_peer in self.find_bgp_peers(regex)
            for address in bgp_peer.parent.Address.Values
        ]

    def restart_bgp_sessions(
        self, regex: str, peer_addresses: t.Collection[str]
    ) -> t.Dict[str, t.List[int]]:
        """Stop then start only the sessions at ``peer_addresses``.

        ``restart_bgp_peers`` bounces every session on a peer object; this
        restarts just the listed indices so established siblings on the same
        object keep their uptime. Returns the 1-based indices restarted per peer
        name; addresses no matching peer emulates are ignored.
        """
        wanted = {ip_address(address) for address in peer_addresses}
        restarted: t.Dict[str, t.List[int]] = {}
        for bgp_peer in self.find_bgp_peers(regex):
            indices = [
                index
                for index, address in enumerate(bgp_peer.parent.Address.Values, 1)
                if ip_address(address) in wanted
            ]
            if not indices:
                continue
            session_indices = _bgp_session_indices_spec(indices)
            bgp_peer.Stop(SessionIndices=session_indices)
            bgp_peer.Start(SessionIndices=session_indices)
            restarted[bgp_peer.Name] = indices
        self.logger.info(f"Restarted BGP sessions {restarted} matching {regex!r}")
        return restarted

    def find_ipv6s(
        self, regex: t.Optional[str] = None, ignore_case: bool = False
    ) -> t.List["Ipv6"]:
        """Finds all the IPv6 objects in the IXIA setup"""
        ipv6s = []
        topologies = self.ixnetwork.Topology.find()

        for topology in topologies:
            for device_group in topology.DeviceGroup.find():
                for ethernet in device_group.Ethernet.find():
                    for ipv6 in ethernet.Ipv6.find():
                        ipv6s.append(ipv6)

        matched_ipv6s = []
        if regex:
            matched_ipv6s = [
                ipv6
                for ipv6 in ipv6s
                if re.search(regex, ipv6.Name, re.IGNORECASE if ignore_case else 0)
            ]

        return matched_ipv6s

    def find_ipv4s(
        self, regex: t.Optional[str] = None, ignore_case: bool = False
    ) -> t.List["Ipv4"]:
        """Finds all the IPv4 objects in the IXIA setup"""
        ipv4s = []
        topologies = self.ixnetwork.Topology.find()
        for topology in topologies:
            for device_group in topology.DeviceGroup.find():
                for ethernet in device_group.Ethernet.find():
                    for ipv4 in ethernet.Ipv4.find():
                        ipv4s.append(ipv4)
        if regex:
            ipv4s = [
                ipv4
                for ipv4 in ipv4s
                if re.search(regex, ipv4.Name, re.IGNORECASE if ignore_case else 0)
            ]
        return ipv4s

    def find_ipv6(self, port_identifier: str) -> t.Optional["Ipv6"]:
        topology = self.ixnetwork.Topology.find(
            Name=DESIRED_TOPOLOGY_NAME.format(port_identifier=port_identifier)
        )
        if not topology:
            self.logger.debug(f"Unable to find topology for the port {port_identifier}")
            return
        device_group = topology.DeviceGroup.find(
            Name=DESIRED_DEVICE_GROUP_NAME.format(port_identifier=port_identifier)
        )
        if not device_group:
            self.logger.debug(
                f"Unable to find device group for the port {port_identifier}"
            )
            return
        ethernet = device_group.Ethernet.find(
            Name=DESIRED_ETHERNET_NAME.format(port_identifier=port_identifier)
        )
        if not ethernet:
            self.logger.debug(f"Unable to find ethernet for the port {port_identifier}")
            return
        ipv6 = ethernet.Ipv6.find(
            Name=DESIRED_IPV6_NAME.format(port_identifier=port_identifier)
        )
        return ipv6

    def create_ptp_setup(
        self,
    ) -> None:
        ptp_configs = none_throws(self.ixia_config).ptp_configs
        if not ptp_configs:
            self.logger.info(
                "[GLOBAL] PTP config(s) is not provided. Skipping PTP setup."
            )
            return
        for ptp_config in ptp_configs:
            server_vport_index = self.vport_indices[
                self.get_port_identifier(ptp_config.server_endpoint.name)
            ]
            server_device_group_index = server_vport_index.device_group_indices[
                ptp_config.server_endpoint.device_group_index
            ]
            server_ipv6_obj = none_throws(server_device_group_index.ipv6)
            self.create_ptp_stack(
                server_device_group_index.device_group.Name,
                ipv6=server_ipv6_obj,
                role="master",  # server
                communication_mode=ptp_config.communication_mode,
                step_mode=ptp_config.step_mode,
            )
            server_multiplier = server_device_group_index.device_group.Multiplier
            for client_endpoint in ptp_config.client_endpoints:
                client_vport_index = self.vport_indices[
                    self.get_port_identifier(client_endpoint.name)
                ]
                client_device_group_index = client_vport_index.device_group_indices[
                    client_endpoint.device_group_index
                ]
                client_ipv6_obj = none_throws(client_device_group_index.ipv6)
                server_address = server_ipv6_obj.Address
                server_address.Pattern
                server_starting_ip = server_address._properties["counter"]["start"]
                server_increment_ip = server_address._properties["counter"]["step"]
                client_multiplier = client_device_group_index.device_group.Multiplier
                # When slave count > master count, use round-robin assignment
                # so that slaves wrap around to available masters
                server_ip_list = None
                if client_multiplier > server_multiplier:
                    start_ip = ipaddress.IPv6Address(server_starting_ip)
                    step_int = int(ipaddress.IPv6Address(server_increment_ip))
                    server_ip_list = [
                        str(start_ip + (i % server_multiplier) * step_int)
                        for i in range(client_multiplier)
                    ]
                    self.logger.info(
                        f"[PTP] Client multiplier ({client_multiplier}) > server multiplier "
                        f"({server_multiplier}), using round-robin master IP assignment"
                    )
                self.create_ptp_stack(
                    client_device_group_index.device_group.Name,
                    ipv6=client_ipv6_obj,
                    role="slave",  # client
                    communication_mode=ptp_config.communication_mode,
                    step_mode=ptp_config.step_mode,
                    server_starting_ip=server_starting_ip,
                    server_increment_ip=server_increment_ip,
                    server_ip_list=server_ip_list,
                )

    def create_ptp_stack(
        self,
        device_group_name: str,
        ipv6: "Ipv6",
        role: str,
        communication_mode: ixia_types.PTPCommunicationMode,
        step_mode: ixia_types.PTPStepMode,
        server_starting_ip: t.Optional[str] = None,
        server_increment_ip: t.Optional[str] = None,
        server_ip_list: t.Optional[t.List[str]] = None,
    ) -> None:
        communication_mode_str = ixia_types.PTP_COMMUNICATION_MODE_MAP[
            communication_mode
        ]
        step_mode_str = ixia_types.PTP_STEP_MODE_MAP[step_mode]
        self.logger.info(
            f"[{device_group_name}] Creating PTP stack with the configurations: role = {role}, "
            f"communication mode = {communication_mode_str}, step mode = {step_mode_str}"
        )
        desired_ipv6_ptp_name: str = DESIRED_IPV6_PTP_NAME.format(
            port_identifier=device_group_name
        )
        if ipv6.Ptp.find(Name=desired_ipv6_ptp_name):
            self.logger.info(
                f"[{device_group_name}] PTP stack {desired_ipv6_ptp_name} already exists"
            )
            return
        ptp = ipv6.Ptp.add(Name=desired_ipv6_ptp_name)
        ptp.CommunicationMode.Single(communication_mode_str)
        ptp.StepMode.Single(step_mode_str)
        ptp.Role.Single(role)
        if server_ip_list:
            ptp.MasterIpv6Address.ValueList(server_ip_list)
        elif server_starting_ip and server_increment_ip:
            ptp.MasterIpv6Address.Increment(
                start_value=server_starting_ip,
                step_value=server_increment_ip,
            )
        self.logger.info(
            f"{device_group_name} Successfully created a new PTP stack {desired_ipv6_ptp_name}"
        )

    def configure_ixia_chassis(self):
        """
        Configure Ixia chassis with primary chassis as master and others in daisy chain topology.
        """
        # Single-chassis test (typical OSS case where the IxNetwork
        # API server is a separate Linux box not on a chassis IP):
        # daisy-chain configuration is meaningless. The existing
        # fall-through below would try to add primary_chassis_ip as
        # a chassis, which hangs forever in "polling" state when
        # primary_chassis_ip is just the API server. An explicit
        # ixia_primary_chassis is a real chassis, so it always gets chained.
        chassis_ips_in_use = {
            port_config.phy_port_config.chassis_ip
            for port_config in none_throws(self.ixia_config).port_configs
        }
        if not self.ixia_primary_chassis and len(chassis_ips_in_use) <= 1:
            return
        primary_chassis_address = none_throws(
            self.ixia_primary_chassis or self.primary_chassis_ip
        )
        if not string_is_ip(primary_chassis_address):
            primary_chassis_address = get_ipv6_for_host(
                primary_chassis_address
            ) or socket.gethostbyname(primary_chassis_address)  # @nolint PATTERNLINT(python-dns-deps)
        primary_chassis_ip = ipaddress.ip_address(primary_chassis_address)
        physical_chassis_ips = {
            ipaddress.ip_address(address) for address in chassis_ips_in_use
        }
        # RestPy creates fresh wrappers on iteration; compare remote identities,
        # and keep the cable clock primary independent of the REST API endpoint.
        all_chassis = list(self.ixnetwork.AvailableHardware.Chassis.find())
        def find_clock_primary(chassis_records, allow_missing: bool = False):
            candidates = [
                chassis
                for chassis in chassis_records
                if ipaddress.ip_address(chassis.Hostname)
                in physical_chassis_ips | {primary_chassis_ip}
            ]
            primary_flags = [getattr(chassis, "IsPrimary", None) for chassis in candidates]
            if not any(isinstance(flag, bool) for flag in primary_flags):
                return None
            clock_primaries = [
                chassis
                for chassis, flag in zip(candidates, primary_flags)
                if flag is True
            ]
            # An explicit clock chassis without test ports may not have been
            # connected yet. Bootstrap it without forcing port ownership, then
            # validate the refreshed cable flags before changing clock settings.
            if (
                allow_missing
                and primary_chassis_ip not in physical_chassis_ips
                and all(flag is False for flag in primary_flags)
                and not any(
                    ipaddress.ip_address(chassis.Hostname) == primary_chassis_ip
                    for chassis in candidates
                )
            ):
                return None
            if not all(isinstance(flag, bool) for flag in primary_flags) or len(
                clock_primaries
            ) != 1:
                raise ValueError("Unable to identify a unique physical clock primary")
            return clock_primaries[0]

        if self.ixia_primary_chassis:
            clock_primary = None
        else:
            clock_primary = find_clock_primary(all_chassis, allow_missing=True)
        if clock_primary is not None:
            primary_chassis_address = clock_primary.Hostname
            primary_chassis_ip = ipaddress.ip_address(primary_chassis_address)
        vport = None
        if self.ixia_primary_chassis and not any(
            ipaddress.ip_address(chassis.Hostname) == primary_chassis_ip
            for chassis in all_chassis
        ):
            self._add_chassis(primary_chassis_address)
            all_chassis = list(self.ixnetwork.AvailableHardware.Chassis.find())
        elif not self.ixia_primary_chassis and primary_chassis_ip not in physical_chassis_ips:
            self.logger.info(
                "Unable to locate any ports from the Ixia configuration that are associated "
                "with the primary chassis."
            )
            if self.ixia_primary_chassis:
                self._add_chassis(primary_chassis_address)
            else:
                portmap_assistant = self.session.PortMapAssistant()
                # attempt to connect to at least one vport on the primary chassis
                vport = portmap_assistant.Map(
                    IpAddress=primary_chassis_address,
                    CardId=1,
                    PortId=100,  # an arbitrary port id
                    Name="DO_NOT_USE",
                )
                portmap_assistant.Connect(ForceOwnership=False)
            all_chassis = list(self.ixnetwork.AvailableHardware.Chassis.find())
            clock_primary = find_clock_primary(all_chassis)
            if clock_primary is not None:
                primary_chassis_address = clock_primary.Hostname
                primary_chassis_ip = ipaddress.ip_address(primary_chassis_address)
        primary_chassis = next(
            (
                chassis
                for chassis in all_chassis
                if ipaddress.ip_address(chassis.Hostname) == primary_chassis_ip
            ),
            None,
        )
        # restpy builds a new object per iteration, so compare by address.
        secondary_chassis = [
            chassis
            for chassis in all_chassis
            if ipaddress.ip_address(chassis.Hostname) in physical_chassis_ips
            and ipaddress.ip_address(chassis.Hostname) != primary_chassis_ip
        ]
        if not primary_chassis:
            raise ValueError(f"Primary chassis {primary_chassis_address} is not found")
        primary_chassis.PrimaryChassis = ""
        primary_chassis.SequenceId = 1
        primary_chassis.ChainTopology = "daisy"
        for sequence_id, chassis in enumerate(secondary_chassis, start=2):
            chassis.PrimaryChassis = primary_chassis.Hostname
            chassis.SequenceId = sequence_id
        if vport:
            vport.remove()
        self.logger.info(
            f"[IXIA] Chassis chain: primary={primary_chassis.Hostname}, "
            f"secondaries={[chassis.Hostname for chassis in secondary_chassis]}"
        )

    def _add_chassis(self, chassis_address: str, timeout_s: int = 120) -> None:
        ixnetwork = t.cast("IxnIxnetwork", self.ixnetwork)
        chassis = ixnetwork.AvailableHardware.Chassis.add(Hostname=chassis_address)
        deadline = time.monotonic() + timeout_s
        with self.request_deadline(timeout_s, phase="explicit_primary_chassis_ready"):
            while chassis.refresh().State != "ready":
                if time.monotonic() >= deadline:
                    raise IxiaSetupError(
                        f"Chassis {chassis_address} did not become ready within {timeout_s}s (state={chassis.State})"
                    )
                time.sleep(min(3, max(0, deadline - time.monotonic())))

    @external_api
    @require_traffic_item
    def enable_traffic(
        self,
        regexes: t.Optional[t.List[str]] = None,
        enable: bool = True,
        apply_changes: bool = True,
    ) -> None:
        """
        Enable or disable traffic items that match the given regexes.
        When enable=True and regexes are provided, non-matching items are
        explicitly disabled so that only the selected items run.
        Args:
            regexes (List[str], t.optional): Regexes of traffic items to enable/disable. Defaults to None.
            enable (bool, t.optional): Whether to enable or disable traffic items. Defaults to True.
            apply_changes: Whether to apply the traffic configuration immediately.
        """
        all_traffic_items = self.ixnetwork.Traffic.TrafficItem.find()
        name_to_traffic_item = {item.Name: item for item in all_traffic_items}
        if regexes is None:
            traffic_items = list(name_to_traffic_item.values())
        else:
            traffic_items = []
            for name, item in name_to_traffic_item.items():
                for regex in regexes:
                    if re.match(regex, name):
                        traffic_items.append(item)
                        break  # Avoid adding same item multiple times
        matched_names = {ti.Name for ti in traffic_items}
        for traffic_item in traffic_items:
            traffic_item.Enabled = enable
        # When enabling selected items, explicitly disable non-matching items
        # so that only the requested traffic items run.
        if enable and regexes is not None:
            non_matching = [
                item
                for name, item in name_to_traffic_item.items()
                if name not in matched_names
            ]
            for traffic_item in non_matching:
                traffic_item.Enabled = False
            if non_matching:
                self.logger.info(
                    f"Disabled non-matching traffic item(s) "
                    f"{[ti.Name for ti in non_matching]}"
                )
        action = "enabled" if enable else "disabled"
        self.logger.info(
            f"Successfully {action} traffic item(s) {[traffic_item.Name for traffic_item in traffic_items]}"
        )
        if apply_changes:
            self.apply_traffic()

    def configure_line_rate(
        self,
        config_element: "ConfigElement",
        line_rate: t.Optional[int] = None,
        line_rate_type: t.Optional[ixia_types.RateType] = None,
    ) -> None:
        """
        Configure line rate for the given traffic items
        """
        config_element.FrameRate.update(
            Type=ixia_types.RATE_TYPE_MAP[line_rate_type] if line_rate_type else None,
            Rate=line_rate if line_rate else None,
        )

    @require_traffic_item
    def apply_traffic(self) -> None:
        # IxNetwork's Traffic.Apply() returns HTTP 400 BadRequestError
        # ("Error in L2/L3 Traffic Apply") when invoked with all traffic
        # items disabled — the per-item .Enabled=False setter has already
        # committed the disable state, so Apply() has nothing to roll up.
        # Skip the call in that case rather than swallowing a broad
        # Exception, so any future real failure of Apply() propagates.
        if not any(ti.Enabled for ti in self.ixnetwork.Traffic.TrafficItem.find()):
            self.logger.debug(
                "apply_traffic: no enabled traffic items — skipping Traffic.Apply()"
            )
            return
        self._apply_traffic_with_retry()

    # IxNetwork occasionally rejects an Apply with a bare "Error in L2/L3
    # Traffic Apply" and no AppErrors, on traffic items identical to ones it
    # applied cleanly in the previous iteration.
    # start_traffic already retries, but prepare_traffic and enable_traffic
    # call Apply directly, so a single rejection there fails the playbook.
    #
    # A rejection whose AppErrors say a destination MAC did not resolve (a link
    # flap can drop the gateway resolution and nothing redoes it) fails the same
    # way on every identical retry, since the streams were generated without
    # that destination. Those retries resend ARP/NS and regenerate first.
    def _apply_traffic_with_retry(self) -> None:
        for attempt in range(1, _TRAFFIC_APPLY_MAX_ATTEMPTS + 1):
            try:
                self.ixnetwork.Traffic.Apply()
                return
            except BadRequestError as error:
                if attempt == _TRAFFIC_APPLY_MAX_ATTEMPTS:
                    raise
                try:
                    traffic_running = self.is_traffic_running()
                except Exception:
                    traffic_running = True
                if (
                    not traffic_running
                    and self._apply_failed_on_unresolved_destinations()
                ):
                    self.logger.warning(
                        f"Traffic Apply attempt {attempt}/"
                        f"{_TRAFFIC_APPLY_MAX_ATTEMPTS} rejected on unresolved "
                        f"destination MACs ({error}); resending ARP/NS and "
                        "regenerating traffic items"
                    )
                    # A failed recovery step only costs this attempt; the next
                    # Apply surfaces the real rejection.
                    try:
                        self._send_arp_and_ns()
                        time.sleep(_DESTINATION_RESOLUTION_SETTLE_SECONDS)
                        self._generate_traffic_items()
                    except Exception as recovery_error:
                        self.logger.warning(
                            "Resolving destinations before the next Traffic "
                            f"Apply failed (non-fatal): {recovery_error}"
                        )
                else:
                    self.logger.warning(
                        f"Traffic Apply attempt {attempt}/"
                        f"{_TRAFFIC_APPLY_MAX_ATTEMPTS} rejected ({error}); "
                        "retrying"
                    )
                    time.sleep(_TRAFFIC_APPLY_RETRY_DELAY_SECONDS)

    def _generate_traffic_items(self) -> None:
        # Not regenerate_traffic_items: it stops and restarts running traffic,
        # and its start_traffic re-enters apply_traffic from inside this retry.
        # Enabled items only: generating a disabled item resets its settings.
        for traffic_item in self.get_traffic_items():
            if traffic_item.Enabled:
                traffic_item.Generate()

    def _apply_failed_on_unresolved_destinations(self) -> bool:
        # Only the newest entry: older ones may be unrelated leftovers.
        errors = self._recent_ixia_server_errors()
        return (
            bool(errors) and _UNRESOLVED_DESTINATION_ERROR_MARKER in errors[-1].lower()
        )

    def has_traffic_items(self) -> bool:
        try:
            return bool(self.ixnetwork.Traffic.TrafficItem.find())
        except Exception:
            return False

    @external_api
    def set_bgp_local_preference(
        self,
        local_preference: int,
        network_group_regex: t.Optional[str] = None,
        prefix_pool_regex: t.Optional[str] = None,
    ) -> None:
        """Sets the BGP local preference for network groups matching the given regex criteria.

        Args:
            local_preference: Integer value for the local preference to be set.
            network_group_regex: Regular expression to match network group names.
            prefix_pool_regex: Regular expression to match prefix pool names.
        """
        assert network_group_regex or prefix_pool_regex, (
            "At least one of network_group_regex or prefix_pool_regex must be provided"
        )

        self.logger.info(f"Prefix pool regex provided: {prefix_pool_regex}")
        self.logger.info(f"Network group regex provided: {network_group_regex}")

        prefix_pools = self.get_prefix_pools_by_regexes(
            network_group_regex, prefix_pool_regex
        )
        self.logger.info(f"Prefix pools found: {prefix_pools}")
        if not prefix_pools:
            self.logger.warning("No prefix pools found to set BGP local preference")

        for prefix_pool in prefix_pools:
            bgp_ip_route_property: "BgpIPRouteProperty" = (
                (prefix_pool.BgpIPRouteProperty.find())
                if _is_ipv4_prefix_pool(prefix_pool)
                else prefix_pool.BgpV6IPRouteProperty.find()
            )[0]

            # Enable local preference and set the value
            bgp_ip_route_property.EnableLocalPreference.Single(True)
            bgp_ip_route_property.LocalPreference.Single(local_preference)

            self.logger.info(
                f"Successfully set the BGP local preference to {local_preference} "
                f"for prefix pool {prefix_pool.Name}"
            )
        self.apply_changes()

    @external_api
    def get_device_groups_by_port_and_interface(
        self, hostname: str, interface: str
    ) -> t.List["DeviceGroup"]:
        """
        Find device groups by hostname and interface.

        Args:
            hostname: Hostname of the device
            interface: Interface name

        Returns:
            List of device groups in the matching topology
        """
        port_identifier = self.get_port_identifier(f"{hostname}:{interface}")
        topology_name = DESIRED_TOPOLOGY_NAME.format(port_identifier=port_identifier)

        self.logger.info(f"Looking for topology with name: {topology_name}")

        # Find the topology with the given name
        topology = self.ixnetwork.Topology.find(Name=topology_name)

        if not topology:
            self.logger.warning(f"Could not find topology with name: {topology_name}")
            return []

        # Get device groups from the topology
        device_groups = topology.DeviceGroup.find()

        if not device_groups:
            self.logger.warning(f"No device groups found in topology: {topology_name}")
            return []

        self.logger.info(
            f"Found {len(device_groups)} device groups in topology {topology_name}"
        )
        return device_groups

    @external_api
    def update_device_group_multipliers_by_port(
        self, hostname: str, interface: str, multiplier: int
    ) -> None:
        """
        Update the multiplier for device groups in the topology for the specified port.

        Args:
            hostname: Hostname of the device
            interface: Interface name
            multiplier: New multiplier value to set
        """
        device_groups = self.get_device_groups_by_port_and_interface(
            hostname, interface
        )

        if not device_groups:
            self.logger.warning(
                f"No device groups found to update multipliers for {hostname}:{interface}"
            )
            return

        # Update multiplier for all device groups
        for dg in device_groups:
            self.logger.info(
                f"Setting multiplier to {multiplier} for device group {dg.Name}"
            )
            dg.Multiplier = multiplier

        # Apply the changes
        self.apply_changes()

        self.logger.info(
            f"Successfully updated multipliers for device groups in topology for {hostname}:{interface}"
        )

    @staticmethod
    def _partitioned_prefix_geometry(
        *,
        starting_prefix: str,
        prefix_length: int,
        peer_count: int,
        total_prefix_count: int,
    ) -> t.Tuple[int, str, t.Tuple[str, ...], t.Tuple[str, ...]]:
        """Return per-peer count, IXIA stride, starts, and lasts."""
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value <= 0
            for value in (peer_count, total_prefix_count)
        ):
            raise ValueError(
                "peer_count and total_prefix_count must be positive integers"
            )
        if total_prefix_count % peer_count:
            raise ValueError(
                f"total_prefix_count={total_prefix_count} must be divisible by "
                f"peer_count={peer_count}"
            )

        start = ipaddress.ip_address(starting_prefix)
        if (
            isinstance(prefix_length, bool)
            or not isinstance(prefix_length, int)
            or not 0 <= prefix_length <= start.max_prefixlen
        ):
            raise ValueError(
                f"prefix_length={prefix_length} is invalid for {starting_prefix}"
            )
        network = ipaddress.ip_network(f"{start}/{prefix_length}", strict=False)
        if start != network.network_address:
            raise ValueError(
                f"starting_prefix={starting_prefix} is not /{prefix_length} aligned"
            )

        prefixes_per_peer = total_prefix_count // peer_count
        prefix_span = 1 << (start.max_prefixlen - prefix_length)
        peer_stride = prefixes_per_peer * prefix_span
        last_address = int(start) + total_prefix_count * prefix_span - 1
        if last_address > (1 << start.max_prefixlen) - 1:
            raise ValueError(
                f"{total_prefix_count} /{prefix_length} prefixes starting at "
                f"{starting_prefix} exceed the address family"
            )

        address_type = type(start)
        starts = tuple(
            str(address_type(int(start) + peer_index * peer_stride))
            for peer_index in range(peer_count)
        )
        lasts = tuple(
            str(
                address_type(
                    int(start)
                    + peer_index * peer_stride
                    + (prefixes_per_peer - 1) * prefix_span
                )
            )
            for peer_index in range(peer_count)
        )
        return prefixes_per_peer, str(address_type(peer_stride)), starts, lasts

    def _find_partitioned_bgp_prefix_target(
        self,
        *,
        hostname: str,
        interface: str,
        prefix_pool_regex: str,
        ipv6: bool,
    ) -> t.Tuple[t.Any, t.Any, t.Any]:
        """Resolve exactly one prefix pool and its owning groups."""
        try:
            pattern = re.compile(prefix_pool_regex)
        except re.error as error:
            raise ValueError(
                f"invalid prefix_pool_regex={prefix_pool_regex!r}: {error}"
            ) from error

        matches = []
        for device_group in self.get_device_groups_by_port_and_interface(
            hostname, interface
        ):
            for network_group in device_group.NetworkGroup.find():
                pools = (
                    network_group.Ipv6PrefixPools.find()
                    if ipv6
                    else network_group.Ipv4PrefixPools.find()
                )
                matches.extend(
                    (device_group, network_group, pool)
                    for pool in pools
                    if pattern.fullmatch(str(pool.Name))
                )

        names = [
            f"{device_group.Name}/{network_group.Name}/{pool.Name}"
            for device_group, network_group, pool in matches
        ]
        self.logger.info(
            f"Partitioned BGP prefix target matches for {hostname}:{interface}: "
            f"{names}"
        )
        if len(matches) != 1:
            raise ValueError(
                f"prefix_pool_regex={prefix_pool_regex!r} matched {len(matches)} "
                f"pools on {hostname}:{interface}; expected exactly one: {names}"
            )
        return matches[0]

    @staticmethod
    def _partitioned_bgp_multivalue_values(
        field: t.Any,
        *,
        label: str,
    ) -> t.Tuple[t.Any, ...]:
        raw_values = getattr(field, "Values", field)
        if raw_values is None:
            raise ValueError(f"{label} returned no values")
        if isinstance(raw_values, (str, bytes)):
            return (raw_values,)
        try:
            return tuple(raw_values)
        except TypeError as error:
            raise ValueError(f"{label} must be an iterable of values") from error

    @staticmethod
    def _read_partitioned_bgp_prefix_geometry(
        target: t.Tuple[t.Any, t.Any, t.Any],
    ) -> t.Dict[str, t.Any]:
        device_group, network_group, pool = target
        for obj in (device_group, network_group, pool):
            refresh = getattr(obj, "refresh", None)
            if callable(refresh):
                refresh()
        return {
            "device_group_name": str(device_group.Name),
            "device_group_multiplier": int(device_group.Multiplier),
            "network_group_name": str(network_group.Name),
            "network_group_multiplier": int(network_group.Multiplier or 1),
            "prefix_pool_name": str(pool.Name),
            "prefix_pool_count": int(pool.Count),
            "prefixes_per_peer": int(pool.NumberOfAddresses),
            "starts": tuple(
                str(ipaddress.ip_address(str(value)))
                for value in Ixia._partitioned_bgp_multivalue_values(
                    pool.NetworkAddress,
                    label=f"{pool.Name} NetworkAddress",
                )
            ),
            "lasts": tuple(
                str(ipaddress.ip_address(str(value)))
                for value in Ixia._partitioned_bgp_multivalue_values(
                    pool.LastNetworkAddress,
                    label=f"{pool.Name} LastNetworkAddress",
                )
            ),
            "prefix_lengths": tuple(
                int(value)
                for value in Ixia._partitioned_bgp_multivalue_values(
                    pool.PrefixLength,
                    label=f"{pool.Name} PrefixLength",
                )
            ),
        }

    @staticmethod
    def _assert_partitioned_bgp_prefix_geometry(
        observed: t.Mapping[str, t.Any],
        *,
        peer_count: int,
        prefixes_per_peer: int,
        starts: t.Tuple[str, ...],
        lasts: t.Tuple[str, ...],
        prefix_length: int,
    ) -> None:
        expected = {
            "device_group_multiplier": peer_count,
            "network_group_multiplier": 1,
            "prefix_pool_count": peer_count,
            "prefixes_per_peer": prefixes_per_peer,
            "starts": starts,
            "lasts": lasts,
        }
        mismatches: dict[str, tuple[object, object]] = {
            key: (value, observed.get(key))
            for key, value in expected.items()
            if observed.get(key) != value
        }
        prefix_lengths = tuple(observed.get("prefix_lengths", ()))
        if not prefix_lengths or any(value != prefix_length for value in prefix_lengths):
            mismatches["prefix_lengths"] = (
                (prefix_length,),
                prefix_lengths,
            )
        if mismatches:
            raise ValueError(
                "partitioned BGP prefix geometry readback mismatch: "
                f"{mismatches}"
            )

    @external_api
    def configure_partitioned_bgp_prefixes_by_port(
        self,
        *,
        hostname: str,
        interface: str,
        peer_count: int,
        total_prefix_count: int,
        prefix_pool_regex: str,
        starting_prefix: str,
        prefix_length: int,
        restart_protocols: bool = True,
    ) -> t.Dict[str, t.Any]:
        """Install one disjoint, equal prefix partition per BGP peer.

        Protocols are stopped before any non-on-the-fly property changes. The
        device-group multiplier, per-peer prefix count, and per-peer start
        stride are staged together, applied once, and verified through a fresh
        lookup before protocols may restart.
        """
        (
            prefixes_per_peer,
            prefix_step,
            expected_starts,
            expected_lasts,
        ) = self._partitioned_prefix_geometry(
            starting_prefix=starting_prefix,
            prefix_length=prefix_length,
            peer_count=peer_count,
            total_prefix_count=total_prefix_count,
        )
        ipv6 = ipaddress.ip_address(starting_prefix).version == 6

        with self.mutation_transaction():
            self.stop_protocols_and_wait()
            target = self._find_partitioned_bgp_prefix_target(
                hostname=hostname,
                interface=interface,
                prefix_pool_regex=prefix_pool_regex,
                ipv6=ipv6,
            )
            device_group, network_group, pool = target
            baseline = self._read_partitioned_bgp_prefix_geometry(target)
            network_address_snapshot = IxiaPatternSnapshot.capture(
                pool.NetworkAddress,
                f"{pool.Name} NetworkAddress",
            )
            if int(network_group.Multiplier or 1) != 1:
                raise ValueError(
                    f"{network_group.Name} must use compact multiplier=1; got "
                    f"{network_group.Multiplier}"
                )

            try:
                device_group.Multiplier = peer_count
                pool.NumberOfAddresses = prefixes_per_peer
                pool.NetworkAddress.Increment(
                    start_value=str(ipaddress.ip_address(starting_prefix)),
                    step_value=prefix_step,
                )
                self.apply_changes()
                fresh_target = self._find_partitioned_bgp_prefix_target(
                    hostname=hostname,
                    interface=interface,
                    prefix_pool_regex=prefix_pool_regex,
                    ipv6=ipv6,
                )
                observed = self._read_partitioned_bgp_prefix_geometry(fresh_target)
                self._assert_partitioned_bgp_prefix_geometry(
                    observed,
                    peer_count=peer_count,
                    prefixes_per_peer=prefixes_per_peer,
                    starts=expected_starts,
                    lasts=expected_lasts,
                    prefix_length=prefix_length,
                )
            except Exception as error:
                try:
                    rollback_target = self._find_partitioned_bgp_prefix_target(
                        hostname=hostname,
                        interface=interface,
                        prefix_pool_regex=prefix_pool_regex,
                        ipv6=ipv6,
                    )
                    rollback_device_group, _rollback_network_group, rollback_pool = (
                        rollback_target
                    )
                    rollback_device_group.Multiplier = baseline[
                        "device_group_multiplier"
                    ]
                    rollback_pool.NumberOfAddresses = baseline["prefixes_per_peer"]
                    network_address_snapshot.restore(rollback_pool.NetworkAddress)
                    self.apply_changes()
                    restored = self._read_partitioned_bgp_prefix_geometry(
                        self._find_partitioned_bgp_prefix_target(
                            hostname=hostname,
                            interface=interface,
                            prefix_pool_regex=prefix_pool_regex,
                            ipv6=ipv6,
                        )
                    )
                    if restored != baseline:
                        raise ValueError(
                            f"rollback readback mismatch: expected={baseline}, "
                            f"observed={restored}"
                        )
                except Exception as rollback_error:
                    error.add_note(
                        "partitioned BGP prefix rollback also failed: "
                        f"{type(rollback_error).__name__}: {rollback_error}"
                    )
                    raise error from rollback_error
                raise

            if restart_protocols:
                self.start_protocols()

        return {
            **observed,
            "total_prefix_count": total_prefix_count,
            "prefix_step": prefix_step,
        }

    @external_api
    def update_prefix_counts_by_port(
        self,
        hostname: str,
        interface: str,
        prefix_count: int,
        network_group_multiplier: t.Optional[int] = None,
        protocols_already_stopped: bool = False,
    ) -> None:
        """
        Update the prefix counts and optionally the network group multiplier for the specified port.

        Args:
            hostname: Hostname of the device
            interface: Interface name
            prefix_count: New prefix count value to set
            network_group_multiplier: Optional multiplier to set for network groups
            protocols_already_stopped: Skip the internal stop/start cycle when
                the caller owns a larger stopped-protocol configuration window.
        """
        device_groups = self.get_device_groups_by_port_and_interface(
            hostname, interface
        )

        if not device_groups:
            self.logger.warning(
                f"No device groups found to update prefix counts for {hostname}:{interface}"
            )
            return

        # Update prefix counts for all network groups in all device groups
        for dg in device_groups:
            for network_group in dg.NetworkGroup.find():
                # Update network group multiplier if specified
                if (
                    network_group_multiplier is not None
                    and int(network_group.Multiplier) != network_group_multiplier
                ):
                    # Multiplier is not on-the-fly editable — IxNetwork rejects
                    # the change while the network group is started. A per-device
                    # -group stop did not reliably lift this, so stop all
                    # protocols synchronously, apply the multiplier, then restart
                    # (StartAllProtocols honors Enabled, so disabled groups stay
                    # down).
                    action = (
                        "protocols already stopped by caller"
                        if protocols_already_stopped
                        else "stopping all protocols"
                    )
                    self.logger.info(
                        f"Multiplier change {network_group.Multiplier} -> "
                        f"{network_group_multiplier} for {network_group.Name}; "
                        f"{action}"
                    )
                    # StopAllProtocols can return before the protocol state fully
                    # settles; wait so the network group has actually left the
                    # started state before the (non-on-the-fly) multiplier PATCH.
                    if not protocols_already_stopped:
                        self.stop_protocols_and_wait()
                    self.logger.info(
                        f"Setting multiplier to {network_group_multiplier} for network group {network_group.Name}"
                    )
                    network_group.Multiplier = network_group_multiplier
                    if not protocols_already_stopped:
                        self.logger.info(
                            f"Multiplier set for {network_group.Name}; starting all protocols"
                        )
                        self.start_protocols()

                # Update IPv6 prefix pools
                for ipv6_prefix_pool in network_group.Ipv6PrefixPools.find():
                    self.logger.info(
                        f"Setting IPv6 prefix count to {prefix_count} for network group {network_group.Name}"
                    )
                    ipv6_prefix_pool.NumberOfAddresses = prefix_count

                # Update IPv4 prefix pools
                for ipv4_prefix_pool in network_group.Ipv4PrefixPools.find():
                    self.logger.info(
                        f"Setting IPv4 prefix count to {prefix_count} for network group {network_group.Name}"
                    )
                    ipv4_prefix_pool.NumberOfAddresses = prefix_count

        # Apply the changes.
        self.apply_changes()

        self.logger.info(
            f"Successfully updated prefix counts and network group multipliers for topology {hostname}:{interface}"
        )

    @external_api
    def configure_same_prefixes_across_peers(
        self,
        hostname: str,
        interface: str,
        prefix_count: int,
        ipv4_prefix_start: str = "100.0.0.0",
        ipv4_prefix_step: str = "0.0.1.0",
        ipv6_prefix_start: str = "2001:db8:1::",
        ipv6_prefix_step: str = "0:0:1:0:0:0:0:0",
    ) -> None:
        """
        Configure IXIA to make all peers send the same prefixes using Custom() with increments.
        This is useful for ECMP testing where multiple peers advertise the same prefixes
        with different next-hops.

        Args:
            hostname: Hostname of the device
            interface: Interface name
            prefix_count: Number of prefixes each peer should advertise
            ipv4_prefix_start: Starting IPv4 prefix (default: "100.0.0.0")
            ipv4_prefix_step: IPv4 prefix increment step (default: "0.0.1.0")
            ipv6_prefix_start: Starting IPv6 prefix (default: "2001:db8:1::")
            ipv6_prefix_step: IPv6 prefix increment step (default: "0:0:1:0:0:0:0:0")
        Example:
            With prefix_count=10000 and 2 peers:
            - Peer 1: prefixes 2001:db8:1:: to 2001:db8:10000::, nexthop fe80::1
            - Peer 2: prefixes 2001:db8:1:: to 2001:db8:10000::, nexthop fe80::2
            (Same prefixes, different next-hops for ECMP)
        """
        device_groups = self.get_device_groups_by_port_and_interface(
            hostname, interface
        )

        if not device_groups:
            self.logger.warning(
                f"No device groups found to configure same prefixes for {hostname}:{interface}"
            )
            return

        self.logger.info(
            f"Configuring {prefix_count} same prefixes across all peers for {hostname}:{interface}"
        )

        for dg in device_groups:
            for network_group in dg.NetworkGroup.find():
                self.logger.info(
                    f"Configuring network group {network_group.Name} with Custom() method"
                )

                # Configure IPv6 prefix pools
                for ipv6_prefix_pool in network_group.Ipv6PrefixPools.find():
                    self.logger.info(
                        f"Setting IPv6 prefix pool with {prefix_count} prefixes using Custom() with increments"
                    )

                    # Use Custom() with increments to make all peers send the same prefixes
                    # increments=[("::", prefix_count, [])] means:
                    # - After prefix_count routes, increment by "::" (which is 0)
                    # - Result: All peers repeat the same prefix_count prefixes
                    ipv6_prefix_pool.NetworkAddress.Custom(
                        start_value=ipv6_prefix_start,
                        step_value="::",
                        increments=[(ipv6_prefix_step, prefix_count, [])],
                    )

                # Configure IPv4 prefix pools
                for ipv4_prefix_pool in network_group.Ipv4PrefixPools.find():
                    self.logger.info(
                        f"Setting IPv4 prefix pool with {prefix_count} prefixes using Custom() with increments"
                    )

                    # Use Custom() with increments to make all peers send the same prefixes
                    ipv4_prefix_pool.NetworkAddress.Custom(
                        start_value=ipv4_prefix_start,
                        step_value="0.0.0.0",
                        increments=[(ipv4_prefix_step, prefix_count, [])],
                    )

        time.sleep(10)

        # Apply the changes
        self.apply_changes()

        self.logger.info(
            f"Successfully configured same prefixes across all peers for {hostname}:{interface}"
        )

    @contextmanager
    def stat_view_snapshot(self, timeout_seconds: float = 600) -> t.Iterator[None]:
        if not 0 < timeout_seconds < float("inf"):
            raise ValueError("IXIA statistics timeout must be finite and positive")
        with (
            self.request_deadline(timeout_seconds, "IXIA statistics snapshot"),
            self._lifecycle_access(),
        ):
            remaining = self._request_deadline_state.deadline - time.monotonic()
            if remaining <= 0 or not self._snapshot_lock.acquire(
                timeout=min(remaining, threading.TIMEOUT_MAX)
            ):
                raise IxiaOperationTimeoutError(
                    "IXIA statistics snapshot admission expired",
                    deadline_expired=True,
                )
            try:
                with self._statistics_operation_scope():
                    yield
            finally:
                self._snapshot_lock.release()

    @contextmanager
    def _statistics_operation_scope(self) -> t.Iterator[None]:
        state = self._statistics_state
        if state is None:
            state = _StatisticsThreadState()
            self._statistics_state = state
        previous = state.operation
        operation = _StatisticsScope(
            previous, previous.epoch if previous is not None else _StatisticsEpoch()
        )
        state.operation = operation
        deadline = self._request_deadline_state
        no_replay = getattr(deadline, "no_replay", False)
        deadline.no_replay = True
        try:
            try:
                yield
                operation.epoch.require_settled()
            except BaseException as error:
                if operation.epoch.first_error is None:
                    operation.epoch.first_error = error
                fence = self._lifecycle_fence
                in_mutation = (
                    fence is not None and fence.worker_is_current
                ) or self._mutation_transaction_active.is_set()
                if operation.dispatched and (
                    operation.epoch.has_unfinished_work() or in_mutation
                ):
                    self.retain_lifecycle(
                        f"IXIA statistics left an unfinished mutation ({type(error).__name__})",
                        statistics_only=not in_mutation,
                    )
                raise
        finally:
            state.operation = previous
            deadline.no_replay = no_replay

    def _send_statistics_transport(
        self,
        send: t.Callable[..., t.Any],
        args: tuple[t.Any, ...],
        kwargs: dict[str, t.Any],
    ) -> t.Any:
        state = self._statistics_state
        operation = state.operation if state is not None else None
        if operation is None:
            return send(*args, **kwargs)
        epoch = operation.epoch
        method, url = extract_request_method_and_url(args, kwargs)
        epoch.require_send_admission(method, url)
        current = operation
        while current is not None:
            current.dispatched = True
            current = current.parent
        epoch.active_sends += 1
        if method.upper() not in ("GET", "HEAD"):
            epoch.unfinished_requests.add(url)
        try:
            response = send(*args, **kwargs)
        except BaseException:
            if epoch.unfinished_requests or epoch.pending_operations:
                epoch.fault("IXIA statistics transport left an unfinished mutation", url)
            raise
        else:
            try:
                epoch.observe_response(method, url, response)
            except Exception:
                if epoch.unfinished_requests or epoch.pending_operations:
                    epoch.fault("IXIA mutable statistics response could not be inspected", url)
            return response
        finally:
            epoch.active_sends -= 1

    @retryable(num_tries=20, sleep_time=10, debug=True)
    def get_bgp_update_statistics(
        self,
        port: t.Optional[str] = None,
        hostname: t.Optional[str] = None,
        interface: t.Optional[str] = None,
    ) -> t.List[t.Dict[str, t.Any]]:
        """
        Get BGP update statistics from IXIA for both IPv4 and IPv6.

        This method collects statistics from both "BGP Peer Per Port" (IPv4) and
        "BGP+ Peer Per Port" (IPv6) views and combines the results.

        Args:
            port: Optional port identifier to filter statistics for (e.g., "10.0.0.1:1/1")
            hostname: Optional hostname to filter statistics for (used with interface)
            interface: Optional interface to filter statistics for (used with hostname)

        Returns:
            List[Dict[str, Any]]: List of dictionaries containing BGP update statistics
                                 filtered by port if specified
        """
        return self._get_bgp_update_statistics(
            port=port,
            hostname=hostname,
            interface=interface,
            require_all_views=False,
        )

    @retryable(num_tries=3, sleep_time=2, debug=True)
    def get_bgp_update_statistics_strict(
        self,
        port: t.Optional[str] = None,
        hostname: t.Optional[str] = None,
        interface: t.Optional[str] = None,
    ) -> t.List[t.Dict[str, t.Any]]:
        return self._get_bgp_update_statistics(
            port=port,
            hostname=hostname,
            interface=interface,
            require_all_views=True,
        )

    def _get_bgp_update_statistics(
        self,
        *,
        port: t.Optional[str],
        hostname: t.Optional[str],
        interface: t.Optional[str],
        require_all_views: bool,
    ) -> t.List[t.Dict[str, t.Any]]:
        try:
            views = ["BGP Peer Per Port", "BGP+ Peer Per Port"]
            StatViewAssistant = (
                UhdStatViewAssistant if self.is_uhd_chassis else IxnStatViewAssistant
            )
            with self.stat_view_snapshot():
                combined_stats = self._read_bgp_update_views(
                    views,
                    StatViewAssistant,
                    require_all_views=require_all_views,
                )

            # Filter statistics by port if specified
            filtered_stats = combined_stats
            if port:
                filtered_stats = _filter_bgp_stats_by_port(combined_stats, port)
                self.logger.info(
                    f"Filtered statistics for port {port}: {len(filtered_stats)} entries"
                )
            # Filter by hostname and interface if both are provided
            elif hostname and interface:
                # Construct port identifier
                port_id = self.get_port_identifier(f"{hostname}:{interface}")
                filtered_stats = _filter_bgp_stats_by_port(combined_stats, port_id)
                self.logger.info(
                    f"Filtered statistics for {hostname}:{interface} (port ID: {port_id}): {len(filtered_stats)} entries"
                )

            if require_all_views:
                self._validate_complete_bgp_update_statistics(filtered_stats, views)

            self.logger.info(
                f"Retrieved a total of {len(filtered_stats)} BGP statistics entries from all views"
            )

            # If filtering was requested but no results were found, log a warning
            if (port or (hostname and interface)) and not filtered_stats:
                filter_desc = port if port else f"{hostname}:{interface}"
                self.logger.warning(
                    f"No BGP statistics found for {filter_desc} in any view. "
                    "Available ports: "
                    f"{sorted({str(stat.get('Port Name', stat.get('Port', ''))) for stat in combined_stats})}"
                )

            return filtered_stats

        except Exception as e:
            self.logger.error(f"Error getting BGP update statistics: {str(e)}")
            if require_all_views:
                raise
            return []

    def _read_bgp_update_views(
        self,
        views: t.Sequence[str],
        stat_view_assistant: t.Any,
        *,
        require_all_views: bool,
    ) -> t.List[t.Dict[str, t.Any]]:
        combined_stats: t.List[t.Dict[str, t.Any]] = []
        view_errors: t.Dict[str, str] = {}
        for view_name in views:
            self.logger.info(f"Getting BGP update statistics from view: {view_name}")
            try:
                stats_view = stat_view_assistant(self.ixnetwork, view_name)
                try:
                    stats_view.CheckCondition(
                        "Port Name",
                        stat_view_assistant.NOT_EQUAL,
                        "DUMMY_VALUE_THAT_WONT_MATCH",
                    )
                except Exception as error:
                    if require_all_views and "Snapshot DefaultSnapshotSettings" in str(
                        error
                    ):
                        raise
                    self.logger.debug(
                        f"CheckCondition exception (expected): {str(error)}"
                    )

                view_stats = []
                for row in stats_view.Rows:
                    stat_entry = {
                        column_name: row[column_name] for column_name in row.Columns
                    }
                    stat_entry["View"] = view_name
                    view_stats.append(stat_entry)
                self.logger.info(
                    f"Retrieved {len(view_stats)} entries from {view_name}"
                )
                combined_stats.extend(view_stats)
            except Exception as error:
                view_errors[view_name] = f"{type(error).__name__}: {error}"
                self.logger.warning(
                    f"Error getting statistics from {view_name}: {str(error)}"
                )

        if require_all_views and view_errors:
            raise RuntimeError(
                f"Incomplete IXIA BGP statistics snapshot: {view_errors}"
            )
        return combined_stats

    @staticmethod
    def _validate_complete_bgp_update_statistics(
        stats: t.Sequence[t.Mapping[str, t.Any]],
        views: t.Sequence[str],
    ) -> None:
        required_counters = (
            "Updates Tx",
            "Routes Advertised",
            "Routes Withdrawn",
        )
        failures: t.Dict[str, t.Any] = {}
        for view_name in views:
            rows = [row for row in stats if row.get("View") == view_name]
            if not rows:
                failures[view_name] = "missing rows"
                continue
            missing = {
                counter
                for counter in required_counters
                if any(
                    row.get(counter) is None or str(row.get(counter, "")).strip() == ""
                    for row in rows
                )
            }
            if missing:
                failures[view_name] = {"missing_counters": sorted(missing)}
        if failures:
            raise RuntimeError(f"Incomplete IXIA BGP statistics snapshot: {failures}")

    def _build_bgp_peer_ip_mapping(self) -> t.Dict[str, t.Dict[str, str]]:
        """Build ``{peer_key -> {Remote IP, Local IP}}`` by walking the
        IxNetwork protocol tree. Keys are ``f"{peer.Name}#{idx + 1}"`` where
        ``idx`` is the session index within the BgpPeer object. This mirrors
        ``Device#`` in the ``BGP[+] Peer Drill Down`` StatView rows so caller
        can join by ``f"{Protocol}#{Device#}"``.
        """
        mapping: t.Dict[str, t.Dict[str, str]] = {}
        try:
            for topo in self.ixnetwork.Topology.find():
                for dg in topo.DeviceGroup.find():
                    for eth in dg.Ethernet.find():
                        for ip_layer_attr, peer_attr in (
                            ("Ipv6", "BgpIpv6Peer"),
                            ("Ipv4", "BgpIpv4Peer"),
                        ):
                            try:
                                for ip_layer in getattr(eth, ip_layer_attr).find():
                                    self._extract_bgp_peers_from_ip_layer(
                                        ip_layer, peer_attr, mapping
                                    )
                            except Exception as e:
                                self.logger.debug(
                                    f"BGP peer-ip mapping skip {ip_layer_attr}: {e}"
                                )
        except Exception as e:
            self.logger.warning(f"Could not build BGP peer-ip mapping: {e}")
        return mapping

    def _extract_bgp_peers_from_ip_layer(
        self,
        ip_layer: t.Any,
        bgp_attr: str,
        mapping: t.Dict[str, t.Dict[str, str]],
    ) -> None:
        """Extract BGP peer entries from an IPv4/IPv6 layer into ``mapping``.

        Uses ``f"{name}#{idx + 1}"`` unconditionally (single-session peers
        included) so the join key format matches the drill-down view's
        ``Protocol#Device#`` regardless of session multiplicity.

        ``local_ips`` is shared across all BgpPeer objects under this layer;
        each peer's sessions consume a slice starting at the running
        ``layer_offset`` so peers past the first pick up their own local IPs
        rather than aliasing the first peer's.
        """
        local_ips = ip_layer.Address.Values
        layer_offset = 0
        for peer in getattr(ip_layer, bgp_attr).find():
            remote_ips = peer.DutIp.Values
            name = peer.Name
            for idx in range(len(remote_ips)):
                local_idx = layer_offset + idx
                local = local_ips[local_idx] if local_idx < len(local_ips) else ""
                remote = remote_ips[idx] if idx < len(remote_ips) else ""
                key = f"{name}#{idx + 1}"
                mapping[key] = {"Local IP": local, "Remote IP": remote}
            layer_offset += len(remote_ips)

    def _wait_view_page_ready(
        self,
        page: t.Any,
        caption: str,
        timeout_s: float = 60.0,
        poll_s: float = 0.5,
    ) -> bool:
        """Poll ``page.IsReady`` until True or timeout. Returns True if ready."""
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            try:
                if page.IsReady:
                    return True
            except Exception as e:
                self.logger.debug(f"IsReady poll on {caption}: {e}")
            time.sleep(poll_s)
        return False

    def _read_drill_down_view(
        self,
        view: t.Any,
        peer_map: t.Dict[str, t.Dict[str, str]],
    ) -> t.List[t.Dict[str, t.Any]]:
        """Read one BGP drill-down view; join rows to peer IPs via peer_map."""
        caption = view.Caption
        out: t.List[t.Dict[str, t.Any]] = []
        view.Enabled = True
        view.Refresh()
        try:
            view.Page.PageSize = 2000
        except Exception:
            pass

        page = view.Page
        if not self._wait_view_page_ready(page, caption):
            self.logger.warning(
                f"[per-peer-wire] {caption}: page never became ready; skipping"
            )
            return out

        cols = page.ColumnCaptions
        total_pages = page.TotalPages
        for pg_num in range(1, total_pages + 1):
            page.CurrentPage = pg_num
            raw_rows = page.PageValues
            if not raw_rows:
                continue
            for row_values in raw_rows:
                vals = (
                    row_values[0]
                    if len(row_values) == 1 and isinstance(row_values[0], list)
                    else row_values
                )
                stat_entry: t.Dict[str, t.Any] = {}
                for i, col in enumerate(cols):
                    if i < len(vals):
                        stat_entry[col] = vals[i]
                proto = str(stat_entry.get("Protocol", ""))
                dev = str(stat_entry.get("Device#", ""))
                if not proto or not dev:
                    # Skip rows without both identifiers rather than
                    # coincidentally aliasing them to session #1.
                    continue
                join_key = f"{proto}#{dev}"
                info = peer_map.get(join_key, {})
                stat_entry["Remote IP"] = info.get("Remote IP", "")
                stat_entry["Local IP"] = info.get("Local IP", "")
                stat_entry["View"] = caption
                out.append(stat_entry)

        self.logger.info(
            f"[per-peer-wire] {caption}: rows={len(out)} pages={total_pages}"
        )
        return out

    def get_bgp_per_peer_wire_stats(self) -> t.List[t.Dict[str, t.Any]]:
        """Get per-peer BGP wire counters from the drill-down StatViews.

        Unlike ``get_bgp_update_statistics`` (which reads the per-PORT aggregate
        ``BGP[+] Peer Per Port`` views), this reads ``BGP Peer Drill Down`` +
        ``BGP+ Peer Drill Down`` — the true per-peer-per-session views — and
        correlates each row to its peer IP by joining ``f"{Protocol}#{Device#}"``
        against the BGP peer topology tree.

        Uses raw View objects from ``ixnetwork.Statistics.View.find()`` (not
        ``StatViewAssistant``) because drill-down views have no data by default
        and require explicit ``view.Enabled = True; view.Refresh()`` to
        populate, then are paginated via ``view.Page.PageValues``. This mirrors
        the pattern in ``internal/utils/ixia_session_cli.py::_read_drill_down_view``.

        Returns:
            List of dicts, one per BGP session. Each dict is a copy of the
            drill-down row plus:
              - ``"Remote IP"``: the DUT-facing peer IP for this session
              - ``"Local IP"``: the IXIA-facing local IP for this session
              - ``"View"``: source StatView caption
            Callers filter by ``Local IP`` for per-peer aggregation (that
            field matches the DUT's view of its BGP neighbors).
        """
        peer_map = self._build_bgp_peer_ip_mapping()
        wanted_captions = ("BGP Peer Drill Down", "BGP+ Peer Drill Down")
        combined: t.List[t.Dict[str, t.Any]] = []

        try:
            all_views = self.ixnetwork.Statistics.View.find()
        except Exception as e:
            self.logger.warning(f"Failed to enumerate IxNetwork Statistics views: {e}")
            return combined

        matched_views = []
        for view in all_views:
            try:
                if view.Caption in wanted_captions:
                    matched_views.append(view)
            except Exception:
                continue

        if not matched_views:
            self.logger.warning(
                f"[per-peer-wire] no drill-down views found "
                f"(wanted={list(wanted_captions)})"
            )
            return combined

        self.logger.info(
            f"[per-peer-wire] peer_map size={len(peer_map)}, "
            f"{len(matched_views)} drill-down view(s) to read"
        )

        for view in matched_views:
            try:
                combined.extend(self._read_drill_down_view(view, peer_map))
            except Exception as e:
                self.logger.warning(
                    f"[per-peer-wire] Error reading {view.Caption}: {str(e)}"
                )

        return combined

    def _get_property(
        self, obj: t.Any, property_names: t.List[str]
    ) -> t.Optional[t.Any]:
        """
        Helper method to get a property from an object, trying different case variations.

        Args:
            obj: The object to get the property from
            property_names: List of property names to try (e.g., ["EnableAsPath", "enableAsPath"])

        Returns:
            The property if found, None otherwise
        """
        for name in property_names:
            if hasattr(obj, name):
                return getattr(obj, name)

        self.logger.warning(
            f"Could not find any of {property_names} properties on object"
        )
        return None

    def _configure_bgp_attributes(
        self,
        bgp_route_property: t.Any,
        unique_attributes_count: int,
        constant_communities: t.Optional[t.List[str]] = None,
    ) -> None:
        """
        Configure random BGP attributes for a route property.

        Args:
            bgp_route_property: The BGP route property object to configure
            unique_attributes_count: Number of unique attribute combinations to generate
            constant_communities: List of communities to add to all routes
        """
        try:
            # 1. Enable random AS paths
            if hasattr(bgp_route_property, "EnableRandomAsPath"):
                bgp_route_property.EnableRandomAsPath.Single(True)
                self.logger.info("Enabled random AS paths")

            # 2. Set AsPathPerRoute to 1 (asdiff)
            if hasattr(bgp_route_property, "AsPathPerRoute"):
                bgp_route_property.AsPathPerRoute.Single(1)  # 1 = asdiff
                self.logger.info("Set AsPathPerRoute to 1 (asdiff)")

            # 3. Configure AS path parameters
            if hasattr(bgp_route_property, "MinNoOfASPathSegmentsPerRouteRange"):
                bgp_route_property.MinNoOfASPathSegmentsPerRouteRange.Single(1)

            if hasattr(bgp_route_property, "MaxNoOfASPathSegmentsPerRouteRange"):
                bgp_route_property.MaxNoOfASPathSegmentsPerRouteRange.Single(1)

            if hasattr(bgp_route_property, "MinASNumPerSegment"):
                bgp_route_property.MinASNumPerSegment.Single(3)

            if hasattr(bgp_route_property, "MaxASNumPerSegment"):
                bgp_route_property.MaxASNumPerSegment.Single(3)

            # 4. Set AsRandomSeed with an incrementing pattern
            if hasattr(bgp_route_property, "AsRandomSeed"):
                base_seed = unique_attributes_count % 65535

                # Try to use Increment method for different seeds per route
                try:
                    bgp_route_property.AsRandomSeed.Increment(
                        start_value=base_seed, step_value=1
                    )
                    self.logger.info(f"Set AsRandomSeed to increment from {base_seed}")
                except Exception:
                    # Fall back to Single method if Increment fails
                    bgp_route_property.AsRandomSeed.Single(base_seed)
                    self.logger.info(f"Set AsRandomSeed to {base_seed} (single value)")

            # 5. Configure communities if provided
            if constant_communities and hasattr(bgp_route_property, "EnableCommunity"):
                bgp_route_property.EnableCommunity.Single(True)

                if hasattr(bgp_route_property, "NoOfCommunities"):
                    bgp_route_property.NoOfCommunities.Single(len(constant_communities))

                if hasattr(bgp_route_property, "CommunityValue"):
                    bgp_route_property.CommunityValue.ValueList(constant_communities)
                    self.logger.info(
                        f"Set constant communities: {constant_communities}"
                    )

        except Exception as e:
            self.logger.warning(f"Error configuring BGP attributes: {str(e)}")

    @external_api
    def configure_random_bgp_attributes(
        self,
        hostname: str,
        interface: str,
        unique_attributes_count: int = 2000,
        constant_communities: t.Optional[t.List[str]] = None,
        restart_protocols: bool = True,
    ) -> bool:
        """
        Configure random BGP attributes (AS path, communities, extended communities) for BGP routes.

        This method configures random BGP attributes for the routes advertised by the specified
        interface. It creates unique attribute combinations that are shared among all prefixes.

        If constant_communities is provided, these communities will be added to all routes in addition
        to the random communities. This is useful when certain communities are required by policy.

        Args:
            hostname: The hostname of the device
            interface: The interface to configure random attributes for
            unique_attributes_count: Number of unique attribute combinations to generate
            constant_communities: List of communities to add to all routes (e.g., ["65001:1", "65001:2"])
            restart_protocols: Whether to restart protocols after configuring attributes (default: True)

        Returns:
            bool: True if successful, False otherwise
        """
        try:
            self.logger.info(
                f"Configuring random BGP attributes for {hostname}:{interface}"
            )

            if constant_communities:
                self.logger.info(
                    f"Adding constant communities to all routes: {constant_communities}"
                )

            # Stop protocols before making changes
            self.logger.info("Stopping protocols before configuring BGP attributes")
            self.stop_protocols_and_wait()

            # Find device groups for the specified interface
            device_groups = self.get_device_groups_by_port_and_interface(
                hostname, interface
            )

            if not device_groups:
                self.logger.error(
                    f"Could not find device groups for {hostname}:{interface}"
                )
                return False

            self.logger.info(f"Found {len(device_groups)} device groups")

            # Process each device group
            for device_group in device_groups:
                # Find all network groups in the device group
                network_groups = device_group.NetworkGroup.find()

                if not network_groups:
                    self.logger.warning(
                        f"No network groups found in device group {device_group.Name}"
                    )
                    continue

                self.logger.info(
                    f"Found {len(network_groups)} network groups in device group {device_group.Name}"
                )

                # Configure random attributes for each network group
                for network_group in network_groups:
                    # Configure IPv4 prefix pools
                    for ip_prefix_pool in network_group.Ipv4PrefixPools.find():
                        # Find the BgpIPRouteProperty object
                        bgp_route_properties = ip_prefix_pool.BgpIPRouteProperty.find()
                        if bgp_route_properties:
                            self._configure_bgp_attributes(
                                bgp_route_properties[0],
                                unique_attributes_count,
                                constant_communities,
                            )
                        else:
                            self.logger.warning(
                                f"No BgpIPRouteProperty found for IPv4 prefix pool in {network_group.Name}"
                            )

                    # Configure IPv6 prefix pools
                    for ip_prefix_pool in network_group.Ipv6PrefixPools.find():
                        # Find the BgpV6IPRouteProperty object
                        bgp_route_properties = (
                            ip_prefix_pool.BgpV6IPRouteProperty.find()
                        )
                        if bgp_route_properties:
                            self._configure_bgp_attributes(
                                bgp_route_properties[0],
                                unique_attributes_count,
                                constant_communities,
                            )
                        else:
                            self.logger.warning(
                                f"No BgpV6IPRouteProperty found for IPv6 prefix pool in {network_group.Name}"
                            )

            # Apply the changes
            self.apply_changes()
            self.logger.info(
                f"Successfully configured random BGP attributes for {hostname}:{interface}"
            )

            # Restart protocols if requested
            if restart_protocols:
                self.logger.info(
                    "Restarting protocols after configuring BGP attributes"
                )
                self.start_protocols()

            return True

        except Exception as e:
            self.logger.error(f"Error configuring random BGP attributes: {str(e)}")
            # Try to restart protocols in case of error
            try:
                if restart_protocols:
                    self.logger.info("Attempting to restart protocols after error")
                    self.start_protocols()
            except Exception as restart_error:
                self.logger.error(f"Error restarting protocols: {str(restart_error)}")
            return False

    def _revert_route_storm_attributes_on_route_property(
        self,
        bgp_route_prop: t.Any,
    ) -> None:
        """
        Revert "New Year Tree" BGP attributes on a single route property to defaults.

        Resets AS path, MED, local preference, ORIGIN, communities, and extended
        communities to their default/disabled state.

        Args:
            bgp_route_prop: BGP route property object (BgpIPRouteProperty or BgpV6IPRouteProperty)
        """
        try:
            # --- AS path: disable segments, reset to 1 ---
            bgp_route_prop.EnableAsPathSegments.Single(False)
            bgp_route_prop.NoOfASPathSegmentsPerRouteRange = 1
            self.logger.info("Reverted AS path segments to defaults")

            # --- MED: disable ---
            if hasattr(bgp_route_prop, "EnableMultiExitDiscriminator"):
                bgp_route_prop.EnableMultiExitDiscriminator.Single(False)
                self.logger.info("Disabled MED")

            # --- Local preference: reset to 100 ---
            if hasattr(bgp_route_prop, "EnableLocalPreference"):
                bgp_route_prop.EnableLocalPreference.Single(True)
            if hasattr(bgp_route_prop, "LocalPreference"):
                bgp_route_prop.LocalPreference.Single(100)
                self.logger.info("Reset local preference to 100")

            # --- ORIGIN: reset to igp ---
            if hasattr(bgp_route_prop, "Origin"):
                bgp_route_prop.Origin.Single("igp")
                self.logger.info("Reset ORIGIN to igp")

            # --- Standard communities: disable ---
            if hasattr(bgp_route_prop, "EnableCommunity"):
                bgp_route_prop.EnableCommunity.Single(False)
                self.logger.info("Disabled standard communities")

            # --- Extended communities: disable ---
            if hasattr(bgp_route_prop, "EnableExtendedCommunity"):
                bgp_route_prop.EnableExtendedCommunity.Single(False)
                self.logger.info("Disabled extended communities")

        except Exception as e:
            self.logger.warning(f"Error reverting route storm attributes: {str(e)}")

    @external_api
    def revert_route_storm_attributes(
        self,
        hostname: str,
        interface: str,
        device_group_regex: str = ".*",
        restart_protocols: bool = True,
    ) -> bool:
        """
        Revert "New Year Tree" BGP attributes to defaults after route storm testing.

        Resets AS path segments, MED, local preference, ORIGIN, communities,
        and extended communities back to their default/disabled state.

        Args:
            hostname: The hostname of the device
            interface: The interface to revert attributes for
            device_group_regex: Regex to filter device groups by name (default: ".*" matches all)
            restart_protocols: Whether to restart protocols after reverting (default: True)

        Returns:
            bool: True if successful, False otherwise
        """
        import re

        try:
            self.logger.info(
                f"Reverting route storm attributes for {hostname}:{interface} "
                f"(device_group_regex={device_group_regex})"
            )

            # Stop protocols before making changes
            self.logger.info(
                "Stopping protocols before reverting route storm attributes"
            )
            self.stop_protocols_and_wait()

            # Find device groups for the specified interface
            device_groups = self.get_device_groups_by_port_and_interface(
                hostname, interface
            )

            if not device_groups:
                self.logger.error(
                    f"Could not find device groups for {hostname}:{interface}"
                )
                return False

            self.logger.info(f"Found {len(device_groups)} device groups")

            dg_pattern = re.compile(device_group_regex, re.IGNORECASE)

            # Process each device group
            for device_group in device_groups:
                if not dg_pattern.search(device_group.Name):
                    self.logger.debug(
                        f"Skipping device group {device_group.Name} "
                        f"(does not match regex '{device_group_regex}')"
                    )
                    continue

                network_groups = device_group.NetworkGroup.find()

                if not network_groups:
                    self.logger.warning(
                        f"No network groups found in device group {device_group.Name}"
                    )
                    continue

                self.logger.info(
                    f"Found {len(network_groups)} network groups in device group {device_group.Name}"
                )

                for network_group in network_groups:
                    # Revert IPv4 prefix pools
                    for ip_prefix_pool in network_group.Ipv4PrefixPools.find():
                        bgp_route_properties = ip_prefix_pool.BgpIPRouteProperty.find()
                        if bgp_route_properties:
                            self._revert_route_storm_attributes_on_route_property(
                                bgp_route_properties[0],
                            )
                        else:
                            self.logger.warning(
                                f"No BgpIPRouteProperty found for IPv4 prefix pool in {network_group.Name}"
                            )

                    # Revert IPv6 prefix pools
                    for ip_prefix_pool in network_group.Ipv6PrefixPools.find():
                        bgp_route_properties = (
                            ip_prefix_pool.BgpV6IPRouteProperty.find()
                        )
                        if bgp_route_properties:
                            self._revert_route_storm_attributes_on_route_property(
                                bgp_route_properties[0],
                            )
                        else:
                            self.logger.warning(
                                f"No BgpV6IPRouteProperty found for IPv6 prefix pool in {network_group.Name}"
                            )

            # Apply the changes
            self.apply_changes()
            self.logger.info(
                f"Successfully reverted route storm attributes for {hostname}:{interface}"
            )

            # Restart protocols if requested
            if restart_protocols:
                self.logger.info(
                    "Restarting protocols after reverting route storm attributes"
                )
                self.start_protocols()

            return True

        except Exception as e:
            self.logger.error(f"Error reverting route storm attributes: {str(e)}")
            # Try to restart protocols in case of error
            try:
                if restart_protocols:
                    self.logger.info("Attempting to restart protocols after error")
                    self.start_protocols()
            except Exception as restart_error:
                self.logger.error(f"Error restarting protocols: {str(restart_error)}")
            return False

    @external_api
    def configure_as_path_pool(
        self,
        hostname: str,
        interface: str,
        as_path_pool: t.List[str],
        restart_protocols: bool = True,
        device_group_regex: str = ".*",
        stop_protocols: bool = True,
        fail_closed: bool = False,
    ) -> bool:
        """
        Configure AS path distribution from a constant pool across BGP routes.

        Uses Ixia's BGP route property API to distribute AS paths from the pool
        across routes cyclically. Each route gets ONE AS path from the pool in a
        round-robin fashion (route 1 → path 1, route 2 → path 2, etc.).

        This enables testing that BGP++ memory depends on unique AS paths,
        not on the total number of routes.

        Args:
            hostname: The hostname of the device
            interface: The interface to configure AS paths for
            as_path_pool: List of AS path strings (e.g., ["65001 65002", "65003 65004"])
            restart_protocols: Whether to restart protocols after configuring (default: True)
            device_group_regex: Regex to filter device groups by name (default: ".*" matches all)
            stop_protocols: Whether to call ``stop_protocols()`` before the config
                write (default: True). Default preserves legacy behavior. Set to
                False ONLY when the caller knows the topology can absorb the
                config change in-place — otherwise the unconditional stop here
                can cascade-reset every BGP TCP session across every DG on the
                chassis at scale (peers see errno 104 Connection reset by peer
                within milliseconds of the first pool-config call).

        Returns:
            bool: True if successful, False otherwise

        Example:
            >>> success = ixia.configure_as_path_pool(
            ...     hostname="arista01",
            ...     interface="Ethernet1",
            ...     as_path_pool=["65001 65002 65003", "65004 65005 65006"],
            ... )
        """
        import re

        try:
            self.logger.info(
                f"Configuring AS path pool for {hostname}:{interface} "
                f"with {len(as_path_pool)} unique paths "
                f"(device_group_regex={device_group_regex})"
            )

            # Stop protocols before making changes (opt-in to avoid chassis-wide cascade)
            if stop_protocols:
                self.logger.info("Stopping protocols before configuring AS path pool")
                self.stop_protocols_and_wait()
            else:
                self.logger.info(
                    "Skipping stop_protocols (caller opted out — config write "
                    "expected to land in-place without TCP session reset)"
                )

            # Find device groups for the specified interface using existing method
            device_groups = self.get_device_groups_by_port_and_interface(
                hostname, interface
            )

            if not device_groups:
                self.logger.error(
                    f"Could not find device groups for {hostname}:{interface}"
                )
                return False

            self.logger.info(f"Found {len(device_groups)} device groups")

            dg_pattern = re.compile(device_group_regex, re.IGNORECASE)

            # Process each device group
            for device_group in device_groups:
                if not dg_pattern.search(device_group.Name):
                    self.logger.debug(
                        f"Skipping device group {device_group.Name} "
                        f"(does not match regex '{device_group_regex}')"
                    )
                    continue

                # Find all network groups in the device group
                network_groups = device_group.NetworkGroup.find()

                if not network_groups:
                    self.logger.warning(
                        f"No network groups found in device group {device_group.Name}"
                    )
                    continue

                self.logger.info(
                    f"Found {len(network_groups)} network groups in device group {device_group.Name}"
                )

                # Configure AS paths for each network group
                for network_group in network_groups:
                    # Configure IPv4 prefix pools
                    for ip_prefix_pool in network_group.Ipv4PrefixPools.find():
                        bgp_route_properties = ip_prefix_pool.BgpIPRouteProperty.find()
                        if bgp_route_properties:
                            self._configure_as_path_pool_on_route_property(
                                bgp_route_properties[0],
                                as_path_pool,
                                fail_closed=fail_closed,
                            )
                        else:
                            self.logger.warning(
                                f"No BgpIPRouteProperty found for IPv4 prefix pool in {network_group.Name}"
                            )

                    # Configure IPv6 prefix pools
                    for ip_prefix_pool in network_group.Ipv6PrefixPools.find():
                        bgp_route_properties = (
                            ip_prefix_pool.BgpV6IPRouteProperty.find()
                        )
                        if bgp_route_properties:
                            self._configure_as_path_pool_on_route_property(
                                bgp_route_properties[0],
                                as_path_pool,
                                fail_closed=fail_closed,
                            )
                        else:
                            self.logger.warning(
                                f"No BgpV6IPRouteProperty found for IPv6 prefix pool in {network_group.Name}"
                            )

            # Apply the changes
            self.apply_changes()
            self.logger.info(
                f"Successfully configured AS path pool for {hostname}:{interface}"
            )

            # Restart protocols if requested
            if restart_protocols:
                self.logger.info("Restarting protocols after configuring AS path pool")
                self.start_protocols()

            return True

        except Exception as e:
            self.logger.error(f"Error configuring AS path pool: {str(e)}")
            # Try to restart protocols in case of error
            try:
                if restart_protocols:
                    self.logger.info("Attempting to restart protocols after error")
                    self.start_protocols()
            except Exception as restart_error:
                self.logger.error(f"Error restarting protocols: {str(restart_error)}")
            return False

    @staticmethod
    def _build_as_path_position_values(
        as_path_pool: t.Sequence[t.Tuple[int, ...]],
        max_as_path_length: int,
    ) -> t.List[t.List[int]]:
        """Build per-position AS number value lists from an AS path pool.

        For each position index 0..max_as_path_length-1, collect the AS number
        at that position from every path in the pool (0 if the path is shorter).

        Returns:
            List of value lists, one per AS number position.
        """
        position_values: t.List[t.List[int]] = [[] for _ in range(max_as_path_length)]
        for as_path in as_path_pool:
            for asn_position, values in enumerate(position_values):
                values.append(
                    as_path[asn_position] if asn_position < len(as_path) else 0
                )
        return position_values

    def _apply_as_positions_concurrently(
        self,
        bgp_as_number_list: t.Any,
        position_values: t.List[t.List[int]],
    ) -> None:
        """Apply AS number position values concurrently via ThreadPoolExecutor.

        Every position must describe the same number of route rows.
        Failed positions are automatically retried sequentially.
        """
        from concurrent.futures import as_completed, ThreadPoolExecutor

        num_positions = len(position_values)

        def set_position(pos: int) -> None:
            bgp_as_number_list[pos].AsNumber.ValueList(position_values[pos])
            bgp_as_number_list[pos].EnableASNumber.Single(True)

        route_row_count = self._as_position_route_row_count(position_values)
        if self._apply_large_as_positions_in_batches(
            bgp_as_number_list, position_values, route_row_count
        ):
            return

        max_workers = 10
        self.logger.info(
            f"Configuring {num_positions} AS positions concurrently "
            f"(max_workers={max_workers})..."
        )

        errors = []
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {
                executor.submit(set_position, pos): pos for pos in range(num_positions)
            }
            for future in as_completed(futures):
                pos = futures[future]
                try:
                    future.result()
                except Exception as e:
                    errors.append((pos, str(e)))

        if not errors:
            return

        self.logger.warning(
            f"{len(errors)} positions failed during concurrent config, "
            f"retrying sequentially..."
        )
        for pos, err in errors[:5]:
            self.logger.warning(f"  Position {pos}: {err}")

        retry_failures = []
        for pos, _ in errors:
            try:
                set_position(pos)
            except Exception as e:
                retry_failures.append((pos, str(e)))
                self.logger.warning(f"Position {pos} still failed after retry: {e}")
        if retry_failures:
            raise RuntimeError(
                f"{len(retry_failures)} AS path positions failed even after retry: "
                f"{retry_failures[:5]}"
            )

    @staticmethod
    def _as_position_route_row_count(
        position_values: t.Sequence[t.Sequence[int]],
    ) -> int:
        route_row_counts = {len(values) for values in position_values}
        if len(route_row_counts) > 1:
            raise ValueError(
                "AS position value lists must have equal route-row counts, got "
                f"{sorted(route_row_counts)}"
            )
        return next(iter(route_row_counts), 0)

    def _apply_large_as_positions_in_batches(
        self,
        bgp_as_number_list: t.Sequence[t.Any],
        position_values: t.Sequence[t.Sequence[int]],
        route_row_count: int,
    ) -> bool:
        num_positions = len(position_values)
        if num_positions < 128 or route_row_count < 10_000:
            return False
        batch_size = 16
        slots = list(bgp_as_number_list[:num_positions])
        xpaths = self._resolve_resource_xpaths(slots)
        self.logger.info(
            "Configuring %d AS positions in ResourceManager batches of %d "
            "across %d route rows",
            num_positions,
            batch_size,
            route_row_count,
        )
        for start in range(0, num_positions, batch_size):
            stop = min(start + batch_size, num_positions)
            batch_started = time.monotonic()
            payload = []
            for position in range(start, stop):
                source = xpaths[position]
                payload.extend(
                    (
                        {
                            "xpath": (
                                f"/multivalue[@source = '{source} asNumber']/valueList"
                            ),
                            "values": list(position_values[position]),
                        },
                        {
                            "xpath": (
                                f"/multivalue[@source = '{source} enableASNumber']"
                                "/singleValue"
                            ),
                            "value": True,
                        },
                    )
                )
            errors = self.ixnetwork.ResourceManager.ImportConfig(
                json.dumps(payload, separators=(",", ":")), False
            )
            if errors:
                raise RuntimeError(
                    "IXIA AS-position batch import failed for positions "
                    f"[{start}, {stop}): {self._bounded_rollback_error(errors)}"
                )
            self.logger.info(
                "Configured AS positions [%d, %d) in %.2fs",
                start,
                stop,
                time.monotonic() - batch_started,
            )
        return True

    def _resolve_resource_xpaths(self, resources: t.Sequence[t.Any]) -> t.List[str]:
        if not resources:
            return []
        root_href = str(self.ixnetwork.href)
        ixnetwork_end = root_href.index("ixnetwork") + len("ixnetwork")
        responses = self.ixnetwork._connection._execute(
            f"{root_href[:ixnetwork_end]}/operations/select?xpath=true",
            {
                "selects": [
                    {
                        "from": resource.href,
                        "properties": ["href"],
                        "children": [],
                        "inlines": [],
                    }
                    for resource in resources
                ]
            },
        )
        if len(responses) != len(resources):
            raise RuntimeError(
                "IXIA XPath resolution returned "
                f"{len(responses)} result(s) for {len(resources)} resource(s)"
            )
        xpaths = [response.get("xpath") for response in responses]
        if any(not xpath for xpath in xpaths):
            raise RuntimeError("IXIA XPath resolution returned an empty XPath")
        return t.cast(t.List[str], xpaths)

    def _configure_as_path_pool_on_route_property(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        as_path_pool: t.List[str],
        *,
        fail_closed: bool = False,
    ) -> None:
        """
        Configure AS path pool on a BGP route property to distribute AS paths across routes.

        This is an internal helper function used by configure_as_path_pool.
        Uses concurrent REST calls via ThreadPoolExecutor to configure all AS number
        positions in parallel, reducing wall-clock time by ~5-10x compared to sequential.

        Args:
            bgp_route_prop: BGP route property object (BgpIPRouteProperty or BgpV6IPRouteProperty)
            as_path_pool: List of AS path strings
            fail_closed: Propagate instead of warning. Mirrors
                ``_configure_extended_community_pool_on_route_property``. Callers
                whose test is INVALID without the pool must pass True: swallowing
                here still lets ``configure_as_path_pool`` return True, so the
                caller logs success while the DUT receives IXIA's default AS
                path -- a silently different workload from the one requested,
                with no failure anywhere to say so.
        """
        try:
            self._program_as_path_pool_on_route_property(bgp_route_prop, as_path_pool)
        except Exception as e:
            if fail_closed:
                raise
            self.logger.warning(f"Error configuring AS path pool: {str(e)}")

    def _program_as_path_pool_on_route_property(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        as_path_pool: t.List[str],
    ) -> None:
        if not as_path_pool:
            raise ValueError("AS path pool must not be empty")
        self.logger.info(
            f"Configuring AS path pool with {len(as_path_pool)} unique paths"
        )
        bgp_route_prop.EnableAsPathSegments.Single(True)
        bgp_route_prop.NoOfASPathSegmentsPerRouteRange = 1
        bgp_as_path_segment_list = bgp_route_prop.BgpAsPathSegmentList.find()
        if not bgp_as_path_segment_list:
            # On a freshly-loaded topology the segment list that
            # EnableAsPathSegments.Single(True) requests does not exist until the
            # pending change is committed, so this first find() returns empty and
            # the entire pool is skipped. Commit once and retry rather than give
            # up. Costs nothing on the normal path -- it only runs where we would
            # otherwise have raised.
            self.logger.info(
                "AS path segment list not materialized yet; committing pending "
                "changes and retrying"
            )
            self.apply_changes()
            bgp_as_path_segment_list = bgp_route_prop.BgpAsPathSegmentList.find()
        if not bgp_as_path_segment_list:
            raise ValueError("No BGP AS path segment list found")

        bgp_as_path_segment = bgp_as_path_segment_list[0]
        bgp_as_path_segment.SegmentType.Single("asseq")
        parsed_paths = [
            tuple(int(asn) for asn in as_path.split()) for as_path in as_path_pool
        ]
        max_as_path_length = max(len(as_path) for as_path in parsed_paths)
        bgp_as_path_segment.NumberOfAsNumberInSegment = max_as_path_length
        self.logger.info(f"Maximum AS path length in pool: {max_as_path_length}")

        bgp_as_number_list = bgp_as_path_segment.BgpAsNumberList.find()
        if not bgp_as_number_list:
            # Same materialization race as the segment list above, one level
            # down: NumberOfAsNumberInSegment has to be committed before the
            # per-position rows exist.
            self.logger.info(
                "AS number list not materialized yet; committing pending "
                "changes and retrying"
            )
            self.apply_changes()
            bgp_as_number_list = bgp_as_path_segment.BgpAsNumberList.find()
        if not bgp_as_number_list:
            raise ValueError("No BGP AS number list found")

        position_values = self._build_as_path_position_values(
            parsed_paths, max_as_path_length
        )
        self._apply_as_positions_concurrently(bgp_as_number_list, position_values)
        self.logger.info("Successfully configured AS path distribution")
        self.logger.info(
            f"  - Each route will get ONE AS path from the {len(as_path_pool)}-path pool"
        )
        self.logger.info(
            "  - AS paths will cycle: route 1 → path 1, route 2 → path 2, ..."
        )

    def configure_as_path_pool_on_route_property(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        as_path_pool: t.List[str],
    ) -> None:
        """Configure AS paths on an already-resolved BGP route property."""
        self._program_as_path_pool_on_route_property(bgp_route_prop, as_path_pool)

    def configure_as_path_segment_pools_on_route_property(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        segment_pools: t.Sequence[t.Tuple[str, t.Sequence[str]]],
    ) -> None:
        """Configure multiple AS-path segment pools on one route property."""
        normalized = self._normalize_as_path_segment_pools(segment_pools)
        prepared_segments, original_segment_count = self._prepare_as_path_segments(
            bgp_route_prop, normalized
        )
        try:
            snapshots = self._capture_as_path_segment_values(
                bgp_route_prop, prepared_segments, original_segment_count
            )
        except Exception as error:
            try:
                self._restore_as_path_segment_structure(
                    bgp_route_prop, prepared_segments, original_segment_count
                )
            except Exception as rollback_error:
                raise RuntimeError(
                    "AS path segment snapshot failed "
                    f"({self._bounded_rollback_error(error)}); rollback also failed "
                    f"({self._bounded_rollback_error(rollback_error)})"
                ) from error
            raise
        try:
            bgp_route_prop.EnableAsPathSegments.Single(True)
            for (segment_type, _width, position_values), (
                segment,
                slots,
                _original_width,
            ) in zip(normalized, prepared_segments):
                segment.SegmentType.Single(segment_type)
                self._apply_as_positions_concurrently(slots, position_values)
        except Exception as error:
            try:
                self._rollback_as_path_segment_programming(
                    bgp_route_prop,
                    prepared_segments,
                    original_segment_count,
                    snapshots,
                )
            except Exception as rollback_error:
                raise RuntimeError(
                    "AS path segment programming failed "
                    f"({self._bounded_rollback_error(error)}); rollback also failed "
                    f"({self._bounded_rollback_error(rollback_error)})"
                ) from error
            raise

    def _normalize_as_path_segment_pools(
        self,
        segment_pools: t.Sequence[t.Tuple[str, t.Sequence[str]]],
    ) -> t.List[t.Tuple[str, int, t.List[t.List[int]]]]:
        if not segment_pools:
            raise ValueError("AS path segment pools must not be empty")
        normalized: t.List[t.Tuple[str, int, t.List[t.List[int]]]] = []
        row_count: t.Optional[int] = None
        for segment_type, paths in segment_pools:
            ixia_type = str(segment_type).lower()
            if ixia_type not in {"asseq", "asset"}:
                raise ValueError(f"unsupported AS path segment type {segment_type!r}")
            path_values = list(paths)
            parsed_paths = [
                tuple(int(asn) for asn in path.split()) for path in path_values
            ]
            if not path_values or any(not path for path in parsed_paths):
                raise ValueError(f"{ixia_type} AS path pool must not be empty")
            if row_count is None:
                row_count = len(path_values)
            elif len(path_values) != row_count:
                raise ValueError("AS path segment pools must have equal row counts")
            widths = {len(path) for path in parsed_paths}
            if len(widths) != 1:
                raise ValueError(
                    f"{ixia_type} AS path pool must have one fixed positive width"
                )
            width = next(iter(widths))
            position_values = self._build_as_path_position_values(parsed_paths, width)
            normalized.append((ixia_type, width, position_values))
        return normalized

    def _prepare_as_path_segments(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        normalized: t.Sequence[t.Tuple[str, int, t.List[t.List[int]]]],
    ) -> t.Tuple[t.List[t.Tuple[t.Any, t.Sequence[t.Any], int]], int]:
        original_segment_count = int(bgp_route_prop.NoOfASPathSegmentsPerRouteRange)
        prepared_segments: t.List[t.Tuple[t.Any, t.Sequence[t.Any], int]] = []
        original_widths: t.List[t.Tuple[t.Any, int]] = []
        try:
            bgp_route_prop.NoOfASPathSegmentsPerRouteRange = len(normalized)
            segments = bgp_route_prop.BgpAsPathSegmentList.find()
            if len(segments) < len(normalized):
                raise ValueError(
                    f"AS path segment list has {len(segments)} entries, "
                    f"expected at least {len(normalized)}"
                )
            for index, (_segment_type, width, _values) in enumerate(normalized):
                segment = segments[index]
                original_width = int(segment.NumberOfAsNumberInSegment)
                original_widths.append((segment, original_width))
                segment.NumberOfAsNumberInSegment = width
                slots = segment.BgpAsNumberList.find()
                prepared_segments.append((segment, slots, original_width))
                if len(slots) < width:
                    raise ValueError(
                        f"AS path segment {index} has {len(slots)} slots, "
                        f"expected at least {width}"
                    )
        except Exception as error:
            try:
                self._restore_as_path_segment_structure(
                    bgp_route_prop,
                    tuple(
                        (segment, (), original_width)
                        for segment, original_width in original_widths
                    ),
                    original_segment_count,
                )
            except Exception as rollback_error:
                raise RuntimeError(
                    "AS path segment preparation failed "
                    f"({self._bounded_rollback_error(error)}); rollback also failed "
                    f"({self._bounded_rollback_error(rollback_error)})"
                ) from error
            raise
        return prepared_segments, original_segment_count

    def _capture_as_path_segment_values(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        prepared_segments: t.Sequence[t.Tuple[t.Any, t.Sequence[t.Any], int]],
        original_segment_count: int,
    ) -> t.List[t.Tuple[str, t.Any, t.Tuple[t.Any, ...]]]:
        handles = [("route.enable", bgp_route_prop.EnableAsPathSegments)]
        for segment_index, (segment, slots, original_width) in enumerate(
            prepared_segments[:original_segment_count]
        ):
            handles.append((f"segment[{segment_index}].type", segment.SegmentType))
            for slot_index, slot in enumerate(slots[:original_width]):
                handles.extend(
                    (
                        (
                            f"segment[{segment_index}].slot[{slot_index}].asn",
                            slot.AsNumber,
                        ),
                        (
                            f"segment[{segment_index}].slot[{slot_index}].enable",
                            slot.EnableASNumber,
                        ),
                    )
                )
        return [(label, handle, tuple(handle.Values)) for label, handle in handles]

    def _restore_ixia_values(self, handle: t.Any, values: t.Sequence[t.Any]) -> None:
        if not values:
            raise ValueError("cannot restore an empty IXIA multivalue snapshot")
        if len(values) == 1:
            handle.Single(values[0])
        else:
            handle.ValueList(list(values))

    @staticmethod
    def _bounded_rollback_error(error: Exception, limit: int = 256) -> str:
        rendered = repr(error)
        return rendered if len(rendered) <= limit else f"{rendered[: limit - 3]}..."

    def _restore_as_path_segment_structure(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        prepared_segments: t.Sequence[t.Tuple[t.Any, t.Sequence[t.Any], int]],
        original_segment_count: int,
    ) -> None:
        failed_count = 0
        failed_sample = []
        for segment_index, (segment, _slots, original_width) in enumerate(
            prepared_segments
        ):
            try:
                segment.NumberOfAsNumberInSegment = original_width
            except Exception as error:
                failed_count += 1
                if len(failed_sample) < 10:
                    failed_sample.append(
                        f"segment[{segment_index}].width: "
                        f"{self._bounded_rollback_error(error)}"
                    )
        try:
            bgp_route_prop.NoOfASPathSegmentsPerRouteRange = original_segment_count
        except Exception as error:
            failed_count += 1
            if len(failed_sample) < 10:
                failed_sample.append(
                    f"route.segment_count: {self._bounded_rollback_error(error)}"
                )
        if failed_count:
            raise RuntimeError(
                "AS path segment structural rollback errors: "
                f"failed_count={failed_count}, failed_sample={failed_sample}"
            )

    def _rollback_as_path_segment_programming(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        prepared_segments: t.Sequence[t.Tuple[t.Any, t.Sequence[t.Any], int]],
        original_segment_count: int,
        snapshots: t.Sequence[t.Tuple[str, t.Any, t.Tuple[t.Any, ...]]],
    ) -> None:
        failed_count = 0
        failed_sample = []
        restored_count = 0
        restored_sample = []
        for label, handle, values in reversed(snapshots):
            try:
                self._restore_ixia_values(handle, values)
            except Exception as error:
                failed_count += 1
                if len(failed_sample) < 10:
                    failed_sample.append(
                        f"{label}: {self._bounded_rollback_error(error)}"
                    )
            else:
                restored_count += 1
                if len(restored_sample) < 5:
                    restored_sample.append(label)
        try:
            self._restore_as_path_segment_structure(
                bgp_route_prop, prepared_segments, original_segment_count
            )
        except Exception as error:
            failed_count += 1
            if len(failed_sample) < 10:
                failed_sample.append(
                    f"structure: {self._bounded_rollback_error(error)}"
                )
        if failed_count:
            raise RuntimeError(
                "AS path segment rollback errors: "
                f"failed_count={failed_count}, failed_sample={failed_sample}, "
                f"restored_count={restored_count}, "
                f"restored_sample={restored_sample}"
            )

    def _write_tcp_window_on_device_group(
        self,
        device_group: t.Any,
        tcp_window_size_bytes: int,
    ) -> _BgpPeerTcpWindowWriteResult:
        matched_peers = 0
        unsupported_peers = 0
        verified_peers = 0
        for ethernet in device_group.Ethernet.find():
            peer_sets = (
                (
                    "v6",
                    (
                        peer
                        for ipv6 in ethernet.Ipv6.find()
                        for peer in ipv6.BgpIpv6Peer.find()
                    ),
                ),
                (
                    "v4",
                    (
                        peer
                        for ipv4 in ethernet.Ipv4.find()
                        for peer in ipv4.BgpIpv4Peer.find()
                    ),
                ),
            )
            for ip_family, peers in peer_sets:
                result = self._write_tcp_window_on_peers(
                    peers=peers,
                    dg_name=device_group.Name,
                    ip_family=ip_family,
                    tcp_window_size_bytes=tcp_window_size_bytes,
                )
                matched_peers += result.matched
                unsupported_peers += result.unsupported
                verified_peers += result.verified
        return _BgpPeerTcpWindowWriteResult(
            matched=matched_peers,
            unsupported=unsupported_peers,
            verified=verified_peers,
        )

    @external_api
    def configure_bgp_peer_tcp_window_size(
        self,
        hostname: str,
        interface: str,
        device_group_regex: str,
        tcp_window_size_bytes: int,
    ) -> int:
        """Reduce the TCP receive window on every BGP peer under DeviceGroups
        matching ``device_group_regex`` to ``tcp_window_size_bytes``. Used to
        induce DUT adj-RIB-out backpressure on a subset of BGP peers (spec-
        loyal fast/slow asymmetry test) -- IxNetwork BGP peers otherwise drain
        at line rate and DUT's send path never fills, so the "fast peers not
        held back by slow peers" spec claim isn't naturally testable.

        The write targets ``BgpIpv6Peer.TcpWindowSizeInBytes`` /
        ``BgpIpv4Peer.TcpWindowSizeInBytes`` directly (verified 2026-07-02 on
        bag013 -- ``Ethernet.Tcp`` doesn't exist; the only tcp-shaped attr on
        the peer is ``TcpWindowSizeInBytes``). It calls neither
        ``stop_protocols()`` nor ``apply_changes()`` and is safe to run mid-
        storm; callers issue ``apply_changes`` themselves.

        This API changes live state outside the declarative cache key. It
        requires normal IXIA session teardown so the changed value cannot leak
        into a later test. The current backpressure test also disables IXIA
        caching.

        The operation is not atomic. If one peer fails after another peer is
        verified, the verified value remains applied. Retry the operation after
        a transient failure. Rebuild or restore the IXIA session when abandoning
        the operation.

        Args:
            device_group_regex: Regex matching DGs whose peers should be
                throttled (e.g. r"^DEVICE_GROUP_IPV6_EBGP_SLOW$").
            tcp_window_size_bytes: New TCP window size in bytes. Use ~1500 to
                force flow-control on every UPDATE.

        Returns:
            Number of peers whose requested window was verified.

        Raises:
            RuntimeError: If the requested value is invalid, the regex matches
                no DG, a matched DG has no BGP peers, any matched peer lacks
                TCP-window support, or any supported peer does not verify the
                value. A partial write would leave an intended peer unthrottled.
        """
        try:
            validate_ixia_bgp_tcp_window_size_bytes(tcp_window_size_bytes)
        except (TypeError, ValueError) as error:
            raise RuntimeError(
                "[configure_bgp_peer_tcp_window_size] invalid "
                f"TcpWindowSizeInBytes value: {error}"
            ) from error
        if not self.teardown_session:
            raise RuntimeError(
                "[configure_bgp_peer_tcp_window_size] requires IXIA session "
                "teardown because it changes live state outside the "
                "declarative cache; set teardown_session=True"
            )
        device_groups = self.find_device_groups(regex=device_group_regex)
        if not device_groups:
            raise RuntimeError(
                f"[configure_bgp_peer_tcp_window_size] no DGs match "
                f"regex={device_group_regex!r}"
            )
        matched_peers = 0
        unsupported_peers = 0
        verified_peers = 0
        for dg in device_groups:
            result = self._write_tcp_window_on_device_group(dg, tcp_window_size_bytes)
            matched_peers += result.matched
            unsupported_peers += result.unsupported
            verified_peers += result.verified
        self._assert_bgp_peer_tcp_window_outcome(
            device_group_regex=device_group_regex,
            device_group_count=len(device_groups),
            tcp_window_size_bytes=tcp_window_size_bytes,
            matched_peers=matched_peers,
            unsupported_peers=unsupported_peers,
            verified_peers=verified_peers,
        )
        return verified_peers

    def _assert_bgp_peer_tcp_window_outcome(
        self,
        *,
        device_group_regex: str,
        device_group_count: int,
        tcp_window_size_bytes: int,
        matched_peers: int,
        unsupported_peers: int,
        verified_peers: int,
    ) -> None:
        supported_peers = matched_peers - unsupported_peers
        if matched_peers == 0:
            raise RuntimeError(
                f"[configure_bgp_peer_tcp_window_size] regex="
                f"{device_group_regex!r} matched {device_group_count} DG(s), "
                "but their IxNetwork trees contain no BGP peers"
            )
        if supported_peers == 0:
            raise RuntimeError(
                f"[configure_bgp_peer_tcp_window_size] regex="
                f"{device_group_regex!r} matched {device_group_count} DG(s), "
                "but none of their BGP peers support TcpWindowSizeInBytes. "
                "The downstream fast/slow-asymmetry gates require at least "
                "one throttled peer."
            )
        unverified_supported_peers = supported_peers - verified_peers
        if unsupported_peers:
            unverified_detail = (
                f" and {unverified_supported_peers} supported peer(s) did not verify"
                if unverified_supported_peers
                else ""
            )
            raise RuntimeError(
                f"[configure_bgp_peer_tcp_window_size] regex="
                f"{device_group_regex!r} matched {matched_peers} BGP peer(s), "
                f"but {unsupported_peers} peer(s) do not support "
                f"TcpWindowSizeInBytes{unverified_detail}. Every matched peer "
                "must be throttled. "
                "Successful peer writes remain applied; retry this operation "
                "or rebuild or restore the IXIA session."
            )
        if verified_peers != supported_peers:
            raise RuntimeError(
                f"[configure_bgp_peer_tcp_window_size] regex="
                f"{device_group_regex!r} matched {device_group_count} DG(s) "
                f"and {supported_peers} supported peer(s), but only "
                f"{verified_peers} peer(s) accepted and verified "
                "TcpWindowSizeInBytes="
                f"{tcp_window_size_bytes}. Downstream fast/slow-asymmetry "
                "gates require every supported matched peer to be throttled. "
                "Successful peer writes remain applied; retry this operation "
                "or rebuild or restore the IXIA session."
            )

    def _write_tcp_window_on_peers(
        self,
        *,
        peers,
        dg_name: str,
        ip_family: str,
        tcp_window_size_bytes: int,
    ) -> _BgpPeerTcpWindowWriteResult:
        """Set and verify ``TcpWindowSizeInBytes`` on each peer.

        Return labeled matched, unsupported, and verified peer counts.
        """
        matched = 0
        unsupported = 0
        verified = 0
        for peer in peers:
            matched += 1
            peer_name = "<unnamed>"
            try:
                peer_name = str(getattr(peer, "Name", peer_name))
                self._set_and_verify_bgp_peer_tcp_window(
                    bgp_peer_obj=peer,
                    tcp_window_size_bytes=tcp_window_size_bytes,
                    scope_label=f"DG={dg_name!r} {ip_family}",
                    desired_bgp_name=peer_name,
                    readback_attempts=_BGP_TCP_WINDOW_IMPERATIVE_READBACK_ATTEMPTS,
                    readback_retry_seconds=(
                        _BGP_TCP_WINDOW_IMPERATIVE_READBACK_RETRY_SECONDS
                    ),
                )
                verified += 1
            except _BgpPeerTcpWindowUnsupportedError as error:
                unsupported += 1
                self.logger.warning(
                    "[configure_bgp_peer_tcp_window_size] skipped unsupported "
                    f"DG={dg_name!r} {ip_family} Peer={peer_name!r}: {error!s}"
                )
            except (
                _BgpPeerTcpWindowOperationError,
                IxnIxNetworkError,
                UhdIxNetworkError,
                RequestException,
            ) as error:
                self.logger.warning(
                    "[configure_bgp_peer_tcp_window_size] could not set and "
                    f"verify TcpWindowSizeInBytes={tcp_window_size_bytes} on "
                    f"DG={dg_name!r} {ip_family} Peer={peer_name!r}: {error!s}"
                )
        return _BgpPeerTcpWindowWriteResult(
            matched=matched,
            unsupported=unsupported,
            verified=verified,
        )

    @external_api
    def configure_community_pool(
        self,
        hostname: str,
        interface: str,
        community_combinations: t.List[t.List[str]],
        restart_protocols: bool = True,
        device_group_regex: str = ".*",
        stop_protocols: bool = True,
    ) -> bool:
        """
        Configure diverse community combinations for each prefix using Ixia API.

        This method distributes different community combinations across routes,
        enabling testing of constant attribute storage with multiple communities per prefix.

        Note: Current implementation enables communities but does not yet apply
        combinations via Ixia's API. This requires additional Ixia API work
        similar to AS path distribution.

        Args:
            hostname: The hostname of the device
            interface: The interface to configure communities for
            community_combinations: List of community lists, one per prefix.
                Example: [["100:1", "100:2"], ["100:2", "100:3"], ...]
            restart_protocols: Whether to restart protocols after configuring (default: True)
            device_group_regex: Regex to filter device groups by name (default: ".*" matches all)
            stop_protocols: Whether to call ``stop_protocols()`` before the config
                write (default: True). Default preserves legacy behavior. Set to
                False ONLY when the caller knows the topology can absorb the
                config change in-place — otherwise the unconditional stop here
                can cascade-reset every BGP TCP session across every DG on the
                chassis at scale (peers see errno 104 Connection reset by peer
                within milliseconds of the first pool-config call).

        Returns:
            bool: True if successful, False otherwise

        Example:
            >>> combinations = [
            ...     ["100:1", "100:2", "100:3"],
            ...     ["100:2", "100:3", "100:4"],
            ... ]
            >>> success = ixia.configure_community_pool(
            ...     hostname="arista01",
            ...     interface="Ethernet1",
            ...     community_combinations=combinations,
            ... )
        """
        import re

        try:
            self.logger.info(
                f"Configuring community combinations for {hostname}:{interface} "
                f"(device_group_regex={device_group_regex})"
            )

            if not community_combinations:
                self.logger.warning("Empty community combinations provided")
                return False

            communities_per_prefix = len(community_combinations[0])

            # Stop protocols before making changes (opt-in to avoid chassis-wide cascade)
            if stop_protocols:
                self.logger.info("Stopping protocols before configuring community pool")
                self.stop_protocols_and_wait()
            else:
                self.logger.info(
                    "Skipping stop_protocols (caller opted out — config write "
                    "expected to land in-place without TCP session reset)"
                )

            # Find device groups for the specified interface
            device_groups = self.get_device_groups_by_port_and_interface(
                hostname, interface
            )

            if not device_groups:
                self.logger.error(
                    f"Could not find device groups for {hostname}:{interface}"
                )
                return False

            self.logger.info(f"Found {len(device_groups)} device groups")

            dg_pattern = re.compile(device_group_regex, re.IGNORECASE)

            # Process each device group
            for device_group in device_groups:
                if not dg_pattern.search(device_group.Name):
                    self.logger.debug(
                        f"Skipping device group {device_group.Name} "
                        f"(does not match regex '{device_group_regex}')"
                    )
                    continue

                # Find all network groups in the device group
                network_groups = device_group.NetworkGroup.find()

                if not network_groups:
                    self.logger.warning(
                        f"No network groups found in device group {device_group.Name}"
                    )
                    continue

                self.logger.info(
                    f"Found {len(network_groups)} network groups in device group {device_group.Name}"
                )

                # Configure communities for each network group
                for network_group in network_groups:
                    # Configure IPv4 prefix pools
                    for ip_prefix_pool in network_group.Ipv4PrefixPools.find():
                        bgp_route_properties = ip_prefix_pool.BgpIPRouteProperty.find()
                        if bgp_route_properties:
                            self._configure_community_pool_on_route_property(
                                bgp_route_properties[0], community_combinations
                            )
                        else:
                            self.logger.warning(
                                f"No BgpIPRouteProperty found for IPv4 prefix pool in {network_group.Name}"
                            )

                    # Configure IPv6 prefix pools
                    for ip_prefix_pool in network_group.Ipv6PrefixPools.find():
                        bgp_route_properties = (
                            ip_prefix_pool.BgpV6IPRouteProperty.find()
                        )
                        if bgp_route_properties:
                            self._configure_community_pool_on_route_property(
                                bgp_route_properties[0], community_combinations
                            )
                        else:
                            self.logger.warning(
                                f"No BgpV6IPRouteProperty found for IPv6 prefix pool in {network_group.Name}"
                            )

            self.logger.info(
                f"Generated {len(community_combinations)} community combinations "
                f"with {communities_per_prefix} communities each"
            )

            # Apply the changes
            self.apply_changes()
            self.logger.info(
                f"Successfully configured community pool for {hostname}:{interface}"
            )

            # Restart protocols if requested
            if restart_protocols:
                self.logger.info(
                    "Restarting protocols after configuring community pool"
                )
                self.start_protocols()

            return True

        except Exception as e:
            self.logger.error(f"Error configuring community pool: {str(e)}")
            # Try to restart protocols in case of error
            try:
                if restart_protocols:
                    self.logger.info("Attempting to restart protocols after error")
                    self.start_protocols()
            except Exception as restart_error:
                self.logger.error(f"Error restarting protocols: {str(restart_error)}")
            return False

    def _configure_community_pool_on_route_property(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        community_combinations: t.List[t.List[str]],
    ) -> None:
        """
        Configure community pool on a BGP route property using ValueList API.

        This method distributes community combinations from the pool across routes
        cyclically using Ixia's ValueList feature.

        Args:
            bgp_route_prop: BGP route property object
            community_combinations: List of community lists (one per route)
                Example: [["100:1", "100:2"], ["100:3", "100:4"], ...]
        """
        try:
            self._program_community_pool_on_route_property(
                bgp_route_prop, community_combinations, fail_closed=False
            )
        except Exception as e:
            self.logger.warning(f"Error configuring community pool: {str(e)}")

    @staticmethod
    def _community_value(community: str) -> int:
        if ":" not in community:
            return int(community)
        as_num, value = community.split(":")
        return (int(as_num) << 16) | int(value)

    def _validate_community_combinations(
        self, community_combinations: t.List[t.List[str]]
    ) -> int:
        if not community_combinations:
            raise ValueError("Community combinations must not be empty")
        width = len(community_combinations[0])
        if width == 0 or any(
            len(combination) != width for combination in community_combinations
        ):
            raise ValueError("Community combinations must have one consistent width")
        for combination in community_combinations:
            for community in combination:
                self._community_value(community)
        return width

    @staticmethod
    def _validate_community_positions(
        bgp_community_list: t.Sequence[t.Any], communities_per_prefix: int
    ) -> None:
        if len(bgp_community_list) < communities_per_prefix:
            raise ValueError(
                "Not enough community list entries: "
                f"expected {communities_per_prefix}, got {len(bgp_community_list)}"
            )
        for community_idx, bgp_community in enumerate(
            bgp_community_list[:communities_per_prefix]
        ):
            if not all(
                hasattr(bgp_community, attribute)
                for attribute in ("Type", "AsNumber", "LastTwoOctets")
            ):
                raise ValueError(
                    f"Community position {community_idx} is missing required fields"
                )

    def _prepare_community_positions(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        communities_per_prefix: int,
        *,
        fail_closed: bool,
    ) -> t.Sequence[t.Any] | None:
        for attribute in (
            "EnableCommunity",
            "NoOfCommunities",
            "BgpCommunitiesList",
        ):
            if hasattr(bgp_route_prop, attribute):
                continue
            message = f"{attribute} attribute not found"
            if fail_closed:
                raise ValueError(message)
            self.logger.warning(message)
            return None

        bgp_route_prop.EnableCommunity.Single(True)
        self.logger.info("Enabled communities on route property")
        bgp_route_prop.NoOfCommunities = communities_per_prefix
        self.logger.info(
            f"Set NoOfCommunities to {communities_per_prefix} communities per prefix"
        )
        positions = bgp_route_prop.BgpCommunitiesList.find()
        if positions is None:
            positions = ()
        if fail_closed:
            self._validate_community_positions(positions, communities_per_prefix)
        elif not positions:
            self.logger.warning(
                "No BGP community objects found in BgpCommunitiesList after enabling"
            )
            return None
        return positions

    def _community_values_for_position(
        self,
        community_combinations: t.Sequence[t.Sequence[str]],
        position_index: int,
        *,
        fail_closed: bool,
    ) -> t.List[int]:
        values = []
        for combination in community_combinations:
            if position_index >= len(combination):
                values.append(0)
                continue
            community = combination[position_index]
            try:
                values.append(self._community_value(community))
            except ValueError as error:
                if fail_closed:
                    raise
                self.logger.warning(f"Invalid community format '{community}': {error}")
                values.append(0)
        return values

    @staticmethod
    def _write_community_position(position: t.Any, values: t.Sequence[int]) -> None:
        if hasattr(position, "Type"):
            position.Type.Single("manual")
        if hasattr(position, "AsNumber"):
            position.AsNumber.ValueList([community >> 16 for community in values])
        if hasattr(position, "LastTwoOctets"):
            position.LastTwoOctets.ValueList(
                [community & 0xFFFF for community in values]
            )

    def _program_community_pool_on_route_property(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        community_combinations: t.List[t.List[str]],
        *,
        fail_closed: bool,
    ) -> None:
        if fail_closed:
            communities_per_prefix = self._validate_community_combinations(
                community_combinations
            )
        elif not community_combinations:
            self.logger.warning("Empty community combinations provided")
            return
        else:
            communities_per_prefix = len(community_combinations[0])

        bgp_community_list = self._prepare_community_positions(
            bgp_route_prop,
            communities_per_prefix,
            fail_closed=fail_closed,
        )
        if bgp_community_list is None:
            return

        self.logger.info(
            f"Found {len(bgp_community_list)} community positions to configure"
        )
        for community_idx in range(communities_per_prefix):
            if community_idx >= len(bgp_community_list):
                self.logger.warning(
                    f"Not enough community list entries ({len(bgp_community_list)}) "
                    f"for {communities_per_prefix} communities"
                )
                break

            community_values_at_position = self._community_values_for_position(
                community_combinations,
                community_idx,
                fail_closed=fail_closed,
            )
            self._write_community_position(
                bgp_community_list[community_idx], community_values_at_position
            )
            self.logger.debug(
                f"Community position {community_idx}: cycling through "
                f"{len(community_values_at_position)} values"
            )

        self.logger.info(
            f"Successfully configured community distribution for {len(community_combinations)} routes"
        )
        self.logger.info(
            f"  - Each route will get {communities_per_prefix} communities from the pool"
        )
        self.logger.info(
            "  - Communities will cycle: route 1 → combination 1, route 2 → combination 2, ..."
        )

    def configure_community_pool_on_route_property(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        community_combinations: t.List[t.List[str]],
    ) -> None:
        """Configure communities on an already-resolved BGP route property."""
        self._program_community_pool_on_route_property(
            bgp_route_prop, community_combinations, fail_closed=True
        )

    @external_api
    def configure_extended_community_pool(
        self,
        hostname: str,
        interface: str,
        extended_community_combinations: t.List[t.List[str]],
        restart_protocols: bool = True,
        device_group_regex: str = ".*",
        stop_protocols: bool = True,
        fail_closed: bool = False,
    ) -> bool:
        """
        Configure diverse extended community combinations for each prefix using Ixia API.

        This method distributes different extended community combinations across routes,
        enabling testing of constant attribute storage with multiple extended communities
        per prefix.

        Note: Current implementation enables extended communities but does not yet apply
        combinations via Ixia's API. This requires additional Ixia API work
        similar to AS path distribution.

        Args:
            hostname: The hostname of the device
            interface: The interface to configure extended communities for
            extended_community_combinations: List of extended community lists, one per prefix.
                Example: [["rt:100:1", "rt:100:2"], ["rt:100:2", "rt:100:3"], ...]
            restart_protocols: Whether to restart protocols after configuring (default: True)
            device_group_regex: Regex to filter device groups by name (default: ".*" matches all)
            stop_protocols: Whether to call ``stop_protocols()`` before the config
                write (default: True). Default preserves legacy behavior. Set to
                False ONLY when the caller knows the topology can absorb the
                config change in-place — otherwise the unconditional stop here
                can cascade-reset every BGP TCP session across every DG on the
                chassis at scale.

        Returns:
            bool: True if successful, False otherwise

        Example:
            >>> combinations = [
            ...     ["rt:100:1", "rt:100:2", "rt:100:3"],
            ...     ["rt:100:2", "rt:100:3", "rt:100:4"],
            ... ]
            >>> success = ixia.configure_extended_community_pool(
            ...     hostname="arista01",
            ...     interface="Ethernet1",
            ...     extended_community_combinations=combinations,
            ... )
        """
        import re

        try:
            self.logger.info(
                f"Configuring extended community combinations for {hostname}:{interface} "
                f"(device_group_regex={device_group_regex})"
            )

            if not extended_community_combinations:
                self.logger.warning("Empty extended community combinations provided")
                return False

            ext_communities_per_prefix = len(extended_community_combinations[0])

            # Stop protocols before making changes (opt-in to avoid chassis-wide cascade)
            if stop_protocols:
                self.logger.info(
                    "Stopping protocols before configuring extended community pool"
                )
                self.stop_protocols_and_wait()
            else:
                self.logger.info(
                    "Skipping stop_protocols (caller opted out — config write "
                    "expected to land in-place without TCP session reset)"
                )

            # Find device groups for the specified interface
            device_groups = self.get_device_groups_by_port_and_interface(
                hostname, interface
            )

            if not device_groups:
                self.logger.error(
                    f"Could not find device groups for {hostname}:{interface}"
                )
                return False

            self.logger.info(f"Found {len(device_groups)} device groups")

            dg_pattern = re.compile(device_group_regex, re.IGNORECASE)

            # Process each device group
            for device_group in device_groups:
                if not dg_pattern.search(device_group.Name):
                    self.logger.debug(
                        f"Skipping device group {device_group.Name} "
                        f"(does not match regex '{device_group_regex}')"
                    )
                    continue

                # Find all network groups in the device group
                network_groups = device_group.NetworkGroup.find()

                if not network_groups:
                    self.logger.warning(
                        f"No network groups found in device group {device_group.Name}"
                    )
                    continue

                self.logger.info(
                    f"Found {len(network_groups)} network groups in device group {device_group.Name}"
                )

                # Configure extended communities for each network group
                for network_group in network_groups:
                    # Configure IPv4 prefix pools
                    for ip_prefix_pool in network_group.Ipv4PrefixPools.find():
                        bgp_route_properties = ip_prefix_pool.BgpIPRouteProperty.find()
                        if bgp_route_properties:
                            self._configure_extended_community_pool_on_route_property(
                                bgp_route_properties[0],
                                extended_community_combinations,
                                fail_closed=fail_closed,
                            )
                        else:
                            self.logger.warning(
                                f"No BgpIPRouteProperty found for IPv4 prefix pool in {network_group.Name}"
                            )

                    # Configure IPv6 prefix pools
                    for ip_prefix_pool in network_group.Ipv6PrefixPools.find():
                        bgp_route_properties = (
                            ip_prefix_pool.BgpV6IPRouteProperty.find()
                        )
                        if bgp_route_properties:
                            self._configure_extended_community_pool_on_route_property(
                                bgp_route_properties[0],
                                extended_community_combinations,
                                fail_closed=fail_closed,
                            )
                        else:
                            self.logger.warning(
                                f"No BgpV6IPRouteProperty found for IPv6 prefix pool in {network_group.Name}"
                            )

            self.logger.info(
                f"Generated {len(extended_community_combinations)} extended community combinations "
                f"with {ext_communities_per_prefix} extended communities each"
            )

            # Apply the changes
            self.apply_changes()
            self.logger.info(
                f"Successfully configured extended community pool for {hostname}:{interface}"
            )

            # Restart protocols if requested
            if restart_protocols:
                self.logger.info(
                    "Restarting protocols after configuring extended community pool"
                )
                self.start_protocols()

            return True

        except Exception as e:
            self.logger.error(f"Error configuring extended community pool: {str(e)}")
            # Try to restart protocols in case of error
            try:
                if restart_protocols:
                    self.logger.info("Attempting to restart protocols after error")
                    self.start_protocols()
            except Exception as restart_error:
                self.logger.error(f"Error restarting protocols: {str(restart_error)}")
            return False

    def _configure_extended_community_pool_on_route_property(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        extended_community_combinations: t.List[t.List[str]],
        *,
        fail_closed: bool = False,
    ) -> None:
        try:
            self._program_extended_community_pool_on_route_property(
                bgp_route_prop,
                extended_community_combinations,
            )
        except Exception as error:
            if fail_closed:
                raise
            self.logger.warning(
                f"Error configuring extended community route property: {error}"
            )

    def _program_extended_community_pool_on_route_property(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        extended_community_combinations: t.List[t.List[str]],
    ) -> None:
        """
        Configure extended community pool on a BGP route property using ValueList API.

        This method distributes extended community combinations from the pool across routes
        cyclically using Ixia's ValueList feature.

        Args:
            bgp_route_prop: BGP route property object
            extended_community_combinations: List of extended community lists (one per route)
                Example: [["rt:100:1", "rt:100:2"], ["rt:100:3", "rt:100:4"], ...]
        """
        if not extended_community_combinations:
            raise ValueError("extended community combinations must not be empty")
        ext_communities_per_prefix = len(extended_community_combinations[0])
        if ext_communities_per_prefix == 0 or any(
            len(combination) != ext_communities_per_prefix
            for combination in extended_community_combinations
        ):
            raise ValueError(
                "extended community combinations must have one consistent width"
            )

        positions = self._initialize_extended_community_positions(
            bgp_route_prop,
            ext_communities_per_prefix,
            len(extended_community_combinations),
        )
        if len(positions) != ext_communities_per_prefix:
            raise ValueError(
                "extended community position count mismatch: "
                f"expected {ext_communities_per_prefix}, got {len(positions)}"
            )

        for position_index, position in enumerate(positions):
            values = self._build_extended_community_position_values(
                extended_community_combinations, position_index
            )
            self._write_extended_community_position(
                position,
                values,
                position_index,
                ext_communities_per_prefix,
                len(extended_community_combinations),
            )

        self.logger.info(
            "Configured %d extended-community position(s) across %d route row(s)",
            ext_communities_per_prefix,
            len(extended_community_combinations),
        )

    def configure_extended_community_pool_on_route_property(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        extended_community_combinations: t.List[t.List[str]],
    ) -> None:
        """Configure extended communities on a resolved BGP route property."""
        self._configure_extended_community_pool_on_route_property(
            bgp_route_prop,
            extended_community_combinations,
            fail_closed=True,
        )

    def _initialize_extended_community_positions(
        self,
        bgp_route_prop: t.Union["BgpIPRouteProperty", "BgpV6IPRouteProperty"],
        position_count: int,
        route_row_count: int,
    ) -> t.Sequence[t.Any]:
        try:
            bgp_route_prop.EnableExtendedCommunity.Single(True)
            bgp_route_prop.NoOfExternalCommunities = position_count
            positions = bgp_route_prop.BgpExtendedCommunitiesList.find()
            if not positions:
                # Same materialization race as the AS-path segment list: the
                # rows EnableExtendedCommunity requests do not exist until the
                # pending change is committed.
                self.logger.info(
                    "Extended-community list not materialized yet; committing "
                    "pending changes and retrying"
                )
                self.apply_changes()
                positions = bgp_route_prop.BgpExtendedCommunitiesList.find()
            return positions
        except Exception:
            self.logger.exception(
                "Failed to initialize %d extended-community position(s) "
                "across %d route row(s)",
                position_count,
                route_row_count,
            )
            raise

    @staticmethod
    def _build_extended_community_position_values(
        combinations: t.Sequence[t.Sequence[str]],
        position_index: int,
    ) -> t.Tuple[
        t.List[str],
        t.List[str],
        t.List[int],
        t.List[int],
        t.List[int],
        t.List[int],
    ]:
        types: t.List[str] = []
        subtypes: t.List[str] = []
        as2_values: t.List[int] = []
        assigned4_values: t.List[int] = []
        as4_values: t.List[int] = []
        assigned2_values: t.List[int] = []
        for combination in combinations:
            parts = combination[position_index].split(":")
            if len(parts) == 2:
                kind = "rt"
                as_number, assigned_number = parts
            elif len(parts) == 3:
                kind, as_number, assigned_number = parts
            else:
                raise ValueError(
                    f"invalid extended community: {combination[position_index]!r}"
                )
            subtype = {
                "rt": "routetarget",
                "target": "routetarget",
                "soo": "origin",
            }.get(kind.lower())
            if subtype is None:
                raise ValueError(f"unsupported extended community type {kind!r}")
            asn = int(as_number)
            value = int(assigned_number)
            if not 0 <= asn <= 0xFFFFFFFF or not 0 <= value <= 0xFFFFFFFF:
                raise ValueError("extended community value is out of range")
            is_as2 = asn <= 0xFFFF
            if not is_as2 and value > 0xFFFF:
                raise ValueError(
                    "four-byte-AS extended community requires a two-byte "
                    "assigned number"
                )
            types.append("administratoras2octet" if is_as2 else "administratoras4octet")
            subtypes.append(subtype)
            as2_values.append(asn if is_as2 else 0)
            assigned4_values.append(value if is_as2 else 0)
            as4_values.append(asn if not is_as2 else 0)
            assigned2_values.append(value if not is_as2 else 0)
        return (
            types,
            subtypes,
            as2_values,
            assigned4_values,
            as4_values,
            assigned2_values,
        )

    def _write_multivalue(
        self,
        field: t.Any,
        values: t.Sequence[t.Any],
        label: str,
    ) -> None:
        """Write a per-route field, collapsing a constant column to ``Single()``.

        A ``ValueList`` uploads one entry per route. When every entry is the same
        value that payload carries no information: an extended community whose
        AS number is fixed still ships that AS number once per row. IxNetwork's
        ``Single()`` expresses the identical configuration as one scalar.

        This is not a micro-optimisation. An extended community decomposes into
        SIX per-route Multivalues, and for a pool of the form ``<asn>:<n>`` with
        a two-byte ASN, FIVE of them are constant -- including both string
        fields, which dominate the payload. Collapsing them turns tens of
        megabytes of REST body into five scalars.

        Falls back to ``ValueList`` whenever the column genuinely varies, so the
        configuration produced is identical either way.
        """
        if not values:
            raise ValueError(f"{label}: refusing to write an empty value list")

        first = values[0]
        if all(value == first for value in values):
            self.logger.info(
                f"  {label}: constant {first!r} across {len(values):,} row(s) "
                "-> Single()"
            )
            field.Single(first)
            return

        distinct = len(set(values))
        self.logger.info(
            f"  {label}: {distinct:,} distinct value(s) across {len(values):,} "
            "row(s) -> ValueList()"
        )
        field.ValueList(list(values))

    def _write_extended_community_position(
        self,
        position: t.Any,
        values: t.Tuple[
            t.List[str],
            t.List[str],
            t.List[int],
            t.List[int],
            t.List[int],
            t.List[int],
        ],
        position_index: int,
        position_count: int,
        route_row_count: int,
    ) -> None:
        (
            types,
            subtypes,
            as2_values,
            assigned4_values,
            as4_values,
            assigned2_values,
        ) = values
        try:
            self._write_multivalue(position.Type, types, "Type")
            self._write_multivalue(position.SubType, subtypes, "SubType")
            self._write_multivalue(
                position.AsNumber2Bytes, as2_values, "AsNumber2Bytes"
            )
            self._write_multivalue(
                position.AssignedNumber4Bytes, assigned4_values, "AssignedNumber4Bytes"
            )
            self._write_multivalue(
                position.AsNumber4Bytes, as4_values, "AsNumber4Bytes"
            )
            self._write_multivalue(
                position.AssignedNumber2Bytes, assigned2_values, "AssignedNumber2Bytes"
            )
        except Exception:
            self.logger.exception(
                "Failed to configure extended-community position %d of %d "
                "across %d route row(s)",
                position_index + 1,
                position_count,
                route_row_count,
            )
            raise

    def import_bgp_attribute_profile_from_configerator(
        self,
        bgp_route_import_file_path: str,
        base_path: str = "taac/bgp_attribute_profiles",
    ) -> str:
        """Import BGP attribute profile from configerator (or local FS).

        Args:
            bgp_route_import_file_path: Either a configerator-relative path
                (resolved as ``{base_path}/{bgp_route_import_file_path}``)
                OR an ABSOLUTE local filesystem path (anything starting
                with ``/``) for ephemeral, runtime-generated CSV fixtures
                that don't yet live in configerator. Added 2026-06-23 for
                the IcePack DLB pilot work — `gen_dlb_csv.py` writes
                temp CSVs to ``/tmp`` and the testconfig threads those
                paths in directly, bypassing the configerator
                round-trip. Once the CSV catalog stabilises the proper
                landing is to drop the fixtures under
                ``~/configerator/source/taac/bgp_attribute_profiles/dlb/``
                and switch the testconfig back to the relative path.
            base_path: The base path in configerator where BGP attribute profiles are stored.
                      Defaults to "taac/bgp_attribute_profiles". Ignored
                      when ``bgp_route_import_file_path`` is absolute.

        Returns:
            The config contents as a string
        """
        if bgp_route_import_file_path.startswith("/"):
            with open(bgp_route_import_file_path) as f:
                return f.read()
        bgp_route_attribute_profile_path = f"{base_path}/{bgp_route_import_file_path}"
        bgp_routes_config = self.cfgr_client.get_config_contents(
            bgp_route_attribute_profile_path
        )
        return bgp_routes_config

    def import_bgp_routes(
        self,
        port_identifier: str,
        ip_address_family: ixia_types.IpAddressFamily,
        import_bgp_routes_params_list: t.Sequence[ixia_types.ImportBgpRoutesParams],
        device_group_obj: "DeviceGroup",
        device_group_index: "DeviceGroupIndex",
    ) -> None:
        prefix_pool_attr_map = {
            ixia_types.IpAddressFamily.IPV4: (
                "Ipv4PrefixPools",
                DESIRED_V4_BGP_PREFIX_NAME,
            ),
            ixia_types.IpAddressFamily.IPV6: (
                "Ipv6PrefixPools",
                DESIRED_V6_BGP_PREFIX_NAME,
            ),
        }
        bgp_route_property_attr_map = {
            ixia_types.IpAddressFamily.IPV4: "BgpIPRouteProperty",
            ixia_types.IpAddressFamily.IPV6: "BgpV6IPRouteProperty",
        }
        for import_bgp_routes_params in import_bgp_routes_params_list:
            network_group_identifier = (
                f"N{import_bgp_routes_params.network_group_index}_{port_identifier}"
            )
            try:
                prefix_pool_attr, desired_network_group_name_template = (
                    prefix_pool_attr_map[ip_address_family]
                )
                bgp_route_property_attr = bgp_route_property_attr_map[ip_address_family]
            except KeyError:
                raise ValueError("Unsupported BGP prefix family type")
            desired_network_group_name = desired_network_group_name_template.format(
                port_identifier=network_group_identifier
            )
            bgp_routes_import_file = (
                self.import_bgp_attribute_profile_from_configerator(
                    import_bgp_routes_params.bgp_route_import_file_path,
                )
            )
            network_group_obj = device_group_obj.NetworkGroup.find(
                Name=desired_network_group_name
            ) or device_group_obj.NetworkGroup.add(
                Name=desired_network_group_name,
            )
            network_group_index = NetworkGroupIndex(network_group=network_group_obj)
            device_group_index.network_group_indices[
                import_bgp_routes_params.network_group_index
            ] = network_group_index
            ip_prefix_pool_cls = getattr(network_group_obj, prefix_pool_attr)
            ip_prefix_pool_obj = ip_prefix_pool_cls.add()
            if import_bgp_routes_params.prefix_pool_name:
                ip_prefix_pool_obj.Name = import_bgp_routes_params.prefix_pool_name
            bgp_ip_route_property_cls = getattr(
                ip_prefix_pool_obj, bgp_route_property_attr
            )
            bgp_ip_route_property = bgp_ip_route_property_cls.add()
            set_next_hop_type = (
                import_bgp_routes_params.set_next_hop_type
                or ixia_types.SetNextHopType.MANUALLY
            )
            bgp_ip_route_property.NextHopType.Single(
                ixia_types.SET_NEXT_HOP_TYPE_MAP[set_next_hop_type]
            )
            bgp_ip_route_property.NextHopIPType.Single(ip_address_family.name.lower())
            # Write the (possibly chunked) CSV to a temp file under
            # /tmp/ixia_bgp_imports/ rather than cwd-relative — the
            # prior `split("/")[-1]` form polluted whatever directory
            # `buck2 run` was launched from (e.g. fbsource root) and
            # collided across concurrent runs.
            _tmp_import_dir = "/tmp/ixia_bgp_imports"
            os.makedirs(_tmp_import_dir, exist_ok=True)
            temp_file_path = os.path.join(
                _tmp_import_dir,
                import_bgp_routes_params.bgp_route_import_file_path.split("/")[-1],
            )
            # Normalise both CRLF and LF so chunking is line-correct
            # regardless of which writer produced the source CSV.
            bgp_routes_import_file_list = bgp_routes_import_file.replace(
                "\r\n", "\n"
            ).split("\n")
            # Drop a single trailing empty entry if the file ended in a
            # newline (typical csv.writer output).
            if bgp_routes_import_file_list and bgp_routes_import_file_list[-1] == "":
                bgp_routes_import_file_list.pop()
            bgp_routes_import_file_list_in_chunks = split_list_into_chunks(
                bgp_routes_import_file_list[1:], import_bgp_routes_params.multiplier
            )
            chunk_start_idx = import_bgp_routes_params.start_index or 0
            chunk_end_idx = import_bgp_routes_params.end_index or len(
                bgp_routes_import_file_list_in_chunks
            )
            with open(temp_file_path, "w") as f:
                f.write(bgp_routes_import_file_list[0] + "\n")
                for chunk_idx, chunk in enumerate(
                    bgp_routes_import_file_list_in_chunks
                ):
                    if chunk_idx >= chunk_start_idx and chunk_idx < chunk_end_idx:
                        # Trailing newline is REQUIRED — without it
                        # consecutive chunks (or rows within a chunk)
                        # get concatenated into one giant line and
                        # IxNetwork's CSV importer silently falls back
                        # to defaults (verified gtsw001.l1001.c085.ash6
                        # 2026-06-24 — produced a 1-row file with all
                        # 128 rows mashed into one, IxNetwork populated
                        # only the default `3000:0:1:1::/64`).
                        f.write("\n".join(chunk) + "\n")
            bgp_ip_route_property.ImportBgpRoutes(
                Arg2=ixia_types.BGP_ROUTE_DISTRIBUTION_TYPE_MAP[
                    import_bgp_routes_params.bgp_route_distribution_type
                ],
                Arg3=import_bgp_routes_params.import_only_best_routes,
                Arg4=ixia_types.BGP_NEXT_HOP_MODIFICATION_TYPE_MAP[
                    import_bgp_routes_params.bgp_next_hop_modification_type
                ],
                Arg5=ixia_types.BGP_ROUTE_IMPORT_FILE_TYPE_MAP[
                    import_bgp_routes_params.import_file_type
                ],
                Arg6=(Files(temp_file_path, local_file=True)),
            )
            network_group_obj.Multiplier = import_bgp_routes_params.multiplier
            if import_bgp_routes_params.bgp_attribute_configs:
                self.configure_bgp_attributes(
                    bgp_ip_route_property,
                    import_bgp_routes_params.bgp_attribute_configs,
                )

    def configure_bgp_attributes(
        self,
        bgp_ip_route_property: "BgpIPRouteProperty",
        bgp_attribute_configs: t.Sequence[ixia_types.BgpAttributeConfig],
    ) -> None:
        """Configure BGP attributes for a given IP route property."""

        for config in bgp_attribute_configs:
            assert config.value_lists or config.file_path

            if config.attribute not in [
                ixia_types.BgpAttribute.COMMUNITIES,
                ixia_types.BgpAttribute.EXT_COMMUNITIES,
            ]:
                continue
            # Extract communities from file or value lists
            if config.value_lists:
                communities_list_of_lists = config.value_lists
            else:
                bgp_communities_file = (
                    self.import_bgp_attribute_profile_from_configerator(
                        config.file_path  # pyre-ignore
                    )
                )
                communities_list_of_lists = self._parse_communities_file(
                    bgp_communities_file
                )
            # Enable community and set number of communities
            bgp_ip_route_property.EnableCommunity.Single(True)
            no_of_communities = len(communities_list_of_lists[0])

            if config.attribute == ixia_types.BgpAttribute.COMMUNITIES:
                bgp_ip_route_property.NoOfCommunities = no_of_communities
                communities_list = bgp_ip_route_property.BgpCommunitiesList.find()
            else:
                bgp_ip_route_property.NoOfExternalCommunities = no_of_communities
                communities_list = (
                    bgp_ip_route_property.BgpExtendedCommunitiesList.find()
                )
            # Distribute communities among community objects
            community_obj_to_community_list = self.distribute_communities(
                communities_list,
                communities_list_of_lists,
                config.distribution_type,
            )
            # Set AS numbers and last two octets for each community object
            for (
                community_obj,
                community_list,
            ) in community_obj_to_community_list.items():
                as_numbers, last_two_octets = self._split_community_values(
                    community_list
                )
                if config.attribute == ixia_types.BgpAttribute.COMMUNITIES:
                    community_obj.Type.Single(
                        ixia_types.BGP_COMMUNITY_TYPE_MAP[
                            config.bgp_community_type
                            or ixia_types.BgpCommunityType.MANUAL
                        ]
                    )
                    community_obj.AsNumber.ValueList(as_numbers)
                    community_obj.LastTwoOctets.ValueList(last_two_octets)
                else:
                    type_value, as_field, assigned_field = (
                        self._extended_community_fields(
                            community_list, as_numbers, last_two_octets
                        )
                    )
                    community_obj.Type.Single(type_value)
                    getattr(community_obj, as_field).ValueList(as_numbers)
                    getattr(community_obj, assigned_field).ValueList(
                        last_two_octets
                    )

    def _extended_community_fields(
        self,
        community_list: list[str],
        as_numbers: list[str],
        last_two_octets: list[str],
    ) -> tuple[str, str, str]:
        """(Type, AS field, assigned field) for an extended-community row list.

        The standard-community map does not apply here: the extended
        object's ``Type`` only accepts administrator forms. A 2-octet
        administrator takes ``AsNumber2Bytes``/``AssignedNumber4Bytes``;
        a 4-octet administrator takes ``AsNumber4Bytes``/
        ``AssignedNumber2Bytes``. Only the route-target prefix is
        recognised; anything else fails loudly.

        One row list maps to one community object, and one object
        carries one ``Type``, so the choice is per list, not per
        value: a list whose AS numbers are all 2-octet takes the
        2-octet form, and any list containing a 4-octet AS takes
        the 4-octet form, whose 4-byte AS field holds every value
        in the list. Splitting a mixed list across two objects
        would change the community count the caller stated. The
        assigned numbers must fit the assigned field of the chosen
        form: a list with a 4-octet AS and an assigned number over
        65535 has no single form that holds both, so it fails
        loudly here instead of overflowing the 2-byte field.
        """
        for community in community_list:
            parts = community.split(":")
            if len(parts) == 3 and parts[0] != "rt":
                raise ValueError(
                    f"extended community {community!r} has unsupported "
                    "prefix (only 'rt:' is recognised)"
                )
        widths: list[int] = []
        for asn in as_numbers:
            try:
                widths.append(int(asn))
            except ValueError:
                raise ValueError(
                    f"extended community AS {asn!r} is not a decimal number"
                ) from None
        assigned: list[int] = []
        for value in last_two_octets:
            try:
                assigned.append(int(value))
            except ValueError:
                raise ValueError(
                    f"extended community assigned number {value!r} "
                    "is not a decimal number"
                ) from None
        if all(width <= 65535 for width in widths):
            if any(value > 0xFFFFFFFF for value in assigned):
                raise ValueError(
                    "extended community assigned number does not fit in "
                    "AssignedNumber4Bytes (4-byte field)"
                )
            return (
                "administratoras2octet",
                "AsNumber2Bytes",
                "AssignedNumber4Bytes",
            )
        if any(value > 65535 for value in assigned):
            raise ValueError(
                "extended community assigned number does not fit in "
                "AssignedNumber2Bytes (2-byte field)"
            )
        return (
            "administratoras4octet",
            "AsNumber4Bytes",
            "AssignedNumber2Bytes",
        )

    def _parse_communities_file(self, file_content: str) -> list[list[str]]:
        """Parse a communities file into a list of community lists."""

        communities_list_of_lists = []
        for row in file_content.split("\n"):
            community_list = []
            values = row.split(",")
            for i in range(0, len(values), 2):
                if i + 1 < len(values):  # Ensure we have both AS and Last Two Octets
                    as_num = values[i]
                    last_two_octets = values[i + 1]
                    community_list.append(f"{as_num}:{last_two_octets}")
            communities_list_of_lists.append(community_list)
        return communities_list_of_lists

    def _split_community_values(
        self, community_list: list[str]
    ) -> tuple[list[str], list[str]]:
        """Split community values into AS numbers and last two octets.

        Standard form is ``<as>:<number>``. Extended route-target form
        is ``rt:<as>:<number>``; the type prefix is dropped and the
        remaining two parts are used as-is. Anything else fails loudly
        here rather than silently mis-assigning an AS number.
        """
        as_numbers = []
        last_two_octets = []
        for community in community_list:
            parts = community.split(":")
            if len(parts) == 2:
                as_number, last_two_octet = parts
            elif len(parts) == 3 and parts[0] == "rt":
                _prefix, as_number, last_two_octet = parts
            else:
                raise ValueError(
                    f"community {community!r} is not '<as>:<number>' "
                    "or 'rt:<as>:<number>'"
                )
            as_numbers.append(as_number)
            last_two_octets.append(last_two_octet)
        return as_numbers, last_two_octets

    def distribute_communities(
        self,
        bgp_communities_list: t.List,
        communities_list_of_lists: t.Sequence[t.Sequence[str]],
        distribution_type: ixia_types.DistribitionType,
    ) -> dict:
        assert len(bgp_communities_list) == len(communities_list_of_lists[0])
        count = bgp_communities_list[0].Count
        bgp_communities_list_obj_to_community_list = defaultdict(list)
        repeated_communities_list_of_lists = itertools.cycle(communities_list_of_lists)
        community_lists = []
        if distribution_type == ixia_types.DistribitionType.ROUND_ROBIN:
            # Distribute communities round-robin
            community_lists = [
                next(repeated_communities_list_of_lists) for _ in range(count)
            ]
        elif distribution_type == ixia_types.DistribitionType.RANDOMIZE:
            # Distribute communities randomly
            # Repeat the community values to match the count
            repeated_community_values = list(
                itertools.islice(
                    itertools.cycle(repeated_communities_list_of_lists), count
                )
            )
            # Shuffle the repeated community values
            random.shuffle(repeated_community_values)
            community_lists = repeated_community_values
        bgp_communities_list_obj_to_community_list = dict(
            zip(
                bgp_communities_list, [list(row) for row in list(zip(*community_lists))]
            )
        )
        return bgp_communities_list_obj_to_community_list

    # Note: This function is computationally expensive and may take up to 30 seconds to run.
    # It is memoized with @memoize_forever because the mapping is unlikely to change during a test run.
    @memoize_forever
    def map_prefix_pools_to_network_groups(self) -> t.Tuple[dict, dict]:
        """
        Maps IPv6 and IPv4 prefix pools to their corresponding network groups.
        This function iterates through all network groups and their associated prefix pools,
        collecting mappings from each IPv6 and IPv4 prefix pool name to the network group it belongs to.
        Since IPv6 and IPv4 prefix pools can share the same name, two separate dictionaries are maintained:
        one for IPv6 prefix pools and one for IPv4 prefix pools.
        """
        ipv6_prefix_pool_to_network_group_map = {}
        ipv4_prefix_pool_to_network_group_map = {}
        network_groups = self.find_network_groups()
        for network_group in network_groups:
            for v6_prefix_pool in network_group.Ipv6PrefixPools.find():
                ipv6_prefix_pool_to_network_group_map[v6_prefix_pool.Name] = (
                    network_group
                )
            for v4_prefix_pool in network_group.Ipv4PrefixPools.find():
                ipv4_prefix_pool_to_network_group_map[v4_prefix_pool.Name] = (
                    network_group
                )
        return (
            ipv6_prefix_pool_to_network_group_map,
            ipv4_prefix_pool_to_network_group_map,
        )

    def map_prefix_pool_to_network_group(
        self, prefix_pool_obj: t.Union["Ipv4PrefixPools", "Ipv6PrefixPools"]
    ) -> "NetworkGroup":
        ipv6_prefix_pool_to_network_group_map, ipv4_prefix_pool_to_network_group_map = (
            self.map_prefix_pools_to_network_groups()
        )
        if _is_ipv4_prefix_pool(prefix_pool_obj):
            return ipv4_prefix_pool_to_network_group_map[prefix_pool_obj.Name]
        else:
            return ipv6_prefix_pool_to_network_group_map[prefix_pool_obj.Name]

    # Note: This function is computationally expensive and may take up to 30 seconds to run.
    # It is memoized with @memoize_forever because the mapping is unlikely to change during a test run.
    @memoize_forever
    def map_prefix_pools_to_device_groups(self) -> t.Tuple[dict, dict]:
        """
        Maps IPv6 and IPv4 prefix pools to their corresponding device groups.
        This function iterates through all device groups and their associated network groups,
        collecting mappings from each IPv6 and IPv4 prefix pool name to the device group it belongs to.
        Since IPv6 and IPv4 prefix pools can share the same name, two separate dictionaries are maintained:
        one for IPv6 prefix pools and one for IPv4 prefix pools.
        """
        ipv6_prefix_pool_to_device_group_map = {}
        ipv4_prefix_pool_to_device_group_map = {}
        device_group_obj_list = self.find_device_groups()
        for device_group in device_group_obj_list:
            network_group_obj_list = device_group.NetworkGroup.find()
            for network_group_obj in network_group_obj_list:
                for v6_prefix_pool in network_group_obj.Ipv6PrefixPools.find():
                    ipv6_prefix_pool_to_device_group_map[v6_prefix_pool.Name] = (
                        device_group
                    )
                for v4_prefix_pool in network_group_obj.Ipv4PrefixPools.find():
                    ipv4_prefix_pool_to_device_group_map[v4_prefix_pool.Name] = (
                        device_group
                    )
        return (
            ipv6_prefix_pool_to_device_group_map,
            ipv4_prefix_pool_to_device_group_map,
        )

    def map_prefix_pool_to_device_group(
        self, prefix_pool_obj: t.Union["Ipv4PrefixPools", "Ipv6PrefixPools"]
    ) -> "DeviceGroup":
        ipv6_prefix_pool_to_device_group_map, ipv4_prefix_pool_to_device_group_map = (
            self.map_prefix_pools_to_device_groups()
        )
        if _is_ipv4_prefix_pool(prefix_pool_obj):
            return ipv4_prefix_pool_to_device_group_map[prefix_pool_obj.Name]
        else:
            return ipv6_prefix_pool_to_device_group_map[prefix_pool_obj.Name]

    def map_prefix_pool_to_bgp_peer(
        self, prefix_pool_obj: t.Union["Ipv4PrefixPools", "Ipv6PrefixPools"]
    ) -> t.Union["BgpIpv4Peer", "BgpIpv6Peer"]:
        device_group_obj = self.map_prefix_pool_to_device_group(prefix_pool_obj)
        if _is_ipv4_prefix_pool(prefix_pool_obj):
            return device_group_obj.Ethernet.find().Ipv4.find().BgpIpv4Peer.find()
        else:
            return device_group_obj.Ethernet.find().Ipv6.find().BgpIpv6Peer.find()

    def _get_modified_dscp_bits(
        self,
        dscp_decimal_value: int,
        ip_address_family: ixia_types.IpAddressFamily,
        ecn_capability: ixia_types.EcnCapability,
    ) -> t.List[int]:
        """Gets the DSCP bits for an IP version

        Returns the actual DSCP value -
        for IPv4 this would be ToS, and TC for IPv6.
        A specific value will win over a Queue specification.
        """
        if ip_address_family == ixia_types.IpAddressFamily.IPV6:
            return self._get_modified_ipv6_bits(dscp_decimal_value, ecn_capability)
        return [dscp_decimal_value]

    def _get_modified_ipv6_bits(
        self, dscp_decimal_value: int, ecn_capability: ixia_types.EcnCapability
    ) -> t.List[int]:
        """Gets the modified IPv6 bits

        IXIA specific behaviour
        IPv6 side DSCP configuration on ixia is raw input.
        Need to include last 2 bits (unused – reserved) into
        the calculation.
        For example, if you make DSCP AF21, which is 010010 in binary,
        and 18 in Decimal, in actual 8 bits, it will be “01001000" and
        you may need to put 72.

        Args:
            dscp_decimal_value: An integer defining the decimal
                value of DSCP.

        Returns:
            An integer defining the binary value of DSCP.
        """

        if 0 > dscp_decimal_value > 64:
            raise InvalidDSCPValueError(
                f"INCORRECT DSCP VALUE: {dscp_decimal_value}."
                "Acceptable range is [0, 64)"
            )
        if ecn_capability == ixia_types.EcnCapability.ECN_CAPABLE:
            last_two_bits = ["10"]
        elif ecn_capability == ixia_types.EcnCapability.MIXED:
            last_two_bits = ["10", "00"]
        else:
            last_two_bits = ["00"]
        return [int(bin(dscp_decimal_value) + bits, 2) for bits in last_two_bits]

    def configure_qos_config(
        self,
        config_element: "ConfigElement",
        qos_config: ixia_types.QoSConfig,
        ip_address_family: ixia_types.IpAddressFamily,
    ) -> None:
        """Configures the QoS configuration

        Configures the QoS configuration for a traffic item.
        The QoS configuration can be used to set the DSCP value
        for both IPv4(ToS) and IPv6(TC). Can be used to
        set one specific value or a range of values.
        """
        dscp_values = self._get_modified_dscp_bits(
            qos_config.dscp_value,
            ip_address_family,
            qos_config.ecn_capability,
        )
        field_name = ixia_types.DSCP_MAP[qos_config.phb_type]
        self.configure_dscp(
            config_element,
            ip_address_family,
            field_name,
            dscp_values,
        )
        if (
            ip_address_family == ixia_types.IpAddressFamily.IPV4
            and qos_config.ecn_capability != ixia_types.EcnCapability.ECN_NON_CAPABLE
        ):
            self._configure_ipv4_ecn(
                config_element, qos_config.phb_type, qos_config.ecn_capability
            )

    def _configure_ipv4_ecn(
        self,
        config_element: "ConfigElement",
        phb_type: ixia_types.PHBTypes,
        ecn_capability: ixia_types.EcnCapability,
    ) -> None:
        """Set the IPv4 ECN bits, which the PHB field above leaves at 0 (Not-ECT).

        IPv6 carries ECN in the raw Traffic Class value; IPv4 keeps it in the
        PHB's 2-bit ``unused`` sibling. Without it an ECN-capable IPv4 stream is
        sent Not-ECT, so a queue with ECN marking plus WRED early-drops only the
        IPv4 packets.
        """
        phb = _IPV4_PHB_FIELD[phb_type]
        stack = config_element.Stack.find(
            DisplayName=self._get_ip_address_family_str(ixia_types.IpAddressFamily.IPV4)
        )
        # By FieldTypeId: every PHB (and the ToS form) has a field named "Unused".
        ecn_field = stack.Field.find(
            FieldTypeId=rf"^ipv4\.header\.priority\.ds\.phb\.{phb}\.unused$"
        )
        values = [2] if ecn_capability == ixia_types.EcnCapability.ECN_CAPABLE else [2, 0]
        if len(values) == 1:
            ecn_field.ValueType = "singleValue"
            ecn_field.SingleValue = values[0]
        else:
            ecn_field.ValueType = "valueList"
            ecn_field.ValueList = values

    def configure_dscp(
        self,
        config_element: "ConfigElement",
        ip_address_family: ixia_types.IpAddressFamily,
        field_name: str,
        dscp_values: t.List[int],
    ) -> None:
        """Configures the DSCP value

        Configures a traffic item with the DSCP value
        for both IPv4(ToS) and IPv6(TC). Can be used to
        set one specific value

        Args:
            traffic_item_obj: An object of type IxiaTrafficItem
            ip_family: A string defining the IP version.
            field_name: A string defining the name to be used
                as the Display Name to find the packet header
                field object.
            dscp_value: An integer defining the DSCP value to
                be set.
        """
        packet_header_stack_obj = config_element.Stack.find(
            DisplayName=self._get_ip_address_family_str(ip_address_family)
        )
        packet_header_field_obj = packet_header_stack_obj.Field.find()
        dscp_field = packet_header_field_obj.find(DisplayName=field_name)
        dscp_field.ActiveFieldChoice = True
        if len(dscp_values) == 1:
            dscp_field.ValueType = "singleValue"
            dscp_field.SingleValue = dscp_values[0]
        else:
            dscp_field.ValueType = "valueList"
            dscp_field.ValueList = dscp_values

    def configure_traffic_items_on_the_fly(
        self,
        traffic_item_name: str,
        line_rate: t.Optional[int],
        line_rate_type: t.Optional[ixia_types.RateType],
        frame_size_setting: t.Optional[ixia_types.FrameSize],
        qos_config: t.Optional[ixia_types.QoSConfig],
        transmission_control: t.Optional[ixia_types.TransmissionControl] = None,
    ) -> None:
        traffic_item_obj = self.ixnetwork.Traffic.TrafficItem.find(
            Name=traffic_item_name
        )
        if not traffic_item_obj:
            self.logger.debug(
                f"Traffic item {traffic_item_name} not found. Skipping..."
            )
            return

        ip_address_family = None
        if qos_config:
            if traffic_item_obj.TrafficType == "ipv6":
                ip_address_family = ixia_types.IpAddressFamily.IPV6
            elif traffic_item_obj.TrafficType == "ipv4":
                ip_address_family = ixia_types.IpAddressFamily.IPV4

        # Bidirectional traffic items have multiple ConfigElements (one per
        # direction).  Apply settings to ALL of them so line rate, frame size,
        # and QoS/DSCP are consistent in both directions.
        config_elements = traffic_item_obj.ConfigElement.find()
        for config_element in config_elements:
            if line_rate or line_rate_type:
                self.configure_line_rate(config_element, line_rate, line_rate_type)
            if frame_size_setting:
                self.configure_frame_size(config_element, frame_size_setting)
            if qos_config:
                self.configure_qos_config(
                    config_element,
                    qos_config,
                    none_throws(ip_address_family),
                )
            if transmission_control:
                self._configure_transmission_control(
                    config_element, transmission_control
                )
        traffic_item_obj.Generate()

    @external_api
    def set_transmission_control(
        self,
        traffic_item_regex: str,
        transmission_type: str,
        duration: int = 300,
        inter_burst_gap_ms: t.Optional[float] = None,
        burst_packet_count: t.Optional[int] = None,
        min_gap_bytes: t.Optional[int] = None,
        repeat_burst_count: t.Optional[int] = None,
        transmit_mode: t.Optional[str] = None,
    ) -> None:
        """Set transmission control mode on matching traffic items.

        Allows switching between continuous and burst modes mid-playbook
        via INVOKE_IXIA_API_STEP.

        Raises:
            ValueError: on an unknown ``transmission_type``, or if burst
                parameters are supplied for a non-burst mode. Accepting them
                silently would leave the traffic item running the previous
                pattern with no failure signal.
        """
        import re

        tc = self._build_runtime_transmission_control(
            transmission_type=transmission_type,
            duration=duration,
            inter_burst_gap_ms=inter_burst_gap_ms,
            burst_packet_count=burst_packet_count,
            min_gap_bytes=min_gap_bytes,
            repeat_burst_count=repeat_burst_count,
            transmit_mode=transmit_mode,
        )

        # Stop traffic before modifying transmission control to avoid
        # "stateless traffic item has been unapplied" errors from IXIA.
        # The IXIA server rejects dynamic TransmissionControl updates on
        # traffic items that are in unapplied state (e.g. after a
        # stop/start cycle without regeneration).
        was_running = self.is_traffic_running()
        if was_running:
            self.stop_traffic()

        pattern = re.compile(traffic_item_regex)
        matched = 0
        if transmit_mode is not None:
            for vport in self.ixnetwork.Vport.find():
                vport.update(TxMode=transmit_mode)
        for ti in self.ixnetwork.Traffic.TrafficItem.find():
            if pattern.search(ti.Name):
                matched += 1
                if transmit_mode is not None:
                    ti.update(TransmitMode=transmit_mode)
                for ce in ti.ConfigElement.find():
                    self._configure_transmission_control(
                        ce, tc, repeat_burst_count=repeat_burst_count
                    )
                ti.Generate()
                self.logger.info(
                    f"Set transmission control to '{transmission_type}' "
                    f"on traffic item '{ti.Name}'"
                )

        # A regex that matches nothing would otherwise leave every traffic item
        # on its previous pattern and still report success.
        if not matched:
            raise ValueError(
                f"No traffic item matched '{traffic_item_regex}'; transmission "
                f"control was not changed."
            )

        if was_running:
            self.apply_traffic()
            self.start_traffic()

    @staticmethod
    def _build_runtime_transmission_control(
        *,
        transmission_type: str,
        duration: int,
        inter_burst_gap_ms: t.Optional[float],
        burst_packet_count: t.Optional[int],
        min_gap_bytes: t.Optional[int],
        repeat_burst_count: t.Optional[int],
        transmit_mode: t.Optional[str],
    ) -> ixia_types.TransmissionControl:
        type_map = {v: k for k, v in ixia_types.TRANS_CONTROL_TYPE_MAP.items()}
        if transmission_type not in type_map:
            raise ValueError(
                f"Unknown transmission type '{transmission_type}'. "
                f"Valid: {list(type_map.keys())}"
            )
        resolved_type = type_map[transmission_type]
        burst_args = {
            "inter_burst_gap_ms": inter_burst_gap_ms,
            "burst_packet_count": burst_packet_count,
            "min_gap_bytes": min_gap_bytes,
            "repeat_burst_count": repeat_burst_count,
        }
        supplied_burst_args = sorted(k for k, v in burst_args.items() if v is not None)
        if (
            supplied_burst_args
            and resolved_type != ixia_types.TransmissionControlType.BURST_FIXED_DURATION
        ):
            raise ValueError(
                f"{supplied_burst_args} only apply to 'burstFixedDuration'; "
                f"got '{transmission_type}'."
            )
        if (
            resolved_type == ixia_types.TransmissionControlType.BURST_FIXED_DURATION
            and burst_packet_count is None
        ):
            raise ValueError(
                "burstFixedDuration needs an explicit burst_packet_count; "
                "without it IXIA keeps whatever burst size was configured last."
            )
        if repeat_burst_count is not None and repeat_burst_count < 1:
            raise ValueError("repeat_burst_count must be at least 1")
        valid_transmit_modes = set(ixia_types.TRANSMIT_MODE_MAP.values())
        if transmit_mode is not None and transmit_mode not in valid_transmit_modes:
            raise ValueError(
                f"Unknown transmit mode {transmit_mode!r}. "
                f"Valid: {sorted(valid_transmit_modes)}"
            )
        if repeat_burst_count is not None and transmit_mode != "sequential":
            raise ValueError(
                "repeat_burst_count requires transmit_mode='sequential'; "
                "IXIA ignores RepeatBurst in interleaved mode."
            )
        return ixia_types.TransmissionControl(
            type=resolved_type,
            duration=duration,
            burst_packet_count=burst_packet_count,
            inter_burst_gap_ms=inter_burst_gap_ms,
            min_gap_bytes=min_gap_bytes,
        )

    @external_api
    def start_traffic_items(self, traffic_item_regex: str) -> None:
        """Start matching traffic items without interrupting running traffic."""
        pattern = re.compile(traffic_item_regex)
        traffic_items = [
            item
            for item in self.ixnetwork.Traffic.TrafficItem.find()
            if pattern.search(item.Name)
        ]
        if not traffic_items:
            raise ValueError(
                f"No traffic item matched '{traffic_item_regex}'; no traffic started."
            )

        for traffic_item in traffic_items:
            traffic_item.StartStatelessTrafficBlocking()
        self.logger.info(
            f"Started traffic item(s) {[item.Name for item in traffic_items]}"
        )

    @external_api
    def repeat_traffic_item_bursts(
        self,
        traffic_item_regex: str,
        number_of_bursts: int,
        inter_burst_gap_ms: float,
    ) -> None:
        """Retrigger one-shot burst items without interrupting other traffic."""
        if number_of_bursts < 1:
            raise ValueError("number_of_bursts must be at least 1")
        if inter_burst_gap_ms < 0:
            raise ValueError("inter_burst_gap_ms must be non-negative")

        pattern = re.compile(traffic_item_regex)
        traffic_items = [
            item
            for item in self.ixnetwork.Traffic.TrafficItem.find()
            if pattern.search(item.Name)
        ]
        if not traffic_items:
            raise ValueError(
                f"No traffic item matched '{traffic_item_regex}'; no bursts ran."
            )

        gap_seconds = inter_burst_gap_ms / 1000
        for iteration in range(number_of_bursts):
            if iteration:
                time.sleep(gap_seconds)
            for traffic_item in traffic_items:
                traffic_item.StopStatelessTrafficBlocking()
                traffic_item.StartStatelessTrafficBlocking()
            self.logger.info(
                f"Started burst {iteration + 1}/{number_of_bursts} for "
                f"traffic item(s) {[item.Name for item in traffic_items]}"
            )

    @staticmethod
    def _validate_control_buffer_percent(control_buffer_percent: int) -> None:
        if (
            not isinstance(control_buffer_percent, int)
            or isinstance(control_buffer_percent, bool)
            or not 5 <= control_buffer_percent <= 70
        ):
            raise ValueError(
                "control_buffer_percent must be an integer from 5 through 70; "
                f"got {control_buffer_percent!r}"
            )

    def _packet_capture_vport(
        self, hostname: str, interface: str
    ) -> t.Tuple["Vport", str]:
        port_identifier = self.get_port_identifier(f"{hostname}:{interface}")
        desired_vport_name: str = DESIRED_VPORT_NAME.format(
            port_identifier=port_identifier
        )
        vport: "Vport" = self.ixnetwork.Vport.find(Name=desired_vport_name)
        if not vport:
            raise ValueError(
                f"Vport not found for {port_identifier}. "
                f"Ensure port is configured in test."
            )
        return vport, desired_vport_name

    def _configure_packet_capture_vport(
        self,
        vport: "Vport",
        desired_vport_name: str,
        capture_filter: str,
        control_plane: bool,
        control_buffer_percent: int,
    ) -> None:
        self.logger.info(f"Starting packet capture on IXIA port: {desired_vport_name}")
        self.logger.info(
            f"  Capture type: {'Control plane' if control_plane else 'Data plane'}"
        )
        self.logger.info(
            f"  Will filter for: {capture_filter} (during tshark analysis)"
        )
        vport.RxMode = "capture"
        capture = vport.Capture
        if control_plane:
            capture.SoftwareEnabled = True
            capture.HardwareEnabled = False
            capture.ControlBufferBehaviour = "bufferLiveNonCircular"
            capture.ControlBufferSize = control_buffer_percent
            capture.ControlInterfaceType = "specificInterface"
            capture.CaptureMode = "captureContinuousMode"
        else:
            capture.HardwareEnabled = True
            capture.SoftwareEnabled = False
        capture.SliceSize = 65535
        try:
            if hasattr(vport, "ClearStats"):
                vport.ClearStats()  # type: ignore
        except Exception as clear_error:
            self.logger.warning(f"Could not clear previous capture data: {clear_error}")

    @external_api
    def start_packet_captures(
        self,
        hostname: str,
        interfaces: t.Sequence[str],
        capture_filter: str = "tcp port 179",
        control_plane: bool = True,
        control_buffer_percent: int = 30,
    ) -> t.Dict[str, str]:
        """Configure every requested vport, then start session capture once."""
        self._validate_control_buffer_percent(control_buffer_percent)
        requested = list(interfaces)
        if not requested or any(not interface for interface in requested):
            raise ValueError("interfaces must be a non-empty sequence of names")
        if len(requested) != len(set(requested)):
            raise ValueError("interfaces must not contain duplicates")
        vport_hrefs: t.Dict[str, str] = {}
        try:
            for interface in requested:
                vport, vport_name = self._packet_capture_vport(hostname, interface)
                self._configure_packet_capture_vport(
                    vport,
                    vport_name,
                    capture_filter,
                    control_plane,
                    control_buffer_percent,
                )
                vport_hrefs[interface] = vport.href
            self.ixnetwork.StartCapture()
            self._capture_stopped = False
            self.logger.info(f"Packet capture started on {len(vport_hrefs)} vports")
            return vport_hrefs
        except Exception as error:
            self.logger.error(f"Failed to start packet capture: {error}")
            raise ValueError(f"Failed to start packet capture: {error}") from error

    @external_api
    def start_packet_capture(
        self,
        hostname: str,
        interface: str,
        capture_filter: str = "tcp port 179",
        control_plane: bool = True,
        control_buffer_percent: int = 30,
    ) -> str:
        """Start capture on one vport through the session-safe batch API."""
        return self.start_packet_captures(
            hostname=hostname,
            interfaces=[interface],
            capture_filter=capture_filter,
            control_plane=control_plane,
            control_buffer_percent=control_buffer_percent,
        )[interface]

    @external_api
    def stop_packet_capture(
        self,
        vport_href: str,
    ) -> None:
        """
        Stop packet capture on IXIA port.

        Note: StopCapture() is a session-level operation that stops ALL packet captures.
        This method tracks whether capture has already been stopped to avoid errors when
        stopping multiple captures in the same session.

        Args:
            vport_href: Vport href returned by start_packet_capture()

        Raises:
            ValueError: If capture cannot be stopped

        Example:
            >>> ixia.stop_packet_capture(vport_href)
        """
        try:
            self.logger.info(f"Stopping packet capture (href: {vport_href})")

            # Check if we've already stopped capture for this session
            if self._capture_stopped:
                self.logger.info(
                    "✓ Packet capture already stopped (session-level operation)"
                )
                return

            # StopCapture() is a session-level operation that stops ALL captures
            try:
                self.ixnetwork.StopCapture()
                self._capture_stopped = True  # Mark as stopped
                self.logger.info("✓ Packet capture stopped (all vports)")
            except Exception as stop_err:
                # If StopCapture fails, check if it's a benign error
                error_msg = str(stop_err).lower()
                if any(
                    keyword in error_msg
                    for keyword in [
                        "not started",
                        "not running",
                        "no active capture",
                        "already stopped",
                        "abnormally stopped",
                        "capture is not active",
                    ]
                ):
                    self.logger.warning(
                        f"Capture already stopped or inactive: {stop_err}"
                    )
                    self._capture_stopped = True  # Mark as stopped even if benign error
                else:
                    # Real error - re-raise
                    raise

        except Exception as e:
            self.logger.error(f"✗ Failed to stop packet capture: {e}")
            raise ValueError(f"Failed to stop packet capture: {e}")

    def _capture_vports_by_interface(
        self, vport_hrefs: t.Mapping[str, str]
    ) -> t.Dict[str, "Vport"]:
        if not vport_hrefs or any(
            not interface or not href for interface, href in vport_hrefs.items()
        ):
            raise ValueError("vport_hrefs must be a non-empty interface/href mapping")
        vports_by_href = {vport.href: vport for vport in self.ixnetwork.Vport.find()}
        missing = {
            interface: href
            for interface, href in vport_hrefs.items()
            if href not in vports_by_href
        }
        if missing:
            raise ValueError(f"Could not find capture vports {missing!r}")
        return {
            interface: vports_by_href[href] for interface, href in vport_hrefs.items()
        }

    @external_api
    def verify_packet_captures_active(self, vport_hrefs: t.Mapping[str, str]) -> None:
        """Fail unless software control capture is still running on every vport."""
        try:
            vports = self._capture_vports_by_interface(vport_hrefs)
            inactive = {}
            for interface, vport in vports.items():
                capture = vport.Capture
                is_running, is_control_running = self._capture_running_flags(vport)
                status = {
                    "is_capture_running": is_running,
                    "is_control_capture_running": is_control_running,
                    "control_capture_state": str(capture.ControlCaptureState),
                }
                if not all(
                    status[field]
                    for field in (
                        "is_capture_running",
                        "is_control_capture_running",
                    )
                ):
                    inactive[interface] = status
            if self._capture_stopped or inactive:
                raise ValueError(
                    "Packet capture is not active on every requested vport: "
                    f"stop_latch={self._capture_stopped}, inactive={inactive!r}"
                )
        except Exception as error:
            if isinstance(error, ValueError) and str(error).startswith(
                "Packet capture is not active"
            ):
                raise
            raise ValueError(
                f"Failed to verify active packet captures: {error}"
            ) from error

    @staticmethod
    def _capture_file_for_vport(saved_files: t.Sequence[str], vport: "Vport") -> str:
        normalized_name = vport.Name.replace(":", "-").replace("/", "-").upper()
        matches = [
            path
            for path in saved_files
            if normalized_name in path.rsplit("/", 1)[-1].upper()
        ]
        if len(matches) != 1:
            raise ValueError(
                f"Expected exactly one saved capture for {vport.Name}; "
                f"matches={matches!r}, available={list(saved_files)!r}"
            )
        return matches[0]

    @external_api
    def save_packet_captures(
        self,
        vport_hrefs: t.Mapping[str, str],
        capture_name: str,
    ) -> t.Dict[str, str]:
        """Save all active captures once and map each file to its exact vport."""
        if not capture_name or re.search(r"[^A-Za-z0-9_.-]", capture_name):
            raise ValueError(
                "capture_name must contain only letters, numbers, dots, dashes, "
                "and underscores"
            )
        try:
            vports = self._capture_vports_by_interface(vport_hrefs)
            saved_files = self.ixnetwork.SaveCaptureFiles(capture_name)
            if not saved_files:
                raise ValueError("No capture files were saved")
            result = {
                interface: self._capture_file_for_vport(saved_files, vport)
                for interface, vport in vports.items()
            }
            if len(set(result.values())) != len(result):
                raise ValueError(f"Saved capture files are not unique: {result!r}")
            self.logger.info(f"Saved {len(result)} capture files in one batch")
            return result
        except Exception as error:
            self.logger.error(f"Failed to batch-save captures: {error}")
            raise ValueError(f"Failed to batch-save captures: {error}") from error

    @external_api
    def save_capture_to_pcap(
        self,
        vport_href: str,
        pcap_filename: str = "bgp_capture.pcap",
    ) -> str:
        """
        Save IXIA capture to PCAP file on IXIA server.

        Args:
            vport_href: Vport href returned by start_packet_capture()
            pcap_filename: Name for the PCAP file (default: "bgp_capture.pcap")

        Returns:
            str: Path to PCAP file on IXIA server

        Raises:
            ValueError: If capture cannot be saved

        Example:
            >>> pcap_path = ixia.save_capture_to_pcap(vport_href, "bgp_test.pcap")
        """
        try:
            # Find vport by href
            # Get all vports and find the one matching the href
            all_vports = self.ixnetwork.Vport.find()
            vport = None
            for v in all_vports:
                if v.href == vport_href:
                    vport = v
                    break

            if not vport:
                raise ValueError(f"Could not find vport with href: {vport_href}")

            self.logger.info(
                f"Saving capture from {vport.Name} to PCAP: {pcap_filename}"
            )

            # Export capture to PCAP file on IXIA server
            # Use the vport's capture buffer and export to file
            # The file is saved in the default captures directory on the IXIA chassis
            pcap_path = (
                f"/root/.local/share/Ixia/sdmStreamManager/common/{pcap_filename}"
            )

            # Execute the export action on the vport
            # NOTE: ExportCaptureAsPcap method does not exist in RestPy API
            # Use SaveCaptureFiles instead which saves all active captures

            # Create a directory name from the filename
            save_dir = pcap_filename.replace(".pcap", "").replace(".cap", "")

            # SaveCaptureFiles saves all captures to the specified directory
            # Returns a list of relative paths
            saved_files = self.ixnetwork.SaveCaptureFiles(save_dir)

            if not saved_files or len(saved_files) == 0:
                raise ValueError("No capture files were saved")

            # Filter to find the capture file for this specific vport
            # File names contain vport name, e.g.: "VPORT_EB03.LAB.ASH6-ETHERNET3-1-1_SW.cap"
            # vport.Name format: "VPORT_EB03.LAB.ASH6:ETHERNET3/1/1"
            # We need to match the vport name pattern in the filename
            vport_name_normalized = (
                vport.Name.replace(":", "-").replace("/", "-").upper()
            )

            matching_file = None
            for saved_file in saved_files:
                # Extract filename from path (e.g., "captures/dir/VPORT_NAME.cap")
                filename = saved_file.split("/")[-1].upper()
                # Check if this file corresponds to our vport
                if vport_name_normalized in filename:
                    matching_file = saved_file
                    break

            if not matching_file:
                self.logger.warning(
                    f"Could not find capture file matching vport {vport.Name}. "
                    f"Available files: {saved_files}"
                )
                # Fall back to first file (old behavior)
                matching_file = saved_files[0]
                self.logger.warning(f"Using first file as fallback: {matching_file}")

            pcap_path = matching_file

            self.logger.info(f"✓ Capture saved to: {pcap_path}")
            self.logger.info(
                f"  Full path on IXIA: /root/.local/share/Ixia/{pcap_path}"
            )

            return pcap_path

        except Exception as e:
            self.logger.error(f"✗ Failed to save capture to PCAP: {e}")
            raise ValueError(f"Failed to save capture: {e}")

    @external_api
    def download_capture_file(
        self,
        remote_pcap_path: str,
        local_pcap_path: str,
    ) -> str:
        """
        Download PCAP file from IXIA server to local dev server.

        Args:
            remote_pcap_path: Relative path on IXIA (from save_capture_to_pcap)
            local_pcap_path: Local path to save PCAP (e.g., "/tmp/bgp_capture.pcap")

        Returns:
            str: Local path to downloaded PCAP file

        Raises:
            ValueError: If download fails

        Example:
            >>> local_path = ixia.download_capture_file(
            ...     remote_pcap_path="captures/bgp_test/VPORT_NAME_SW.cap",
            ...     local_pcap_path="/tmp/bgp_capture.pcap"
            ... )
        """
        try:
            self.logger.info("Downloading PCAP from IXIA...")
            self.logger.info(f"  Remote: {remote_pcap_path}")
            self.logger.info(f"  Local:  {local_pcap_path}")

            # Use session.Session.DownloadFile() - this is the working method!
            # Downloads from IXIA server to local dev server
            self.session.Session.DownloadFile(
                remote_pcap_path,  # Relative path on IXIA server
                local_pcap_path,  # Local destination path
            )

            self.logger.info(f"✓ PCAP downloaded to: {local_pcap_path}")

            # Verify file was downloaded
            import os

            if os.path.exists(local_pcap_path):
                file_size = os.path.getsize(local_pcap_path)
                self.logger.info(
                    f"  File size: {file_size:,} bytes ({file_size / 1024 / 1024:.2f} MB)"
                )
            else:
                raise ValueError(f"Downloaded file not found at {local_pcap_path}")

            return local_pcap_path

        except Exception as e:
            self.logger.error(f"✗ Failed to download PCAP file: {e}")
            raise ValueError(f"Failed to download PCAP: {e}")


    def _attempt_inband_recovery_unfenced(self) -> bool:
        """Best-effort soft restart of `ixnetworkweb` via the recovery module.

        Returns True iff the lib reports success AND `/api/v1/sessions`
        returned 200 within the poll window. Any exception inside the lib
        is logged and treated as a recovery failure.
        """
        # OSS guard: recovery telemetry is internal-only (the surrounding
        # file is OSS-shared). Skip in OSS builds without even attempting
        # the import, matching the convention used by `fetch_ixia_credentials`
        # elsewhere in this module. See `.llms/skills/taac_oss_privacy_rules.md`.
        if TAAC_OSS:
            return False
        # Lazy import: keeps the dep chain off the hot connect path and
        # prevents a circular import.
        try:
            from taac.ixia.recovery import restart_ixnetwork
        except ImportError as ie:
            self.logger.warning(
                f"{_YELLOW}[IXIA]{_RESET} IXIA recovery module not importable "
                f"({ie!r}) — skipping in-band recovery"
            )
            return False
        cooldown = getattr(self.ixia_recovery, "cooldown_minutes", 30)
        try:
            result = restart_ixnetwork(
                chassis_hostname=str(self.primary_chassis_ip),
                username=str(self.username),
                password=self.password,
                cooldown_minutes=int(cooldown),
                triggered_by="phase2_inband",
            )
        except Exception as e:
            self.logger.warning(
                f"{_YELLOW}[IXIA]{_RESET} in-band recovery raised "
                f"unexpectedly: {type(e).__name__}: {e!r}"
            )
            return False
        if not result.get("success"):
            blocked = result.get("blocked_reason") or ""
            extra = ""
            if blocked.startswith("restart_post_status_"):
                details = result.get("details") or {}
                extra = (
                    f" | post={details.get('restart_post_status')}"
                    f" url={details.get('restart_url')!r}"
                    f" body_snippet={details.get('restart_post_body_snippet')!r}"
                )
            self.logger.warning(
                f"{_YELLOW}[IXIA]{_RESET} in-band recovery refused/failed: "
                f"blocked_reason={blocked!r}{extra}"
            )
            return False
        return True

    def _begin_lifecycle_teardown(self, timeout_seconds: float = 30.0) -> float:
        if not 0 < timeout_seconds < float("inf"):
            raise ValueError("IXIA cleanup admission timeout must be finite and positive")
        deadline = time.monotonic() + timeout_seconds
        caller = getattr(self._request_deadline_state, "deadline", None)
        if caller is not None:
            deadline = min(deadline, caller)
        fence = self._lifecycle_fence
        if fence is not None:
            fence.begin_cleanup()
        if self.session_quarantined_nonblocking():
            raise IxiaSessionQuarantinedError("Unverified IXIA session cannot be removed")
        return deadline

    @contextmanager
    def _bounded_apply_admission(self) -> t.Iterator[None]:
        self.assert_session_not_quarantined()
        caller = getattr(self._request_deadline_state, "deadline", None)
        with self._sdk_admission_lock(caller), self._lifecycle_access():
            if caller is not None and time.monotonic() >= caller:
                raise IxiaMutationLockTimeoutError(
                    "IXIA bounded Apply admission expired before dispatch",
                    deadline_expired=True,
                )
            yield

    @staticmethod
    def _capture_file_for_name(
        saved_files: t.Sequence[str], vport_name: str, *, software_only: bool = False,
    ) -> str:
        normalized_name = vport_name.replace(":", "-").replace("/", "-").upper()
        matches = []
        for path in saved_files:
            filename = path.rsplit("/", 1)[-1].upper()
            if software_only:
                if filename == f"{normalized_name}_SW.CAP":
                    matches.append(path)
            elif normalized_name in filename:
                matches.append(path)
        if len(matches) != 1:
            raise ValueError(
                f"Expected exactly one saved capture for {vport_name}; "
                f"matches={matches!r}, available={list(saved_files)!r}"
            )
        return matches[0]

    @contextmanager
    def _capture_phase_reads(
        self, budget: _CapturePhaseBudget, label: str, *, retain: bool = False,
    ) -> t.Iterator[None]:
        started = time.monotonic()
        if budget.remaining_seconds <= 0:
            if retain:
                self.retain_lifecycle(f"{label} exhausted capture read allowance")
            raise IxiaOperationTimeoutError("Capture read allowance expired", deadline_expired=True)
        scope = (
            self._unreplayed_operation(budget.remaining_seconds, label, request_ceiling=60.0)
            if retain else self.request_deadline(budget.remaining_seconds, label)
        )
        try:
            with scope:
                state = self._request_deadline_state
                previous = getattr(state, "request_ceiling", None)
                state.request_ceiling = 60.0 if previous is None else min(60.0, previous)
                try:
                    yield
                    if time.monotonic() >= state.deadline:
                        raise IxiaOperationTimeoutError("Capture reads completed after deadline", deadline_expired=True)
                finally:
                    state.request_ceiling = previous
        finally:
            budget.remaining_seconds -= time.monotonic() - started

    @contextmanager
    def _capture_phase_writes(self, budget: _CapturePhaseBudget, label: str) -> t.Iterator[None]:
        started = time.monotonic()
        if budget.remaining_seconds <= 0:
            self.retain_lifecycle("Capture configuration exhausted the write allowance")
            raise IxiaOperationTimeoutError("Capture write allowance expired", deadline_expired=True)
        try:
            with self._unreplayed_operation(budget.remaining_seconds, label):
                yield
        finally:
            budget.remaining_seconds -= time.monotonic() - started

    @staticmethod
    def _capture_running_flags(vport: "Vport") -> t.Tuple[bool | None, bool | None]:
        capture = vport.Capture
        return (
            _normalize_ixia_boolean(capture.IsCaptureRunning),
            _normalize_ixia_boolean(capture.IsControlCaptureRunning),
        )

    def _configure_capture_phase_vports(
        self, vports: t.Mapping[str, "Vport"], reads: _CapturePhaseBudget, writes: _CapturePhaseBudget,
    ) -> None:
        for vport in vports.values():
            with self._capture_phase_writes(writes, "capture phase configuration"):
                vport.RxMode = "capture"
            with self._capture_phase_reads(reads, "capture phase configuration resolve", retain=True):
                capture = vport.Capture
            with self._capture_phase_writes(writes, "capture phase configuration"):
                self._set_packet_capture_flags(vport, capture, True, 30)

    def _connect(self) -> None:
        """API to connect to an Ixia session

        Search for an existing session with the respective Session ID and/or
        Name first. If found, then that SessionAssistant object is returned.
        Else, a new session will be created for this automation run.

        NOTE:
        - If the API server is a WINDOWS based, then there is only one
        Session that can be used and it is always up and running (even if
        we try to kill it)

        - Else if it is LINUX based, then it can support multiple connections
        (upto 10 depending on the Server resources). In which case, each
        new/existing session gets it own Session ID and Session Name.
        """

        self.logger.info(
            f"{_CYAN}{_BOLD}[IXIA]{_RESET} Connecting to chassis "
            f"{_YELLOW}{self.primary_chassis_ip}{_RESET} "
            f"(session_id={self.session_id or 'new'}, "
            f"session_name={self.session_name or 'auto'})"
        )
        if self.cleanup_config and not self.is_existing_session:
            self.logger.info(
                f"{_CYAN}[IXIA]{_RESET} {_DIM}Cleaning up existing config — "
                f"starting fresh{_RESET}"
            )
        if self.session_id is None and not self.is_uhd_chassis and not TAAC_OSS:
            try:
                self._remove_stale_sessions()
            except (IxnIxNetworkError, RequestException) as error:
                self.logger.warning(
                    f"{_YELLOW}[IXIA]{_RESET} Stale session cleanup failed; "
                    f"creating the session without it: {error}"
                )
        SessionAssistant = (
            UhdSessionAssistant if self.is_uhd_chassis else IxnSessionAssistant
        )
        replacement_session: t.Optional[object] = None
        try:
            replacement_session = SessionAssistant(
                # pyrefly: ignore [bad-argument-type]
                IpAddress=Ixia.get_formatted_ip_address(self.primary_chassis_ip),
                RestPort=None,
                UserName=self.username,
                Password=self.password,
                SessionName=self.session_name,
                SessionId=self.session_id,
                ApiKey=self.ApiKey,
                ClearConfig=(
                    self.cleanup_config if not self.is_existing_session else False
                ),
            )
        except Exception as exc:
            if not self._should_attempt_recovery(exc):
                self._raise_session_unavailable(exc)
            self._ixia_recovery_attempts_remaining -= 1
            self.logger.warning(
                f"{_YELLOW}[IXIA]{_RESET} SessionAssistant failed with 5xx — "
                f"attempting in-band recovery: {type(exc).__name__}: {exc!r}"
            )
            recovered = self._attempt_inband_recovery()
            if not recovered:
                self._raise_session_unavailable(exc)
            self.logger.info(
                f"{_GREEN}[IXIA]{_RESET} Recovery succeeded — retrying SessionAssistant"
            )
            try:
                replacement_session = SessionAssistant(
                    # pyrefly: ignore [bad-argument-type]
                    IpAddress=Ixia.get_formatted_ip_address(self.primary_chassis_ip),
                    RestPort=None,
                    UserName=self.username,
                    Password=self.password,
                    SessionName=self.session_name,
                    SessionId=self.session_id,
                    ApiKey=self.ApiKey,
                    ClearConfig=(
                        self.cleanup_config if not self.is_existing_session else False
                    ),
                )
            except Exception as retry_exc:
                self._raise_session_unavailable(retry_exc)

        if replacement_session is None:
            raise IxiaSessionUnavailableError(
                "SessionAssistant did not return a replacement session"
            )
        was_new_session = not self.session_id
        replacement_session = t.cast(t.Any, replacement_session)
        replacement_identity = self._remote_session_identity(replacement_session)
        if replacement_identity is None:
            raise IxiaSessionUnavailableError(
                "SessionAssistant returned a session without a stable remote identity"
            )
        _chassis, replacement_session_id = replacement_identity
        # pyrefly: ignore [missing-attribute]
        replacement_session_name = str(replacement_session.Session.Name)

        with self._bounded_apply_lock:
            with self._request_deadline_wrapper_lock:
                self._install_request_deadline_wrapper_locked(replacement_session)
                # pyrefly: ignore [bad-assignment]
                self.session = replacement_session
                self.session_id = replacement_session_id
                self.session_name = replacement_session_name
                # pyrefly: ignore [missing-attribute]
                self.ixnetwork = replacement_session.Ixnetwork
                if (
                    self._session_quarantine_reason is not None
                    and self._quarantined_session_identity is not None
                    and replacement_identity != self._quarantined_session_identity
                ):
                    self._session_quarantine_reason = None
                    self._quarantined_session_identity = None

        action = "Created new" if was_new_session else "Reusing existing"
        self.logger.info(
            f"{_GREEN}{_BOLD}[IXIA]{_RESET} {action} session — "
            f"ID: {_YELLOW}{self.session_id}{_RESET}, "
            f"Name: {_YELLOW}{self.session_name}{_RESET}"
        )

        if self.session_quarantined:
            self.logger.warning(
                f"{_YELLOW}[IXIA]{_RESET} Remote session remains quarantined "
                f"after reconnect: {replacement_identity}"
            )

        # Emitted here rather than after port assignment so that a trace of a
        # setup that died AT port assignment (the force-take-ownership
        # collision this tracer exists for) still names its session.
        self._publish_trace_session_preamble()

    @contextmanager
    def _lifecycle_access(self) -> t.Iterator[None]:
        fence = self._lifecycle_fence
        try:
            if fence is not None:
                fence.assert_worker_available()
            with self._sdk_admission_lock(), fence.access() if fence is not None else nullcontext():
                yield
        except IxiaLifecycleBusyError:
            self._assert_native_session_not_quarantined()
            raise

    def _prepare_capture_phase(
        self, hostname: str, interfaces: t.Sequence[str],
    ) -> tuple[t.Tuple[str, int], t.Dict[str, "Vport"]]:
        identity = self._remote_session_identity()
        if identity is None or self._packet_capture_phase is not None:
            raise IxiaOperationStateError("Capture phase session is not available")
        vports = self._resolve_capture_phase_vports(hostname, interfaces)
        self._require_capture_phase_idle(vports)
        return identity, vports

    def _require_capture_phase_idle(self, vports: t.Mapping[str, "Vport"]) -> None:
        if any(
            self._capture_running_flags(vport) != (False, False)
            for vport in vports.values()
        ):
            raise IxiaOperationStateError("Capture phase session is not idle")

    def _reresolve_capture_phase_vports(
        self, phase: IxiaPacketCapturePhase
    ) -> t.Dict[str, "Vport"]:
        hrefs = dict(phase.vport_hrefs)
        vports = self._resolve_capture_phase_vports(phase.hostname, tuple(hrefs))
        if any(vport.href != hrefs[interface] for interface, vport in vports.items()):
            raise IxiaOperationStateError("Capture phase vport identity changed")
        return vports

    def _resolve_capture_phase_vports(
        self, hostname: str, interfaces: t.Sequence[str]
    ) -> t.Dict[str, "Vport"]:
        requested = {
            interface: DESIRED_VPORT_NAME.format(
                port_identifier=self.get_port_identifier(f"{hostname}:{interface}")
            )
            for interface in interfaces
        }
        vports = list(self.ixnetwork.Vport.find())
        by_name = {vport.Name: vport for vport in vports}
        if (
            len(set(requested.values())) != len(interfaces)
            or len({vport.href for vport in vports}) != len(vports)
            or len(vports) != len(interfaces)
            or set(by_name) != set(requested.values())
        ):
            raise IxiaOperationStateError(
                "Capture phase must own every session vport exactly once"
            )
        return {interface: by_name[name] for interface, name in requested.items()}

    def _save_packet_captures_by_name(
        self, names: t.Mapping[str, str], capture_name: str, *, software_only: bool,
    ) -> dict[str, str]:
        saved_files = self.ixnetwork.SaveCaptureFiles(capture_name)
        if not saved_files:
            raise ValueError("No capture files were saved")
        result = {
            interface: self._capture_file_for_name(saved_files, name, software_only=software_only)
            for interface, name in names.items()
        }
        if len(set(result.values())) != len(result):
            raise ValueError(f"Saved capture files are not unique: {result!r}")
        self.logger.info(f"Saved {len(result)} capture files in one batch")
        return result

    @contextmanager
    def _sdk_admission_lock(self, expires_at_monotonic: float | None = None) -> t.Iterator[None]:
        if not self._bounded_apply_lock.acquire(blocking=False):
            deadline = (
                getattr(self._request_deadline_state, "deadline", None)
                if expires_at_monotonic is None else expires_at_monotonic
            )
            self._acquire_mutation_lock(time.monotonic() + 30.0 if deadline is None else deadline)
        elif expires_at_monotonic is not None and time.monotonic() >= expires_at_monotonic:
            self._bounded_apply_lock.release()
            raise IxiaMutationLockTimeoutError("IXIA SDK admission expired before dispatch", deadline_expired=True)
        try:
            yield
        finally:
            self._bounded_apply_lock.release()

    def _seal_lifecycle_before(self, deadline: float) -> bool:
        state = self._request_deadline_state
        previous = getattr(state, "deadline", None)
        state.deadline = deadline if previous is None else min(deadline, previous)
        try:
            if time.monotonic() >= state.deadline:
                self.retain_lifecycle("IXIA cleanup worker reached an expired caller deadline")
                raise TimeoutError("IXIA cleanup caller deadline expired before worker admission")
            return self.seal_lifecycle_for_teardown()
        finally:
            if previous is None:
                del state.deadline
            else:
                state.deadline = previous

    def _set_packet_capture_flags(
        self, vport: "Vport", capture: t.Any, control_plane: bool, control_buffer_percent: int,
    ) -> None:
        if control_plane:
            capture.SoftwareEnabled = True
            capture.HardwareEnabled = False
            capture.ControlBufferBehaviour = "bufferLiveNonCircular"
            capture.ControlBufferSize = control_buffer_percent
            capture.ControlInterfaceType = "specificInterface"
            capture.CaptureMode = "captureContinuousMode"
        else:
            capture.HardwareEnabled = True
            capture.SoftwareEnabled = False
        capture.SliceSize = 65535
        try:
            clear_stats = getattr(vport, "ClearStats", None)
            if callable(clear_stats):
                clear_stats()
        except Exception as clear_error:
            if getattr(self._request_deadline_state, "no_replay", False):
                raise
            self.logger.warning(f"Could not clear previous capture data: {clear_error}")

    def _tear_down_session(self) -> None:
        if self._teardown_complete:
            return
        if self.session:
            if self.teardown_session:
                self.logger.debug(
                    "[GLOBAL] Attempting to tear down the Session ID "
                    f"{self.session_id} configured as {self.session_name} "
                    " as requested by the user..."
                )
                self.session.Session.remove()
                # Only mark complete once a real teardown happened. When
                # teardown_session is False the session is intentionally
                # preserved, so a later call (e.g. after the flag is flipped)
                # must still be able to act.
                self._teardown_complete = True
                self.logger.info(
                    "[GLOBAL] Successfully tore down the session(s) "
                    "as requested by the user!"
                )
            else:
                self.logger.info(
                    f"[GLOBAL] Not tearing down the Session ID {self.session_id} as "
                    "requested by the user!"
                )

        else:
            # No session to remove — the guard's invariant is already satisfied.
            self._teardown_complete = True
            self.logger.warning(
                "No session object found and hence the tear down is a NO-OP"
            )

    @contextmanager
    def _unreplayed_operation(
        self, timeout_seconds: float, phase: str, *, request_ceiling: float | None = None
    ) -> t.Iterator[None]:
        """Keep a failed operation fenced until its state is reconciled externally."""
        fence = self._lifecycle_fence
        with (
            self.request_deadline(timeout_seconds, phase),
            self.guarded_mutation_worker(),
        ):
            state = self._request_deadline_state
            previous_no_replay = getattr(state, "no_replay", False)
            previous_ceiling = getattr(state, "request_ceiling", None)
            state.no_replay = True
            if request_ceiling is not None:
                state.request_ceiling = (
                    min(previous_ceiling, request_ceiling)
                    if previous_ceiling is not None
                    else request_ceiling
                )
            try:
                yield
                if time.monotonic() >= state.deadline:
                    raise IxiaOperationTimeoutError(
                        f"{phase} completed after its deadline", deadline_expired=True
                    )
            except BaseException as error:
                # A client exception (including a 202 error body) does not
                # prove the vendor stopped applying the mutation.
                reason = f"{phase} did not complete ({type(error).__name__})"
                if fence is None:
                    self._quarantine_session(reason)
                else:
                    fence.retain(reason)
                error.add_note(f"IXIA session quarantined: {reason}")
                raise
            finally:
                state.no_replay = previous_no_replay
                state.request_ceiling = previous_ceiling

    def _verify_started_capture_phase(
        self, phase: IxiaPacketCapturePhase, phase_name: str, timeout_seconds: float
    ) -> None:
        try:
            if timeout_seconds <= 0:
                self.retain_lifecycle("Capture start exhausted its shared read allowance")
                raise IxiaOperationTimeoutError("Capture verification allowance expired", deadline_expired=True)
            with self._unreplayed_operation(
                timeout_seconds, "capture phase verification", request_ceiling=60.0
            ):
                self.verify_packet_captures_active(dict(phase.vport_hrefs))
        except BaseException as error:
            # A failed read does not prove a pending write. Keep the known
            # start fenced because we cannot prove all owned captures are active.
            error.add_note(
                "StartCapture returned; read-only capture verification did not finish "
                f"successfully for IXIA session {phase.session_identity}, phase {phase_name}, "
                f"vports {phase.vport_hrefs}. Keep leases held. The cleanup owner must "
                "verify the exact session name, port ownership, capture state and absence "
                "of outstanding writes before authorized removal with ixia_session_cli "
                "delete-session --expected-name. Do not repost StartCapture."
            )
            raise

    def apply_changes_once(
        self, timeout_seconds: float, *, on_post: t.Callable[[], None] | None = None
    ) -> None:
        """Apply staged changes without repost, abort, or automatic recovery.

        Callers own the enclosing transaction (stage, readback and any proved
        rollback). A failed apply leaves that session unavailable for rollback
        until an owner can reconcile the vendor operation and remote state.
        """
        with self._unreplayed_operation(timeout_seconds, "ApplyOnTheFly"):
            receipt = _ApplyReceipt(on_post)
            self._request_deadline_state.apply_receipt = receipt
            try:
                self.ixnetwork.Globals.Topology.ApplyOnTheFly()
                if not receipt.posted or not receipt.terminal_success:
                    raise IxiaOperationStateError(
                        "ApplyOnTheFly has no authoritative terminal SUCCESS"
                    )
            finally:
                del self._request_deadline_state.apply_receipt

    def finish_packet_capture_phase(
        self,
        phase: IxiaPacketCapturePhase,
        *,
        timeout_seconds: float,
        verification_timeout_seconds: float | None = None,
    ) -> t.Dict[str, str]:
        """Stop once, verify stopped, then export one exact control file per vport."""
        if self._packet_capture_phase != phase:
            raise IxiaOperationStateError("Capture phase is not active on this session")
        verification_timeout = (
            timeout_seconds
            if verification_timeout_seconds is None
            else verification_timeout_seconds
        )
        if type(verification_timeout) not in {int, float} or not (
            0 < verification_timeout < float("inf") and 0 < timeout_seconds < float("inf")
        ):
            raise ValueError("Capture timeout must be finite and positive")
        reads = _CapturePhaseBudget(verification_timeout)
        with self.request_deadline(2 * timeout_seconds + verification_timeout, "capture phase finish lifetime"), ExitStack() as worker:
            with self._capture_phase_reads(reads, "capture phase finish preparation", retain=True):
                worker.enter_context(self.guarded_mutation_worker())
                if (
                    self._packet_capture_phase != phase
                    or self._remote_session_identity() != phase.session_identity
                ):
                    raise IxiaOperationStateError("Capture phase is not active on this session")
                self._reresolve_capture_phase_vports(phase)
            with self._unreplayed_operation(timeout_seconds, "capture phase finish"):
                self.ixnetwork.StopCapture()
                self._capture_stopped = True
            with self._capture_phase_reads(reads, "capture phase stopped verification", retain=True):
                self._require_capture_phase_idle(self._reresolve_capture_phase_vports(phase))
            with self._capture_phase_reads(reads, "capture phase export preparation", retain=True):
                names = {interface: vport.Name for interface, vport in self._reresolve_capture_phase_vports(phase).items()}
            with self._unreplayed_operation(timeout_seconds, "capture phase export"):
                try:
                    paths = self._save_packet_captures_by_name(names, phase.export_name, software_only=True)
                except Exception as error:
                    raise ValueError(f"Failed to batch-save captures: {error}") from error
            self._packet_capture_phase = None
            return paths

    @contextmanager
    def guarded_mutation_worker(self) -> t.Iterator[None]:
        """Hold admission and the session mutation lock through exact readback."""
        fence = self._lifecycle_fence
        if fence is not None and fence.worker_busy:
            raise IxiaOperationStateError("IXIA is not idle for an exclusive worker")
        expiry = getattr(self._request_deadline_state, "deadline", None)
        transaction = (
            self.mutation_transaction() if expiry is None
            else self.mutation_transaction(expires_at_monotonic=expiry)
        )
        with (
            self._sdk_admission_lock(),
            fence.worker() if fence is not None else nullcontext(),
            transaction,
        ):
            yield

    def retain_lifecycle(self, reason: str, *, statistics_only: bool = False) -> None:
        """Fence immediately, without waiting for the worker or contacting IXIA."""
        fence = self._lifecycle_fence
        if fence is not None:
            fence.retain(reason, statistics_only=statistics_only)
        else:
            with self._scenario_quarantine_guard():
                if self._session_quarantine_reason is None:
                    self._session_quarantine_reason = reason

    def seal_lifecycle_for_teardown(self, timeout_seconds: float = 30.0) -> bool:
        deadline = self._begin_lifecycle_teardown(timeout_seconds)
        fence = self._lifecycle_fence
        if fence is None:
            return False
        try:
            with self._sdk_admission_lock(deadline):
                if self.session_quarantined_nonblocking():
                    fence.retain("cleanup encountered an unverified IXIA session")
                    raise IxiaSessionQuarantinedError("Unverified IXIA session cannot be removed")
                return fence.seal_for_cleanup()
        except IxiaMutationLockTimeoutError as error:
            fence.retain("cleanup could not quiesce IXIA statistics or transport")
            raise IxiaSessionQuarantinedError("IXIA statistics/transport did not quiesce for cleanup") from error

    def start_packet_capture_phase(
        self,
        hostname: str,
        interfaces: t.Sequence[str],
        phase_name: str,
        *,
        timeout_seconds: float,
        verification_timeout_seconds: float | None = None,
    ) -> IxiaPacketCapturePhase:
        """Start and verify one software capture across a dedicated session."""
        if (
            self.force_take_port_ownership
            or self.is_existing_session
            or not self.teardown_session
        ):
            raise IxiaOperationStateError(
                "Capture phase requires a run-owned session without forced port ownership"
            )
        if (
            not interfaces
            or not all(interfaces)
            or len(set(interfaces)) != len(interfaces)
        ):
            raise ValueError("Capture phase requires distinct non-empty interfaces")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", phase_name):
            raise ValueError("Invalid capture phase name")
        verification_timeout = (
            timeout_seconds
            if verification_timeout_seconds is None
            else verification_timeout_seconds
        )
        if not 0 < verification_timeout < float("inf") or not 0 < timeout_seconds < float("inf"):
            raise ValueError("Capture timeout must be finite and positive")
        export_name = f"{phase_name}_{uuid.uuid4().hex}"
        reads = _CapturePhaseBudget(verification_timeout)
        with self.request_deadline(timeout_seconds + verification_timeout, "capture phase lifetime"), ExitStack() as worker:
            with self._capture_phase_reads(reads, "capture phase preparation"):
                worker.enter_context(self.guarded_mutation_worker())
                identity, vports = self._prepare_capture_phase(hostname, interfaces)
                hrefs = tuple((interface, vport.href) for interface, vport in vports.items())
            writes = _CapturePhaseBudget(timeout_seconds)
            self._configure_capture_phase_vports(vports, reads, writes)
            with self._capture_phase_writes(writes, "capture phase start"):
                self.ixnetwork.StartCapture()
                self._capture_stopped = False
            phase = IxiaPacketCapturePhase(hostname, identity, hrefs, export_name)
            self._verify_started_capture_phase(phase, phase_name, reads.remaining_seconds)
            self._packet_capture_phase = phase
            return phase

    @property
    def teardown_complete(self) -> bool:
        return self._teardown_complete

    def unreplayed_mutation(
        self, timeout_seconds: float, label: str
    ) -> AbstractContextManager[None]:
        """Bound a transactional write batch without reconnecting or replaying it."""
        return self._unreplayed_operation(timeout_seconds, label)

    def begin_lifecycle_teardown(self, timeout_seconds: float = 30.0) -> float:
        return self._begin_lifecycle_teardown(timeout_seconds)

    def seal_lifecycle_before(self, deadline: float) -> bool:
        return self._seal_lifecycle_before(deadline)
