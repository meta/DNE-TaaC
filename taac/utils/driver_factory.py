# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe
import asyncio
import json
import logging
import typing as t
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from functools import wraps

from taac.constants import OS_TO_DEVICE_OS_TYPE_MAP
from taac.driver.abstract_switch import AbstractSwitch
from taac.utils.oss_taac_lib_utils import (
    async_memoize_timed,
    ConsoleFileLogger,
    get_root_logger,
    TAAC_OSS,
    TAAC_OSS_META_INTERNAL,
)
from taac.test_as_a_config import types as taac_types

LOGGER: ConsoleFileLogger = get_root_logger()

# Escape hatch for validating the OSS stack from INSIDE Meta.
#
# `TAAC_OSS=1` selects the OSS device driver, which authenticates with a plain
# SSH key/password and speaks plaintext thrift. Meta lab devices use CoreSSH;
# most also require secure thrift. This compatibility mode is limited to an
# explicitly authorized snake DUT with a verified clear-thrift endpoint.
#
# With TAAC_OSS_META_INTERNAL=1 every OSS code path stays active — CSV topology,
# oss_entry_point, the `taac.*` import layout, IXIA setup, and the exported
# driver. Meta-only SSH and IXIA credential access are delegated to the narrow
# host-side bridge.
#
# This mode validates the OSS runner and surrounding stack, not the exported
# device transport. Validate that transport against non-Meta hardware.
#
# TAAC_OSS and TAAC_OSS_META_INTERNAL are parsed once, in oss_taac_lib_utils,
# so the driver's agent restart gate (oss_agent_restart_paths_enabled) reads
# the same values; the driver cannot import them from here without a cycle.
if TAAC_OSS and TAAC_OSS_META_INTERNAL:
    LOGGER.warning(
        "TAAC_OSS_META_INTERNAL=1: running the OSS stack with the exported "
        "device driver. Shell commands use the authenticated host bridge."
    )

# Keep this literal condition: the OSS compliance checker recognizes this as
# the guard for the internal imports below.
if not TAAC_OSS:
    from taac.internal.driver.arista_fboss_switch import (
        AristaFbossSwitch,
    )
    from taac.internal.driver.arista_switch import AristaSwitch
    from taac.internal.driver.cisco_switch import CiscoSwitch
    from taac.internal.driver.fboss_switch_internal import (
        FbossSwitchInternal,
    )

    DEVICE_OS_DRIVER_CLASS_MAP: t.Dict[
        taac_types.DeviceOsType, t.Type[AbstractSwitch]
    ] = {
        taac_types.DeviceOsType.FBOSS: FbossSwitchInternal,
        taac_types.DeviceOsType.ARISTA_OS: AristaSwitch,
        taac_types.DeviceOsType.CISCO: CiscoSwitch,
        taac_types.DeviceOsType.IOSXR: CiscoSwitch,
        taac_types.DeviceOsType.ARISTA_FBOSS: AristaFbossSwitch,
    }
else:
    from taac.driver.fboss_switch import FbossSwitch

    DEVICE_OS_DRIVER_CLASS_MAP: t.Dict[
        taac_types.DeviceOsType, t.Type[AbstractSwitch]
    ] = {
        taac_types.DeviceOsType.FBOSS: FbossSwitch,
    }

HOST_TO_DEVICE_OS_TYPE_MAP = {}
HOST_TO_DRIVER_ARGS_MAP = {}

DriverBootstrapPayload = t.Tuple[
    t.Dict[str, taac_types.DeviceOsType],
    t.Dict[str, t.Any],
]


def add_host_to_device_os_type_data(
    hostname: str, device_os_type: taac_types.DeviceOsType
) -> None:
    HOST_TO_DEVICE_OS_TYPE_MAP[hostname] = device_os_type


def add_host_to_driver_args_data(
    hostname: str, driver_args: t.Dict[str, t.Any]
) -> None:
    HOST_TO_DRIVER_ARGS_MAP[hostname] = driver_args


def capture_driver_bootstrap_data() -> DriverBootstrapPayload:
    return (
        dict(HOST_TO_DEVICE_OS_TYPE_MAP),
        dict(HOST_TO_DRIVER_ARGS_MAP),
    )


def install_driver_bootstrap_data(
    payload: DriverBootstrapPayload,
    logger: logging.Logger,
) -> None:
    host_os_type_map, host_driver_args = payload
    HOST_TO_DEVICE_OS_TYPE_MAP.update(host_os_type_map)
    HOST_TO_DRIVER_ARGS_MAP.update(host_driver_args)
    for hostname, device_os_type in host_os_type_map.items():
        driver_class = DEVICE_OS_DRIVER_CLASS_MAP.get(device_os_type)
        driver_class_name = driver_class.__name__ if driver_class is not None else None
        logger.info(
            "Installed periodic-worker driver bootstrap: "
            f"hostname={hostname} classification_source=test_config.host_os_type_map "
            f"device_os_type={device_os_type.name} "
            f"selected_driver_class={driver_class_name} "
            f"driver_args_present={hostname in host_driver_args}"
        )


def register_driver_class(
    device_os_type: taac_types.DeviceOsType,
    driver_class: t.Type[AbstractSwitch],
) -> None:
    """Register an AbstractSwitch subclass for a DeviceOsType.

    OSS users can plug in their own driver implementations without
    monkey-patching DEVICE_OS_DRIVER_CLASS_MAP directly. Calling this
    overwrites any existing registration for the given type.
    """
    DEVICE_OS_DRIVER_CLASS_MAP[device_os_type] = driver_class


class DutTeardownScopeError(ValueError):
    """A teardown task violated or could not establish its device scope."""


@dataclass
class DutTeardownScope:
    owner: str
    violation: DutTeardownScopeError | None = None
    closed: bool = False

    def refuse(self, reason: str) -> t.NoReturn:
        if self.violation is None:
            self.violation = DutTeardownScopeError(reason)
        raise self.violation

    def check_hostname(self, hostname: object, *, source: str) -> str:
        if self.closed:
            self.refuse(f"DUT-local teardown scope for {self.owner!r} has ended")
        if (
            not isinstance(hostname, str)
            or hostname.casefold() != self.owner.casefold()
        ):
            self.refuse(
                f"DUT-local teardown owned by {self.owner!r} refused "
                f"{source} {hostname!r}"
            )
        if self.violation is not None:
            raise self.violation
        return self.owner


_DUT_TEARDOWN_SCOPE: ContextVar[DutTeardownScope | None] = ContextVar(
    "taac_dut_teardown_scope", default=None
)


def current_dut_teardown_scope() -> DutTeardownScope | None:
    return _DUT_TEARDOWN_SCOPE.get()


@contextmanager
def dut_teardown_driver_scope(owner: str) -> t.Iterator[None]:
    parent = current_dut_teardown_scope()
    if parent is not None:
        parent.refuse("Cannot replace an active DUT-local teardown scope")
    scope = DutTeardownScope(owner)
    token = _DUT_TEARDOWN_SCOPE.set(scope)
    try:
        yield
        if scope.violation is not None:
            raise scope.violation
    except asyncio.CancelledError as error:
        if scope.violation is not None:
            error.add_note(str(scope.violation))
            LOGGER.error(str(scope.violation))
        raise
    except Exception as error:
        if scope.violation is not None and scope.violation is not error:
            raise scope.violation from error
        raise
    finally:
        scope.closed = True
        _DUT_TEARDOWN_SCOPE.reset(token)


@async_memoize_timed(3600)
async def _get_device_driver(
    hostname: str, logger: t.Optional[ConsoleFileLogger] = None
) -> AbstractSwitch:
    """
    Given a hostname, return the corresponding driver.
    In OSS mode, requires host_os_type_map to be pre-populated.
    In internal mode, falls back to fbnet/netwhoami for OS detection.
    """
    device_os_type = HOST_TO_DEVICE_OS_TYPE_MAP.get(hostname)
    if not device_os_type:
        if TAAC_OSS:
            from taac.oss_topology_info.device_info_loader import (
                get_operating_system_from_hostname_oss,
            )

            os_name = get_operating_system_from_hostname_oss(hostname)
            if os_name and os_name in OS_TO_DEVICE_OS_TYPE_MAP:
                device_os_type = OS_TO_DEVICE_OS_TYPE_MAP[os_name]
            else:
                raise ValueError(
                    f"Cannot determine device OS type for '{hostname}' in OSS mode. "
                    f"Ensure host_os_type_map is set or device_info.csv has the OS. "
                    f"Got os_name='{os_name}'"
                )
        else:
            from taac.internal.netwhoami_utils import fetch_whoami
            from taac.utils.skynet_utils import (
                async_get_device_name,
                async_get_vendor_info_from_fbnet,
            )

            try:
                standard_hostname = await async_get_device_name(hostname)
                if not standard_hostname:
                    raise Exception(f"Unable to fetch standard hostname for {hostname}")
                vendor_name = await async_get_vendor_info_from_fbnet(standard_hostname)
                if not vendor_name:
                    raise Exception(
                        f"Vendor info for {hostname} not available in fbnet"
                    )
                device_os_type = OS_TO_DEVICE_OS_TYPE_MAP[vendor_name]
            except Exception:
                netwhoami = await fetch_whoami(hostname)
                LOGGER.debug(
                    f"Net os type for {hostname} is {netwhoami.operating_system}"
                )
                os_name = (
                    netwhoami.operating_system.name
                    if netwhoami.operating_system
                    else None
                )
                device_os_type = (
                    OS_TO_DEVICE_OS_TYPE_MAP.get(os_name)
                    if os_name is not None
                    else None
                )
                if device_os_type is None:
                    raise ValueError(
                        f"Cannot determine device OS type for {hostname!r} "
                        f"(got os_name={os_name!r}). Use "
                        f"add_host_to_device_os_type_data() to pre-register, "
                        f"or supply host_os_type_map at runner construction."
                    )

    LOGGER.debug(f"device os type for {hostname} is {device_os_type.name}")
    driver_class = DEVICE_OS_DRIVER_CLASS_MAP.get(device_os_type)
    if driver_class is None:
        raise ValueError(
            f"No driver class registered for device OS type "
            f"'{device_os_type.name}' (hostname '{hostname}'). "
            f"In OSS mode, register one via register_driver_class()."
        )
    # pyrefly: ignore [bad-argument-type]
    driver_args_dict = json.loads(HOST_TO_DRIVER_ARGS_MAP.get(hostname, "{}"))

    if device_os_type == taac_types.DeviceOsType.FBOSS and TAAC_OSS:
        from taac.utils.oss_client_factory import OSSClientFactory

        client_factory = OSSClientFactory()
        LOGGER.debug(f"Using OSSClientFactory for {hostname}")

        device_driver_class = driver_class(
            hostname,
            logger=logger or LOGGER,
            client_provider=client_factory,
            **driver_args_dict,
        )
    else:
        device_driver_class = driver_class(
            hostname, logger=logger or LOGGER, **driver_args_dict
        )

    return device_driver_class


@wraps(_get_device_driver)
async def async_get_device_driver(
    hostname: str, logger: t.Optional[ConsoleFileLogger] = None
) -> AbstractSwitch:
    # Check before the shared cache: a driver acquired earlier (or by another
    # run) must not be returned to a teardown task owned by another DUT.
    scope = current_dut_teardown_scope()
    if scope is not None:
        hostname = scope.check_hostname(hostname, source="driver lookup for")
    if logger is None:
        return await _get_device_driver(hostname)
    return await _get_device_driver(hostname, logger)
