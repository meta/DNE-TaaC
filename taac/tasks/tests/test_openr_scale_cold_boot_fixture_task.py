# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

import json
from unittest.mock import AsyncMock, MagicMock, patch

from later.unittest import TestCase
from taac.internal.tasks.openr_scale_cold_boot_fixture_task import (
    _boot_hook,
    _CLEANUP_COMPLETE_MARKER,
    _FIXTURE_READY,
    _linux_port_channel,
    _NO_ORIGINAL_RC_EOS,
    _OPENR_CONFIG,
    _OPENR_CONFIG_APPLIED,
    _ORIGINAL_OPENR_CONFIG,
    _ORIGINAL_RC_EOS,
    _OWNER,
    _OWNER_PATH,
    _parse_global_ipv6_interfaces,
    _parse_link_flags,
    _RC_EOS,
    _RESTORE_SCRIPT,
    _restore_script,
    _SETUP_COMPLETE_MARKER,
    _STATE_DIR,
    _subinterface_names,
    OpenRScaleColdBootFixtureTask,
)
from taac.task_definitions import (
    create_openr_scale_cold_boot_fixture_task,
)
from taac.tasks.registry import TASK_NAME_TO_CLASS


_MODULE = "neteng.test_infra.dne.taac.internal.tasks.openr_scale_cold_boot_fixture_task"


def _params(action: str) -> dict[str, object]:
    return {
        "action": action,
        "dut_name": "eb04.lab.ash6",
        "helper_name": "eb02.lab.ash6",
        "port_channel": "Port-Channel1910",
        "num_subinterfaces": 64,
        "start_vlan": 100,
        "dut_host_octet": 2,
        "helper_host_octet": 1,
        "wait_attempts": 450,
        "wait_interval_seconds": 2,
        "setup_timeout_seconds": 600,
    }


class _FakeDriver:
    def __init__(
        self,
        *,
        rc_eos_exists: bool = False,
        subinterfaces: set[str] | None = None,
        truncate_setup: bool = False,
        unready_after_setup: int = 0,
    ) -> None:
        self.paths = {_RC_EOS} if rc_eos_exists else set()
        self.commands: list[str] = []
        self.openr_running = True
        self.subinterfaces: set[str] = set(subinterfaces or ())
        self.not_ready: set[str] = set()
        self.truncate_setup = truncate_setup
        self.unready_after_setup = unready_after_setup

    def _link_show_output(self) -> str:
        lines = [
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000",
            "2: po1910: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9214 qdisc mq state UP mode DEFAULT group default qlen 1000",
        ]
        for index, name in enumerate(sorted(self.subinterfaces), start=10):
            flags = (
                "BROADCAST,MULTICAST,UP"
                if name in self.not_ready
                else "BROADCAST,MULTICAST,UP,LOWER_UP"
            )
            lines.append(
                f"{index}: {name}@{name.split('.')[0]}: <{flags}> mtu 1500 "
                "qdisc noqueue state UP mode DEFAULT group default qlen 1000"
            )
        return "\n".join(lines) + "\n"

    def _global_ipv6_output(self) -> str:
        lines = []
        for index, name in enumerate(sorted(self.subinterfaces), start=10):
            if name in self.not_ready:
                continue
            vlan = int(name.split(".")[1])
            lines.append(
                f"{index}: {name} inet6 fd00:0:0:{vlan:x}::2/64 scope global "
                "dynamic noprefixroute"
            )
        return "\n".join(lines) + "\n" if lines else ""

    async def async_run_cmd_on_shell(self, command: str) -> str:  # noqa: C901
        self.commands.append(command)
        if "test -e" in command:
            for path in sorted(self.paths, key=len, reverse=True):
                if f"test -e {path} " in command:
                    return "TAAC_OPENR_SCALE_PATH_EXISTS\n"
            return ""
        if "setup_portchannel_subinterfaces.sh" in command:
            tokens = command.split()
            script = next(
                token
                for token in tokens
                if token.endswith("setup_portchannel_subinterfaces.sh")
            )
            port_channel, num, start, _octet = tokens[
                tokens.index(script) + 1 : tokens.index(script) + 5
            ]
            linux = _linux_port_channel(port_channel)
            names = [
                f"{linux}.{vlan}" for vlan in range(int(start), int(start) + int(num))
            ]
            if self.truncate_setup:
                return f"  {names[0]} already exists, skipping ip link add\n"
            self.subinterfaces.update(names)
            if self.unready_after_setup:
                self.not_ready.update(names[-self.unready_after_setup :])
            return f"created {len(names)} sub-interfaces\n{_SETUP_COMPLETE_MARKER}\n"
        if "cleanup_portchannel_subinterfaces.sh" in command:
            self.subinterfaces.clear()
            self.not_ready.clear()
            return f"{_CLEANUP_COMPLETE_MARKER}Port-Channel1910 VLANs 100..163.\n"
        if command == "bash ip -o link show":
            return self._link_show_output()
        if command == "bash ip -o -6 addr show scope global":
            return self._global_ipv6_output()
        if f"cat {_OWNER_PATH}" in command:
            return f"{_OWNER}\n"
        if f"mkdir -p {_STATE_DIR}" in command:
            self.paths.add(_STATE_DIR)
        if f"tee {_OWNER_PATH}" in command or command.endswith(f" {_OWNER_PATH}"):
            self.paths.add(_OWNER_PATH)
        if f"cp -p {_RC_EOS} {_ORIGINAL_RC_EOS}" in command:
            self.paths.add(_ORIGINAL_RC_EOS)
        if f"touch {_NO_ORIGINAL_RC_EOS}" in command:
            self.paths.add(_NO_ORIGINAL_RC_EOS)
        if command.endswith(f" {_OPENR_CONFIG}"):
            self.paths.add(_OPENR_CONFIG)
        if command.endswith(f" {_ORIGINAL_OPENR_CONFIG}"):
            self.paths.add(_ORIGINAL_OPENR_CONFIG)
        if command.endswith(f" {_RESTORE_SCRIPT}"):
            self.paths.add(_RESTORE_SCRIPT)
        if command.endswith(f" {_RC_EOS}"):
            self.paths.add(_RC_EOS)
        if f"rm -f {_RC_EOS}" in command:
            self.paths.discard(_RC_EOS)
        if f"rm -rf {_STATE_DIR}" in command:
            self.paths = {
                path for path in self.paths if not path.startswith(_STATE_DIR)
            }
        return ""

    async def async_execute_show_or_configure_cmd_on_shell(
        self, command: str, configure: bool = False
    ) -> str:
        self.commands.append(command)
        if command == "daemon Openr\nshutdown":
            self.openr_running = False
        elif command == "daemon Openr\nno shutdown":
            self.openr_running = True
        return ""

    async def async_get_openr_kvstore_keys(self) -> dict[str, list[str]]:
        if not self.openr_running:
            raise RuntimeError("Open/R is down")
        return {"0": []}


class OpenRScaleColdBootFixtureTaskTest(TestCase):
    def test_factory_serializes_reboot_fixture(self) -> None:
        task = create_openr_scale_cold_boot_fixture_task(
            action="setup",
            dut_name="eb04.lab.ash6",
            helper_name="eb02.lab.ash6",
        )

        self.assertEqual("openr_scale_cold_boot_fixture", task.task_name)
        self.assertEqual(_params("setup"), json.loads(task.params.json_params or "{}"))

    def test_registered_as_internal_task(self) -> None:
        self.assertIs(
            OpenRScaleColdBootFixtureTask,
            TASK_NAME_TO_CLASS["openr_scale_cold_boot_fixture"],
        )

    def test_boot_hook_returns_before_fixture_waiter(self) -> None:
        hook = _boot_hook()

        self.assertNotIn("daemon Openr\nshutdown", hook)
        self.assertIn(
            'install -o root -g root -m 0644 "${ORIGINAL_OPENR_CONFIG}"', hook
        )
        self.assertIn('rm -f "${OPENR_CONFIG_APPLIED}" "${FIXTURE_READY}"', hook)
        self.assertIn('"${RESTORE_SCRIPT}" >>"${LOG_FILE}" 2>&1 &', hook)
        self.assertIn('echo "$!" >"${WAITER_PID}"', hook)

    def test_restore_script_reuses_predeployed_subinterface_setup(self) -> None:
        script = _restore_script(
            linux_port_channel="po1910",
            port_channel="Port-Channel1910",
            num_subinterfaces=64,
            start_vlan=100,
            dut_host_octet=2,
            wait_attempts=600,
            wait_interval_seconds=2,
            setup_timeout_seconds=600,
        )

        self.assertIn("for attempt in {1..600}", script)
        self.assertIn("ip link show po1910", script)
        self.assertIn("/sys/class/net/po1910/operstate", script)
        self.assertIn(
            "timeout 600 bash /mnt/flash/setup_portchannel_subinterfaces.sh "
            "Port-Channel1910 64 100 2",
            script,
        )
        self.assertIn('ip link show "${interface}" | grep -q LOWER_UP', script)
        self.assertIn("scope global | grep -q 'inet6 '", script)
        self.assertIn(f"touch {_FIXTURE_READY}", script)
        self.assertNotIn("daemon Openr", script)

    async def test_setup_arms_dut_and_configures_both_devices(self) -> None:
        dut = _FakeDriver(rc_eos_exists=True)
        helper = _FakeDriver()
        with patch(
            f"{_MODULE}.async_get_device_driver",
            new=AsyncMock(side_effect=[dut, helper]),
        ):
            await OpenRScaleColdBootFixtureTask(logger=MagicMock()).run(
                _params("setup")
            )

        self.assertIn(_ORIGINAL_RC_EOS, dut.paths)
        self.assertIn(_ORIGINAL_OPENR_CONFIG, dut.paths)
        self.assertIn(_OPENR_CONFIG, dut.paths)
        self.assertIn(_RESTORE_SCRIPT, dut.paths)
        self.assertIn(_RC_EOS, dut.paths)
        self.assertTrue(
            any(
                "sed -E" in command and '"dryrun": false' in command
                for command in dut.commands
            )
        )
        self.assertFalse(any("jq" in command for command in dut.commands))
        self.assertTrue(
            any(
                "setup_portchannel_subinterfaces.sh Port-Channel1910 64 100 2"
                in command
                for command in dut.commands
            )
        )
        self.assertTrue(
            any(
                "setup_portchannel_subinterfaces.sh Port-Channel1910 64 100 1"
                in command
                for command in helper.commands
            )
        )
        # Clean hosts skip the pre-cleanup and prove readiness explicitly.
        for driver in (dut, helper):
            self.assertFalse(
                any(
                    "cleanup_portchannel_subinterfaces.sh" in command
                    for command in driver.commands
                )
            )
            self.assertIn("bash ip -o link show", driver.commands)
            self.assertIn("bash ip -o -6 addr show scope global", driver.commands)
        self.assertEqual(64, len(dut.subinterfaces))
        self.assertEqual(64, len(helper.subinterfaces))

    def test_parse_link_flags(self) -> None:
        flags = _parse_link_flags(
            "2: po1910: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9214\n"
            "10: po1910.100@po1910: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n"
            "11: po1910.101@po1910: <BROADCAST,MULTICAST,UP> mtu 1500\n"
            "12: po1910.1000@po1910: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n"
            "not a link line\n"
        )

        self.assertEqual(
            {"BROADCAST", "MULTICAST", "UP", "LOWER_UP"}, flags["po1910.100"]
        )
        self.assertNotIn("LOWER_UP", flags["po1910.101"])
        self.assertEqual({}, _parse_link_flags(""))
        # A similarly prefixed VLAN must not merge into the shorter name.
        self.assertIn("po1910.1000", flags)
        self.assertEqual(4, len(flags))

    def test_parse_global_ipv6_interfaces(self) -> None:
        interfaces = _parse_global_ipv6_interfaces(
            "10: po1910.100 inet6 fd00:0:0:64::2/64 scope global dynamic\n"
            "10: po1910.100 inet6 fe80::1/64 scope link noprefixroute\n"
        )

        self.assertEqual({"po1910.100"}, interfaces)
        self.assertEqual(set(), _parse_global_ipv6_interfaces(""))

    async def test_setup_precleans_stale_subinterfaces_on_retry(self) -> None:
        dut = _FakeDriver(
            rc_eos_exists=True,
            subinterfaces=set(_subinterface_names("po1910", 100, 64)),
        )
        helper = _FakeDriver()
        with patch(
            f"{_MODULE}.async_get_device_driver",
            new=AsyncMock(side_effect=[dut, helper]),
        ):
            await OpenRScaleColdBootFixtureTask(logger=MagicMock()).run(
                _params("setup")
            )

        cleanup_index = next(
            index
            for index, command in enumerate(dut.commands)
            if "cleanup_portchannel_subinterfaces.sh" in command
        )
        setup_index = next(
            index
            for index, command in enumerate(dut.commands)
            if "setup_portchannel_subinterfaces.sh" in command
        )
        self.assertLess(cleanup_index, setup_index)
        self.assertFalse(
            any(
                "cleanup_portchannel_subinterfaces.sh" in command
                for command in helper.commands
            )
        )
        self.assertEqual(64, len(dut.subinterfaces))

    async def test_setup_fails_when_script_output_truncated(self) -> None:
        dut = _FakeDriver(rc_eos_exists=True, truncate_setup=True)
        helper = _FakeDriver()
        with patch(
            f"{_MODULE}.async_get_device_driver",
            new=AsyncMock(side_effect=[dut, helper]),
        ):
            with self.assertRaisesRegex(RuntimeError, "completion marker"):
                await OpenRScaleColdBootFixtureTask(logger=MagicMock()).run(
                    _params("setup")
                )

        for driver in (dut, helper):
            self.assertTrue(
                any(
                    "cleanup_portchannel_subinterfaces.sh" in command
                    for command in driver.commands
                )
            )
        self.assertNotIn(_STATE_DIR, dut.paths)

    async def test_setup_fails_when_subinterfaces_not_ready(self) -> None:
        dut = _FakeDriver(rc_eos_exists=True)
        helper = _FakeDriver(unready_after_setup=4)
        with patch(
            f"{_MODULE}.async_get_device_driver",
            new=AsyncMock(side_effect=[dut, helper]),
        ):
            with self.assertRaisesRegex(RuntimeError, "4/64 subinterfaces not ready"):
                await OpenRScaleColdBootFixtureTask(logger=MagicMock()).run(
                    _params("setup")
                )

        for driver in (dut, helper):
            self.assertTrue(
                any(
                    "cleanup_portchannel_subinterfaces.sh" in command
                    for command in driver.commands
                )
            )
        self.assertNotIn(_STATE_DIR, dut.paths)

    async def test_cleanup_restores_rc_eos_and_cleans_both_devices(self) -> None:
        dut = _FakeDriver(rc_eos_exists=True)
        dut.paths.update(
            {
                _STATE_DIR,
                _OWNER_PATH,
                _ORIGINAL_RC_EOS,
                _ORIGINAL_OPENR_CONFIG,
                _OPENR_CONFIG_APPLIED,
            }
        )
        helper = _FakeDriver()
        set_increment = AsyncMock()
        remove_routes = AsyncMock(return_value=0)
        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                new=AsyncMock(side_effect=[dut, helper]),
            ),
            patch(f"{_MODULE}.set_link_metric_increment", new=set_increment),
            patch(
                f"{_MODULE}.get_link_metric_increments",
                new=AsyncMock(return_value={"po1910": 0, "po1910.100": 0}),
            ),
            patch(f"{_MODULE}.remove_leftover_openr_routes", new=remove_routes),
        ):
            await OpenRScaleColdBootFixtureTask(logger=MagicMock()).run(
                _params("cleanup")
            )

        # FIB programming was applied, so routes Open/R left behind are removed
        # once it is back in dryrun.
        remove_routes.assert_awaited_once_with(dut, "eb04.lab.ash6")

        set_increment.assert_awaited_once_with(
            "eb04.lab.ash6", [f"po1910.{vlan}" for vlan in range(100, 164)], 0
        )
        self.assertNotIn(_STATE_DIR, dut.paths)
        self.assertTrue(
            any(
                f"{_ORIGINAL_OPENR_CONFIG} /etc/openr_config" in command
                for command in dut.commands
            )
        )
        self.assertIn("daemon Openr\nshutdown", dut.commands)
        self.assertIn("daemon Openr\nno shutdown", dut.commands)
        self.assertTrue(
            any(
                f"cp -p {_ORIGINAL_RC_EOS} {_RC_EOS}" in command
                for command in dut.commands
            )
        )
        for driver in (dut, helper):
            self.assertTrue(
                any(
                    "cleanup_portchannel_subinterfaces.sh Port-Channel1910 64 100"
                    in command
                    for command in driver.commands
                )
            )

    async def _cleanup_with_increments(
        self, set_increment: AsyncMock, increments: dict[str, int]
    ) -> "_FakeDriver":
        remove_routes = AsyncMock(return_value=0)
        dut = _FakeDriver(rc_eos_exists=True)
        dut.paths.update(
            {_STATE_DIR, _OWNER_PATH, _ORIGINAL_RC_EOS, _ORIGINAL_OPENR_CONFIG}
        )
        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                new=AsyncMock(side_effect=[dut, _FakeDriver()]),
            ),
            patch(f"{_MODULE}.set_link_metric_increment", new=set_increment),
            patch(
                f"{_MODULE}.get_link_metric_increments",
                new=AsyncMock(return_value=increments),
            ),
            patch(f"{_MODULE}.remove_leftover_openr_routes", new=remove_routes),
        ):
            with self.assertRaisesRegex(RuntimeError, "link-metric increment"):
                await OpenRScaleColdBootFixtureTask(logger=MagicMock()).run(
                    _params("cleanup")
                )
        # FIB programming was never applied, so FibAgent is not touched.
        remove_routes.assert_not_awaited()
        return dut

    async def test_cleanup_fails_when_increment_clear_fails(self) -> None:
        dut = await self._cleanup_with_increments(
            AsyncMock(side_effect=ConnectionError("Open/R is down")), {}
        )
        # The rest of the cleanup still ran.
        self.assertNotIn(_STATE_DIR, dut.paths)

    async def test_cleanup_fails_on_leftover_increment(self) -> None:
        dut = await self._cleanup_with_increments(
            AsyncMock(), {"po1910.100": 1_000_000, "po1910.101": 0}
        )
        self.assertNotIn(_STATE_DIR, dut.paths)
