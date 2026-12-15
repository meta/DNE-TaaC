# Copyright (c) Meta Platforms, Inc. and affiliates.

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import io
import os
import shlex
import subprocess
import tempfile
import typing as t
from collections.abc import Iterator
from itertools import product
from unittest.mock import AsyncMock, call, MagicMock, patch

from later.unittest import TestCase
from taac.driver.drivers_common import CommandExecutionError
from taac.internal.tasks import (
    eos_compiler_lifecycle_task as lifecycle_module,
)
from taac.internal.tasks.eos_compiler_lifecycle_task import (
    _directory_restore_script,
    _file_kind_script,
    _firewall_restore_script,
    _has_exact_startup_option,
    _parse_directory_state,
    _parse_file_kind,
    _parse_firewall_rules,
    _read_firewall_chain_state,
    _RestorableComponent,
    _RestorableDirectory,
    _RestorableFile,
    _RestorableFirewallChain,
    _RestorableSymlink,
    _running_config_verify_script,
    _symlink_restore_script,
    _validated_firewall_chain_name,
    EosCompilerLifecycleTask,
)


_MODULE = "neteng.test_infra.dne.taac.internal.tasks.eos_compiler_lifecycle_task"
_STATE_GUARD_DAEMONS = [
    "FibGrpc",
    "FibAgent",
    "Bgpcpp",
    "bgpcpp",
    "BgpTcpdump",
]
# patternlint-disable-next-line no-dev-shm-usage
_RIB_POLICY_STATE_PATH = "/dev/shm/bgp_rp_state.txt"


def _physical_params(
    operation_id: str,
    interface: str,
    *,
    aggregate_gbps: int = 100,
    lane_count: int = 2,
) -> dict[str, object]:
    return {
        "action": "physical_apply",
        "hostname": "dut.example.com",
        "operation_id": operation_id,
        "interface": interface,
        "aggregate_gbps": aggregate_gbps,
        "lane_count": lane_count,
        "ipv4_cidrs": ["192.0.2.1/31"],
        "ipv6_cidrs": ["2001:db8::1/127"],
    }


def _readback(interface: str, speed: str = "100g-2") -> str:
    return "\n".join(
        (
            f"interface {interface}",
            f"   speed {speed}",
            "   no switchport",
            "   ip address 192.0.2.1/31",
            "   ipv6 enable",
            "   ipv6 address 2001:db8::1/127",
        )
    )


def _routing_config_params(action: str) -> dict[str, object]:
    params: dict[str, object] = {
        "action": action,
        "hostname": "dut.example.com",
        "operation_id": "routing_config:dut0",
        "destination": "/mnt/flash/bgpcpp_config",
    }
    if action in ("routing_config_install", "routing_config_verify"):
        params["source_path"] = "configerator/raw_configs/test/bgpcpp.json"
    return params


def _routing_component_params(action: str) -> dict[str, object]:
    params: dict[str, object] = {
        "action": action,
        "hostname": "dut.example.com",
        "operation_id": "component:dut0/routing_control_plane",
        "startup_path": "/usr/sbin/run_bgpcpp.sh",
    }
    if action == "routing_component_acknowledge":
        params["daemons"] = [
            {"name": "FibGrpc", "enabled": True, "dependencies": []},
            {"name": "FibBgpGrpc", "enabled": True, "dependencies": []},
            {
                "name": "FibAgent",
                "enabled": True,
                "dependencies": ["FibGrpc"],
            },
            {
                "name": "FibAgentBgp",
                "enabled": True,
                "dependencies": ["FibBgpGrpc"],
            },
            {"name": "Openr", "enabled": False, "dependencies": []},
            {
                "name": "Bgpcpp",
                "enabled": True,
                "dependencies": ["FibAgent", "FibAgentBgp"],
            },
        ]
        params["startup_options"] = [
            {
                "daemon": "Bgpcpp",
                "name": "bgp_resolve_nexthops_from_interface_state",
                "value": "true",
            }
        ]
    return params


def _state_guard_component_params(action: str) -> dict[str, object]:
    params = _routing_component_params(action)
    if action == "routing_component_snapshot":
        params["daemon_names"] = _STATE_GUARD_DAEMONS
    elif action == "routing_component_restore":
        params["force_restart_daemons"] = ["Bgpcpp"]
        params["file_restores"] = [
            {
                "operation_id": "routing_config:dut0",
                "destination": "/mnt/flash/bgpcpp_config",
            },
            {
                "operation_id": "rib_policy_state:dut0",
                "destination": _RIB_POLICY_STATE_PATH,
            },
        ]
    return params


def _file_snapshot_params(operation_id: str, destination: str) -> dict[str, object]:
    return {
        "action": "routing_config_snapshot",
        "hostname": "dut.example.com",
        "operation_id": operation_id,
        "destination": destination,
    }


_OPENR_CONFIG_LINK = "/etc/openr_config"
_SYMLINK_SNAPSHOT_KEY = (
    "__eos_compiler_lifecycle__:routing_config_snapshot:openr_config_link:dut0"
)
_OPENR_CONFIG_TARGET = b"/mnt/flash/openr_config"


def _on_device_script(command: str) -> str | None:
    """The Python an `_on_device_python_command` pipes to the device, if any."""
    if not command.startswith("bash printf '%s' "):
        return None
    return base64.b64decode(shlex.split(command)[3]).decode("utf-8")


def _run_script(script: str) -> str:
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        exec(compile(script, "<on-device>", "exec"), {})  # noqa: S102
    return stdout.getvalue()


def _symlink_snapshot_params() -> dict[str, object]:
    return {
        "action": "routing_config_snapshot",
        "hostname": "dut.example.com",
        "operation_id": "openr_config_link:dut0",
        "destination": _OPENR_CONFIG_LINK,
        "preserve_symlink": True,
    }


def _symlink_restore_params() -> dict[str, object]:
    return {
        "action": "routing_config_restore",
        "hostname": "dut.example.com",
        "operation_id": "openr_config_link:dut0",
        "destination": _OPENR_CONFIG_LINK,
    }


class EosSymlinkFileStateTest(TestCase):
    """Opted-in file snapshots tell a symlink from a file and from absence."""

    def test_scripts_snapshot_and_restore_a_real_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "openr_config")
            target = os.path.join(root, "flash", "openr_config")
            os.symlink(target, path)
            kind, symlink = _parse_file_kind(_run_script(_file_kind_script(path)), path)
            self.assertEqual("symlink", kind)
            self.assertEqual(
                _RestorableSymlink(
                    target=os.fsencode(target),
                    owner_uid=os.getuid(),
                    owner_gid=os.getgid(),
                ),
                symlink,
            )
            assert symlink is not None

            # Setup replaces the link with a regular file; restore must bring
            # back the link itself, not a copy of whatever it pointed at.
            os.unlink(path)
            with open(path, "w") as replaced:
                replaced.write("test config")
            os.chmod(path, 0o600)
            output = _run_script(_symlink_restore_script(path, symlink))

            self.assertEqual("taac-symlink-restored\n", output)
            self.assertTrue(os.path.islink(path))
            self.assertEqual(target, os.readlink(path))
            self.assertEqual([os.path.basename(path)], os.listdir(root))

    def test_scripts_report_absence_and_regular_files(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "openr_config")
            self.assertEqual(
                ("absent", None),
                _parse_file_kind(_run_script(_file_kind_script(path)), path),
            )
            with open(path, "w") as regular:
                regular.write("config")
            self.assertEqual(
                ("file", None),
                _parse_file_kind(_run_script(_file_kind_script(path)), path),
            )
            os.unlink(path)
            os.mkdir(path)
            with self.assertRaisesRegex(RuntimeError, "expected a file or symlink"):
                _run_script(_file_kind_script(path))

    def test_restore_script_refuses_to_replace_a_directory(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "openr_config")
            os.mkdir(path)
            with self.assertRaises(OSError):
                _run_script(
                    _symlink_restore_script(
                        path,
                        _RestorableSymlink(
                            target=b"/mnt/flash/openr_config",
                            owner_uid=os.getuid(),
                            owner_gid=os.getgid(),
                        ),
                    )
                )
            self.assertTrue(os.path.isdir(path))
            self.assertEqual([os.path.basename(path)], os.listdir(root))

    def test_malformed_file_kind_readback_fails_closed(self) -> None:
        for output in (
            "",
            "taac-file-kind:socket",
            "taac-file-kind:symlink:!!!:0:0",
            "taac-file-kind:symlink::0:0",
            "taac-file-kind:symlink:L2E=:root:0",
        ):
            with self.subTest(output=output):
                with self.assertRaisesRegex(RuntimeError, "file kind readback"):
                    _parse_file_kind(output, _OPENR_CONFIG_LINK)

    async def _snapshot_and_restore(
        self,
        probe_output: str,
        *,
        restore_output: str = "taac-symlink-restored",
    ) -> tuple[MagicMock, dict[object, object]]:
        async def execute(command: str, *, configure: bool = False) -> str:
            script = _on_device_script(command) or ""
            if "taac-file-kind:" in script:
                return f"switch#\n{probe_output}\nswitch#"
            if "taac-symlink-restored" in script:
                return f"switch#\n{restore_output}\nswitch#"
            return ""

        driver = MagicMock()
        driver.async_read_file = AsyncMock(side_effect=AssertionError("no read"))
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=execute
        )
        shared_data: dict[object, object] = {}
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data=shared_data,
        )
        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            await task.run(_symlink_snapshot_params())
            await task.run(_symlink_restore_params())
        return driver, shared_data

    async def test_symlink_restores_as_the_same_link_without_mode_changes(
        self,
    ) -> None:
        encoded_target = base64.b64encode(_OPENR_CONFIG_TARGET).decode("ascii")
        driver, shared_data = await self._snapshot_and_restore(
            f"taac-file-kind:symlink:{encoded_target}:0:0"
        )

        self.assertEqual(
            {
                _SYMLINK_SNAPSHOT_KEY: {
                    "exists": True,
                    "kind": "symlink",
                    "content_base64": "",
                    "link_target_base64": encoded_target,
                    "owner_uid": 0,
                    "owner_gid": 0,
                }
            },
            shared_data,
        )
        driver.async_read_file.assert_not_awaited()
        commands = [
            call_args.args[0]
            for call_args in driver.async_execute_show_or_configure_cmd_on_shell.await_args_list
        ]
        self.assertEqual(2, len(commands))
        restore_script = _on_device_script(commands[1])
        assert restore_script is not None
        self.assertIn(f"target = base64.b64decode({encoded_target!r})", restore_script)
        self.assertIn("owner = (0, 0)", restore_script)
        self.assertIn("os.replace(temporary, path)", restore_script)
        self.assertNotIn("chmod", restore_script)

    async def test_unconfirmed_symlink_restore_fails(self) -> None:
        encoded_target = base64.b64encode(_OPENR_CONFIG_TARGET).decode("ascii")
        with self.assertRaisesRegex(RuntimeError, "symlink restore was not confirmed"):
            await self._snapshot_and_restore(
                f"taac-file-kind:symlink:{encoded_target}:0:0",
                restore_output="Traceback (most recent call last):",
            )

    async def test_absent_path_restores_absence(self) -> None:
        driver, shared_data = await self._snapshot_and_restore("taac-file-kind:absent")

        self.assertEqual(
            {
                _SYMLINK_SNAPSHOT_KEY: {
                    "exists": False,
                    "content_base64": "",
                }
            },
            shared_data,
        )
        driver.async_read_file.assert_not_awaited()
        remove_call = driver.async_execute_show_or_configure_cmd_on_shell.await_args
        assert remove_call is not None
        self.assertEqual(
            "bash sudo rm -f '/etc/openr_config' && sudo test ! -e "
            "'/etc/openr_config' && sudo test ! -L '/etc/openr_config'",
            remove_call.args[0],
        )

    async def test_regular_file_keeps_the_legacy_snapshot_and_its_mode(
        self,
    ) -> None:
        content = b"openr config"

        async def execute(command: str, *, configure: bool = False) -> str:
            script = _on_device_script(command) or ""
            if "taac-file-kind:" in script:
                return "switch#\ntaac-file-kind:file\nswitch#"
            if "stat -c" in command:
                return "switch#\ntaac-file-metadata:644:0:0\nswitch#"
            if "sha256sum" in command:
                return f"{hashlib.sha256(content).hexdigest()}  restore.tmp"
            return ""

        driver = MagicMock()
        driver.async_read_file = AsyncMock(return_value=content.decode())
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=execute
        )
        shared_data: dict[object, object] = {}
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data=shared_data,
        )
        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            await task.run(_symlink_snapshot_params())
            await task.run(_symlink_restore_params())

        self.assertEqual(
            {
                _SYMLINK_SNAPSHOT_KEY: {
                    "exists": True,
                    "content_base64": base64.b64encode(content).decode("ascii"),
                    "mode": "644",
                    "owner_uid": 0,
                    "owner_gid": 0,
                }
            },
            shared_data,
        )
        commands = [
            call_args.args[0]
            for call_args in driver.async_execute_show_or_configure_cmd_on_shell.await_args_list
        ]
        self.assertTrue(any("chmod '644'" in command for command in commands))
        self.assertTrue(any("mv -f" in command for command in commands))

    async def test_default_snapshot_does_not_probe_file_kind(self) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(side_effect=FileNotFoundError)
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(return_value="")
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        params = _symlink_snapshot_params()
        del params["preserve_symlink"]

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            await task.run(params)

        driver.async_read_file.assert_awaited_once_with(_OPENR_CONFIG_LINK)
        driver.async_execute_show_or_configure_cmd_on_shell.assert_not_awaited()

    async def test_invalid_preserve_symlink_flag_is_rejected(self) -> None:
        params = _symlink_snapshot_params()
        params["preserve_symlink"] = "yes"
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        get_driver = AsyncMock()

        with patch(f"{_MODULE}.async_get_device_driver", get_driver):
            with self.assertRaisesRegex(ValueError, "preserve_symlink must be a bool"):
                await task.run(params)

        get_driver.assert_not_awaited()

    async def test_invalid_symlink_snapshot_fails_before_device_io(self) -> None:
        for snapshot in (
            {"exists": True, "kind": "symlink", "content_base64": ""},
            {
                "exists": True,
                "kind": "symlink",
                "content_base64": "",
                "link_target_base64": "",
                "owner_uid": 0,
                "owner_gid": 0,
            },
            {"exists": True, "kind": "fifo", "content_base64": ""},
        ):
            with self.subTest(snapshot=snapshot):
                task = EosCompilerLifecycleTask(
                    hostname="dut.example.com",
                    logger=MagicMock(),
                    shared_data={_SYMLINK_SNAPSHOT_KEY: snapshot},
                )
                get_driver = AsyncMock()
                with patch(f"{_MODULE}.async_get_device_driver", get_driver):
                    with self.assertRaisesRegex(
                        RuntimeError, "invalid routing-config snapshot"
                    ):
                        await task.run(_symlink_restore_params())
                get_driver.assert_not_awaited()


_HELPER_LINK_OPERATION = "ns:openr_helper_link:nrqeb009.ash6:Port-Channel100308"
_HELPER_SNAPSHOT_KEY = (
    "__eos_compiler_lifecycle__:interface_config_snapshot:" + _HELPER_LINK_OPERATION
)
_MEMBER = "Ethernet3/1/1"
_PORT_CHANNEL = "Port-Channel100308"
_PEER_MEMBER = "Ethernet3/2/1"
_HELPER_BASELINE = {
    _MEMBER: ["description HELPER_BASELINE", "speed 400g-8", "no switchport"],
    _PEER_MEMBER: ["description PEER_BASELINE"],
}


class _FakeEosDevice:
    """Interface sections plus EOS configure sessions, served the way the
    lifecycle task reads and writes them."""

    def __init__(self, sections: dict[str, list[str]]) -> None:
        self.sections = {name: list(lines) for name, lines in sections.items()}
        self.sessions: dict[str, list[str]] = {}
        self.commands: list[str] = []
        self.fastcli: subprocess.CompletedProcess[bytes] | None = None
        self.raw_output: str | None = None

    def running_config(self) -> str:
        lines = ["! Command: show running-config", "!"]
        for name in sorted(self.sections):
            lines.append(f"interface {name}")
            lines.extend(f"   {line}" for line in self.sections[name])
            lines.append("!")
        return "\n".join([*lines, "end"]) + "\n"

    def _run_script(self, script: str) -> str:
        completed = self.fastcli or subprocess.CompletedProcess(
            args=[], returncode=0, stdout=self.running_config().encode(), stderr=b""
        )
        with patch("subprocess.run", return_value=completed):
            return _run_script(script)

    def _commit(self, session: str) -> None:
        current = None
        for line in self.sessions.pop(session):
            if line.startswith("default interface "):
                self.sections[line.removeprefix("default interface ")] = []
            elif line.startswith("no interface "):
                self.sections.pop(line.removeprefix("no interface "), None)
            elif line.startswith("interface "):
                current = line.removeprefix("interface ")
                self.sections.setdefault(current, [])
            else:
                assert current is not None
                self.sections[current].append(line)

    async def execute(self, command: str, *, configure: bool = False) -> str:
        self.commands.append(command)
        script = _on_device_script(command)
        if script is not None:
            return (
                self.raw_output
                if self.raw_output is not None
                else (self._run_script(script))
            )
        lines = command.split("\n")
        assert lines[0] == "enable", command
        verb = lines[1].removeprefix("configure session ")
        if len(lines) > 2:
            assert lines[-1] == "end", command
            self.sessions[verb] = lines[2:-1]
        elif verb.endswith(" commit"):
            self._commit(verb.removesuffix(" commit"))
        elif verb.endswith(" abort"):
            self.sessions.pop(verb.removesuffix(" abort"), None)
        else:
            raise AssertionError(command)
        return ""

    def driver(self) -> MagicMock:
        driver = MagicMock()
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=self.execute
        )
        return driver


def _helper_task(shared_data: dict[object, object]) -> EosCompilerLifecycleTask:
    return EosCompilerLifecycleTask(
        hostname="nrqeb009.ash6",
        logger=MagicMock(),
        shared_data=shared_data,
    )


def _interface_snapshot_params() -> dict[str, object]:
    return {
        "action": "interface_config_snapshot",
        "hostname": "nrqeb009.ash6",
        "operation_id": _HELPER_LINK_OPERATION,
        "interfaces": [
            {"name": _MEMBER, "kind": "physical"},
            {"name": _PORT_CHANNEL, "kind": "port_channel"},
        ],
    }


def _interface_restore_params() -> dict[str, object]:
    return {
        "action": "interface_config_restore",
        "hostname": "nrqeb009.ash6",
        "operation_id": _HELPER_LINK_OPERATION,
    }


def _helper_snapshot_record() -> dict[str, object]:
    return {
        "interfaces": [
            {
                "name": _MEMBER,
                "kind": "physical",
                "exists": True,
                "lines": list(_HELPER_BASELINE[_MEMBER]),
            },
            {
                "name": _PORT_CHANNEL,
                "kind": "port_channel",
                "exists": False,
                "lines": [],
            },
        ]
    }


def _public_store_restore_inputs(
    snapshot: dict[str, object],
    destination: str,
    *,
    scoped: bool = False,
    captured_running: bool = False,
    writer: object = "Openr",
) -> tuple[dict[str, object], dict[object, object]]:
    params = _routing_component_params("routing_component_restore")
    params["startup_path"] = os.path.join(os.path.dirname(destination), "run_bgpcpp.sh")
    params["file_restores"] = [
        {
            "operation_id": "persistent_store:dut0",
            "destination": destination,
            "stopped_writer_daemon": writer,
        }
    ]
    component: dict[str, object] = {
        "backup_file": None if scoped else "flash:original",
        "startup_exists": False,
        "startup_content": "",
        "daemon_states": [{"name": "Openr", "running": captured_running}],
    }
    if scoped:
        component["scoped_config"] = lifecycle_module._ScopedRoutingConfig(
            {
                "daemon Openr": (
                    "   exec /usr/sbin/run_openr.sh --baseline",
                    "   shutdown",
                )
            }
        )
    return params, {
        "__eos_compiler_lifecycle__:routing_component_snapshot:"
        "component:dut0/routing_control_plane": component,
        "__eos_compiler_lifecycle__:routing_config_snapshot:persistent_store:dut0": snapshot,
    }


class _PersistentStoreDevice:
    """An isolated filesystem and EOS adapter with writes during daemon shutdown."""

    def __init__(self, root: str, *, writer_readback: str | None = None) -> None:
        self.root = root
        self.store = os.path.join(root, "openr_persistent_config_store.bin")
        self.config = (
            "daemon Openr\n   exec /usr/sbin/run_openr.sh --workload\n"
            "   no shutdown\n!\nend\n"
        )
        self.running = True
        self.shutdowns = 0
        self.final_reads = 0
        self.writer_readback = writer_readback
        self.events: list[str] = []
        self._write_store(b"workload store")
        os.chmod(self.store, 0o600)

    def _path(self, path: str) -> str:
        if not path.startswith(self.root + os.sep):
            raise AssertionError(f"non-fixture filesystem path: {path}")
        return path

    def _write_store(self, content: bytes) -> None:
        with open(self.store, "wb") as store:
            store.write(content)

    def _daemon_read(self) -> str:
        if self.shutdowns == 2:
            self.final_reads += 1
            if self.final_reads >= 3:
                if self.writer_readback is not None:
                    return self.writer_readback
                if self.final_reads == 3:
                    self.events.append("writer-pid")
                    return "Process: Openr (shutdown with PID 123)"
                self.events.append("writer-stopped")
        state = "running with PID 123" if self.running else "not running"
        return f"Process: Openr ({state})"

    def _restore_config(self) -> str:
        self.events.append("configuration-write")
        self.config = self.config.replace("--workload", "--baseline")
        self.running = True
        self._write_store(b"configuration-write")
        return ""

    def _stage(self, inner_command: str) -> None:
        parts = shlex.split(inner_command)
        destination = self._path(parts[-1])
        if parts[0] == ":":
            content = b""
        elif parts[:2] == ["printf", "%s"]:
            content = parts[2].encode("ascii")
        elif parts[:2] == ["base64", "-d"]:
            with open(self._path(parts[2]), "rb") as staging:
                content = base64.b64decode(staging.read(), validate=True)
        else:
            raise AssertionError(inner_command)
        with open(destination, "ab" if parts[-2] == ">>" else "wb") as output:
            output.write(content)

    def _file_command(self, command: str) -> str:
        parts = shlex.split(command)
        if parts[:2] != ["bash", "sudo"]:
            raise AssertionError(command)
        operation = parts[2]
        if operation == "sh":
            self._stage(parts[4])
        elif operation == "rm":
            paths = {part for part in parts[4:] if part.startswith(self.root + os.sep)}
            for path in paths:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(self._path(path))
            if self.store in paths:
                self.events.append("restore-absence")
        elif operation == "sha256sum":
            with open(self._path(parts[3]), "rb") as source:
                return hashlib.sha256(source.read()).hexdigest()
        elif operation == "stat":
            metadata = os.stat(self._path(parts[-1]))
            return (
                f"taac-file-metadata:{metadata.st_mode & 0o7777:o}:"
                f"{metadata.st_uid}:{metadata.st_gid}"
            )
        elif operation == "chown":
            uid, gid = (int(value) for value in parts[3].split(":"))
            metadata = os.stat(self._path(parts[4]))
            assert (uid, gid) == (metadata.st_uid, metadata.st_gid)
        elif operation == "chmod":
            os.chmod(self._path(parts[4]), int(parts[3], 8))
        elif operation == "mv":
            os.replace(self._path(parts[-2]), self._path(parts[-1]))
            self.events.append("restore-file")
        else:
            raise AssertionError(command)
        return ""

    async def execute(self, command: str, *, configure: bool = False) -> str:
        if command.startswith("show daemon"):
            return self._daemon_read()
        if configure and command.startswith("daemon"):
            if "no shutdown" in command:
                raise AssertionError("the captured writer must remain stopped")
            self.shutdowns += 1
            self.running = False
            self.config = self.config.replace("   no shutdown", "   shutdown")
            self.events.append("shutdown-write")
            self._write_store(b"shutdown-write")
            return ""
        if command.startswith("enable\nconfigure"):
            return self._restore_config()
        script = _on_device_script(command)
        if script is not None:
            if "taac-running-config-verified" in script:
                return "taac-running-config-verified"
            if "taac-symlink-restored" in script:
                self.events.append("restore-symlink")
                return _run_script(script)
            return _scoped_readback(command, self.config)
        if command.startswith("delete flash:"):
            return ""
        return self._file_command(command)

    def driver(self) -> MagicMock:
        driver = MagicMock()
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=self.execute
        )
        driver.async_run_cmd_on_shell = AsyncMock(side_effect=self.execute)
        driver.async_read_file = AsyncMock(side_effect=AssertionError("no file read"))
        return driver


class EosPersistentStorePublicRestoreTest(TestCase):
    @staticmethod
    async def _snapshot_before_writer_restart(
        task: EosCompilerLifecycleTask,
        params: dict[str, object],
        restart: AsyncMock,
    ) -> None:
        await task.run(params)
        await restart()

    async def _restore(
        self,
        device: _PersistentStoreDevice,
        snapshot: dict[str, object],
        *,
        scoped: bool,
    ) -> AsyncMock:
        params, shared_data = _public_store_restore_inputs(
            snapshot, device.store, scoped=scoped
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com", logger=MagicMock(), shared_data=shared_data
        )
        sleep = AsyncMock()
        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                AsyncMock(return_value=device.driver()),
            ),
            patch(f"{_MODULE}.asyncio.sleep", sleep),
        ):
            await task.run(params)
        return sleep

    def _assert_file_or_absence(
        self, device: _PersistentStoreDevice, original: bytes | None
    ) -> None:
        if original is None:
            self.assertFalse(os.path.lexists(device.store))
            self.assertEqual([], os.listdir(device.root))
            return
        with open(device.store, "rb") as store:
            self.assertEqual(original, store.read())
        metadata = os.stat(device.store)
        self.assertEqual(
            (0o640, os.getuid(), os.getgid()),
            (metadata.st_mode & 0o7777, metadata.st_uid, metadata.st_gid),
        )
        self.assertEqual([os.path.basename(device.store)], os.listdir(device.root))

    async def test_public_restore_keeps_exact_file_or_absence_after_last_writer(
        self,
    ) -> None:
        cases = product((b"\x00persistent\xffstate\xfe", b"", None), (False, True))
        for original, scoped in cases:
            with (
                self.subTest(original=original, scoped=scoped),
                tempfile.TemporaryDirectory() as root,
            ):
                device = _PersistentStoreDevice(root)
                snapshot: dict[str, object] = {
                    "exists": original is not None,
                    "content_base64": base64.b64encode(original or b"").decode("ascii"),
                }
                if original is not None:
                    snapshot.update(
                        mode="640", owner_uid=os.getuid(), owner_gid=os.getgid()
                    )
                sleep = await self._restore(device, snapshot, scoped=scoped)
                self.assertFalse(device.running)
                self.assertEqual(
                    [
                        "shutdown-write",
                        "configuration-write",
                        "shutdown-write",
                        "writer-pid",
                        "writer-stopped",
                        "restore-file" if original is not None else "restore-absence",
                    ],
                    device.events,
                )
                sleep.assert_awaited_once_with(2)
                self._assert_file_or_absence(device, original)

    async def test_writer_guarded_symlink_snapshot_refuses_before_writer_restart(
        self,
    ) -> None:
        for preserve_symlink in (False, True):
            with (
                self.subTest(preserve_symlink=preserve_symlink),
                tempfile.TemporaryDirectory() as root,
            ):
                device = _PersistentStoreDevice(root)
                target = os.path.join(root, "original-store-target")
                original = b"\x00original persistent target\xff"
                with open(target, "wb") as output:
                    output.write(original)
                os.unlink(device.store)
                os.symlink(target, device.store)
                params = _file_snapshot_params("persistent_store:dut0", device.store)
                params.update(
                    stopped_writer_daemon="Openr", preserve_symlink=preserve_symlink
                )
                shared_data: dict[object, object] = {}
                task = EosCompilerLifecycleTask(
                    hostname="dut.example.com",
                    logger=MagicMock(),
                    shared_data=shared_data,
                )
                driver = device.driver()

                async def restart_writer(destination: str = device.store) -> None:
                    with open(destination, "ab") as store:
                        store.write(b"writer resumed")

                restart = AsyncMock(side_effect=restart_writer)
                with patch(
                    f"{_MODULE}.async_get_device_driver", AsyncMock(return_value=driver)
                ):
                    with self.assertRaisesRegex(
                        RuntimeError, "writer-guarded.*symlink"
                    ):
                        await self._snapshot_before_writer_restart(
                            task, params, restart
                        )
                restart.assert_not_awaited()
                driver.async_read_file.assert_not_awaited()
                self.assertEqual({}, shared_data)
                self.assertTrue(os.path.islink(device.store))
                self.assertEqual(target, os.readlink(device.store))
                with open(target, "rb") as stored:
                    self.assertEqual(original, stored.read())

    async def test_writer_guarded_snapshot_rejects_cached_symlink_before_io(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as root:
            device = _PersistentStoreDevice(root)
            target = os.path.join(root, "original-store-target")
            with open(target, "wb") as output:
                output.write(b"original target")
            os.unlink(device.store)
            os.symlink(target, device.store)
            params = _file_snapshot_params("persistent_store:dut0", device.store)
            params["preserve_symlink"] = True
            shared_data: dict[object, object] = {}
            task = EosCompilerLifecycleTask(
                hostname="dut.example.com", logger=MagicMock(), shared_data=shared_data
            )
            get_driver = AsyncMock(return_value=device.driver())
            with patch(f"{_MODULE}.async_get_device_driver", get_driver):
                await task.run(params)
                before = dict(shared_data)
                get_driver.reset_mock()
                params["stopped_writer_daemon"] = "Openr"
                with self.assertRaisesRegex(RuntimeError, "writer-guarded.*symlink"):
                    await task.run(params)
            get_driver.assert_not_awaited()
            self.assertEqual(before, shared_data)
            self.assertEqual(target, os.readlink(device.store))
            with open(target, "rb") as stored:
                self.assertEqual(b"original target", stored.read())

    async def test_non_guarded_symlink_keeps_public_snapshot_restore_support(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as root:
            device = _PersistentStoreDevice(root)
            target = os.path.join(root, "original-store-target")
            with open(target, "wb") as output:
                output.write(b"original target")
            os.unlink(device.store)
            os.symlink(target, device.store)
            params = _file_snapshot_params("persistent_store:dut0", device.store)
            params["preserve_symlink"] = True
            shared_data: dict[object, object] = {}
            task = EosCompilerLifecycleTask(
                hostname="dut.example.com", logger=MagicMock(), shared_data=shared_data
            )
            driver = device.driver()
            with patch(
                f"{_MODULE}.async_get_device_driver", AsyncMock(return_value=driver)
            ):
                await task.run(params)
                os.unlink(device.store)
                with open(device.store, "wb") as replacement:
                    replacement.write(b"replacement file")
                params["action"] = "routing_config_restore"
                await task.run(params)
            driver.async_read_file.assert_not_awaited()
            self.assertTrue(os.path.islink(device.store))
            self.assertEqual(target, os.readlink(device.store))
            with open(target, "rb") as stored:
                self.assertEqual(b"original target", stored.read())
            self.assertEqual(
                sorted([os.path.basename(device.store), os.path.basename(target)]),
                sorted(os.listdir(root)),
            )

    async def test_writer_guarded_regular_and_absent_snapshots_keep_original_state(
        self,
    ) -> None:
        for original in (b"\x00persistent\xff", None):
            with self.subTest(original=original), tempfile.TemporaryDirectory() as root:
                device = _PersistentStoreDevice(root)
                if original is None:
                    os.unlink(device.store)
                else:
                    with open(device.store, "wb") as store:
                        store.write(original)
                params = _file_snapshot_params("persistent_store:dut0", device.store)
                params["stopped_writer_daemon"] = "Openr"
                shared_data: dict[object, object] = {}
                task = EosCompilerLifecycleTask(
                    hostname="dut.example.com",
                    logger=MagicMock(),
                    shared_data=shared_data,
                )
                driver = device.driver()

                async def read_file(path: str) -> str:
                    with open(path, "rb") as store:
                        return store.read().decode("utf-8", errors="surrogateescape")

                driver.async_read_file = AsyncMock(side_effect=read_file)
                with patch(
                    f"{_MODULE}.async_get_device_driver", AsyncMock(return_value=driver)
                ):
                    await task.run(params)
                snapshot = shared_data[
                    "__eos_compiler_lifecycle__:routing_config_snapshot:persistent_store:dut0"
                ]
                assert isinstance(snapshot, dict)
                self.assertEqual(original is not None, snapshot["exists"])
                self.assertEqual(
                    base64.b64encode(original or b"").decode("ascii"),
                    snapshot["content_base64"],
                )
                if original is None:
                    driver.async_read_file.assert_not_awaited()
                    self.assertFalse(os.path.lexists(device.store))
                else:
                    self.assertEqual("600", snapshot["mode"])
                    with open(device.store, "rb") as store:
                        self.assertEqual(original, store.read())

    async def test_public_restore_rejects_invalid_writer_names_before_io(self) -> None:
        for writer in ("", "Openr;shutdown", "Openr\nshutdown", "Openr name", 1, True):
            with self.subTest(writer=writer):
                params, shared_data = _public_store_restore_inputs(
                    {"exists": False, "content_base64": ""},
                    "/mnt/flash/openr_persistent_config_store.bin",
                    writer=writer,
                )
                task = EosCompilerLifecycleTask(
                    hostname="dut.example.com",
                    logger=MagicMock(),
                    shared_data=shared_data,
                )
                get_driver = AsyncMock()
                with patch(f"{_MODULE}.async_get_device_driver", get_driver):
                    with self.assertRaisesRegex(
                        ValueError, "daemon name contains unsupported"
                    ):
                        await task.run(params)
                get_driver.assert_not_awaited()

    async def test_public_restore_rejects_a_captured_running_writer_before_io(
        self,
    ) -> None:
        params, shared_data = _public_store_restore_inputs(
            {"exists": False, "content_base64": ""},
            "/mnt/flash/openr_persistent_config_store.bin",
            captured_running=True,
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com", logger=MagicMock(), shared_data=shared_data
        )
        get_driver = AsyncMock()
        with patch(f"{_MODULE}.async_get_device_driver", get_driver):
            with self.assertRaisesRegex(RuntimeError, "requires stopped daemons"):
                await task.run(params)
        get_driver.assert_not_awaited()

    async def test_public_restore_refuses_unknown_or_denied_writer_reads(self) -> None:
        outputs = (
            "",
            "% Permission denied",
            "Process: Bgpcpp (not running)",
            "Process: Openr (not running)\nError: status query failed",
        )
        for output, scoped in product(outputs, (False, True)):
            with (
                self.subTest(output=output, scoped=scoped),
                tempfile.TemporaryDirectory() as root,
            ):
                device = _PersistentStoreDevice(root, writer_readback=output)
                with self.assertRaisesRegex(RuntimeError, "unambiguous stopped status"):
                    await self._restore(
                        device,
                        {"exists": False, "content_base64": ""},
                        scoped=scoped,
                    )
                self.assertEqual(3, device.final_reads)
                self.assertNotIn("restore-absence", device.events)
                self.assertNotIn("restore-file", device.events)
                with open(device.store, "rb") as store:
                    self.assertEqual(b"shutdown-write", store.read())


class EosPersistentStoreRestorationTest(TestCase):
    @staticmethod
    def _component(
        running: bool = False, *, scoped: bool = False
    ) -> _RestorableComponent:
        return _RestorableComponent(
            backup_file=None if scoped else "flash:original",
            startup_exists=False,
            startup_content="",
            startup_metadata=None,
            daemon_states=(("Openr", running),),
            directories=(),
            firewall_chains=(),
            scoped_config=(
                lifecycle_module._ScopedRoutingConfig(
                    {"daemon Openr": ("   shutdown",)}
                )
                if scoped
                else None
            ),
        )

    async def test_snapshot_refuses_running_writer_before_backup(self) -> None:
        shared_data = {}
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com", logger=MagicMock(), shared_data=shared_data
        )
        params = _routing_component_params("routing_component_snapshot")
        params["daemon_names"] = ["Openr"]
        params["require_stopped_daemons"] = ["Openr"]
        save = AsyncMock()
        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                AsyncMock(return_value=MagicMock()),
            ),
            patch(
                f"{_MODULE}._run_shell",
                AsyncMock(return_value="Process: Openr (running)"),
            ),
            patch(f"{_MODULE}.arista_utils.save_running_config", save),
        ):
            with self.assertRaisesRegex(RuntimeError, "requires stopped daemons"):
                await task.run(params)
        save.assert_not_awaited()
        self.assertEqual({}, shared_data)

    async def test_cached_running_snapshot_cannot_bypass_precondition(self) -> None:
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com", logger=MagicMock(), shared_data={}
        )
        params = _routing_component_params("routing_component_snapshot")
        params["daemon_names"] = ["Openr"]
        driver = MagicMock()
        driver.async_read_file = AsyncMock(side_effect=FileNotFoundError)
        get_driver = AsyncMock(return_value=driver)
        with (
            patch(f"{_MODULE}.async_get_device_driver", get_driver),
            patch(
                f"{_MODULE}._read_daemon_states",
                AsyncMock(return_value=(("Openr", True),)),
            ),
            patch(
                f"{_MODULE}.arista_utils.save_running_config",
                AsyncMock(return_value="flash:original"),
            ),
        ):
            await task.run(params)
            get_driver.reset_mock()
            params["require_stopped_daemons"] = ["Openr"]
            with self.assertRaisesRegex(RuntimeError, "requires stopped daemons"):
                await task.run(params)
        get_driver.assert_not_awaited()

    async def test_stopped_writer_must_be_in_captured_daemon_names(self) -> None:
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com", logger=MagicMock(), shared_data={}
        )
        params = _routing_component_params("routing_component_snapshot")
        params["daemon_names"] = ["Bgpcpp"]
        params["require_stopped_daemons"] = ["Openr"]
        get_driver = AsyncMock()
        with patch(f"{_MODULE}.async_get_device_driver", get_driver):
            with self.assertRaisesRegex(ValueError, "included in daemon_names"):
                await task.run(params)
        get_driver.assert_not_awaited()

    async def test_restore_refuses_a_captured_running_writer_before_io(self) -> None:
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com", logger=MagicMock(), shared_data={}
        )
        restorable = _RestorableFile(
            operation_id="persistent_store:dut0",
            destination="/mnt/flash/openr_persistent_config_store.bin",
            exists=False,
            content=b"",
            metadata=None,
            stopped_writer_daemon="Openr",
        )
        get_driver = AsyncMock()
        with (
            patch(
                f"{_MODULE}._restorable_component_from_data",
                return_value=self._component(True),
            ),
            patch(f"{_MODULE}._validated_file_restores", return_value=(restorable,)),
            patch(f"{_MODULE}.async_get_device_driver", get_driver),
        ):
            with self.assertRaisesRegex(RuntimeError, "requires stopped daemons"):
                await task.run(_routing_component_params("routing_component_restore"))
        get_driver.assert_not_awaited()

    async def _restore_store(
        self,
        original: bytes | None,
        *,
        writer_running: bool = False,
        scoped: bool = False,
    ) -> tuple[bytes | None, list[str]]:
        files = {"content": original}
        events = []
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com", logger=MagicMock(), shared_data={}
        )
        restorable = _RestorableFile(
            operation_id="persistent_store:dut0",
            destination="/mnt/flash/openr_persistent_config_store.bin",
            exists=original is not None,
            content=original or b"",
            metadata=("664", 0, 88) if original is not None else None,
            stopped_writer_daemon="Openr",
        )

        async def quiesce(*_args: object) -> None:
            events.append("quiesce-shutdown-write")
            files["content"] = b"quiesce-shutdown-write"

        async def configure_replace(*_args: object, **_kwargs: object) -> None:
            events.append("configure-replace-write")
            files["content"] = b"configure-replace-write"

        async def restore_scoped_config(*_args: object) -> None:
            events.append("scoped-config-write")
            files["content"] = b"scoped-config-write"

        async def reconcile(*_args: object) -> None:
            events.append("final-shutdown-write")
            files["content"] = b"final-shutdown-write"

        async def write(
            _driver: object, _path: str, content: bytes, *_args: object
        ) -> None:
            events.append("restore")
            files["content"] = content

        async def remove(_driver: object, _path: str) -> None:
            events.append("restore-absence")
            files["content"] = None

        async def digest(_driver: object, _command: object) -> str:
            if str(_command).startswith("show daemon"):
                state = "running" if writer_running else "not running"
                return f"Process: Openr ({state})"
            content = files["content"]
            assert content is not None
            return hashlib.sha256(content).hexdigest()

        with (
            patch(
                f"{_MODULE}._quiesce_daemons_for_restore",
                AsyncMock(side_effect=quiesce),
            ),
            patch(f"{_MODULE}._restore_component_startup", AsyncMock()),
            patch(
                f"{_MODULE}._configure_replace",
                AsyncMock(side_effect=configure_replace),
            ),
            patch(
                f"{_MODULE}._restore_scoped_routing_config",
                AsyncMock(side_effect=restore_scoped_config),
            ),
            patch(f"{_MODULE}.asyncio.sleep", AsyncMock()),
            patch(
                f"{_MODULE}._reconcile_daemon_states", AsyncMock(side_effect=reconcile)
            ),
            patch(
                f"{_MODULE}._read_daemon_states",
                AsyncMock(return_value=(("Openr", writer_running),)),
            ),
            patch(f"{_MODULE}._write_file", AsyncMock(side_effect=write)),
            patch(f"{_MODULE}._remove_file", AsyncMock(side_effect=remove)),
            patch(f"{_MODULE}._run_shell", AsyncMock(side_effect=digest)),
            patch(
                f"{_MODULE}._read_file_metadata", AsyncMock(return_value=("664", 0, 88))
            ),
        ):
            await task._apply_routing_component_restore(
                MagicMock(),
                "/usr/sbin/run_bgpcpp.sh",
                self._component(scoped=scoped),
                (restorable,),
                frozenset(),
            )
        return files["content"], events

    async def test_binary_store_and_absence_restore_after_last_writer(self) -> None:
        for original in (b"\x00persistent\xffstate\xfe", b"", None):
            for scoped in (False, True):
                with self.subTest(original=original, scoped=scoped):
                    content, events = await self._restore_store(original, scoped=scoped)
                    self.assertEqual(original, content)
                    self.assertEqual(
                        [
                            "quiesce-shutdown-write",
                            "scoped-config-write"
                            if scoped
                            else "configure-replace-write",
                            "final-shutdown-write",
                            "restore" if original is not None else "restore-absence",
                        ],
                        events,
                    )

    async def test_stopped_writer_readback_requires_positive_evidence(self) -> None:
        for output in (
            "Process: Openr (not running)",
            "Process: Openr (shutdown)\nNo status data stored.",
            "Agent: Openr (not running)\nLast exit status: 0",
        ):
            with self.subTest(output=output):
                read = AsyncMock(return_value=output)
                with patch(f"{_MODULE}._run_shell", read):
                    await lifecycle_module._require_stopped_file_writers(
                        MagicMock(), ("Openr",)
                    )
                read.assert_awaited_once()

    async def test_stopped_writer_readback_rejects_unknown_or_live_state(self) -> None:
        for output in (
            "",
            "CLI command failed",
            "Process: Bgpcpp (not running)",
            "Process: Openr (running)",
            "Agent: Openr (running with PID 123)",
            "Process: Openr (shutting down)",
            "Process: Openr (shutdown with PID 123)",
            "Process: Openr (not running with PID 123)",
            "Process: Openr (not running)\nPID: 123",
            "Process: Openr (not running)\n% CLI command failed",
            "Process: Openr (not running)\nError: status query failed",
            "Process: Openr (not running)\nProcess: Openr (running)",
            "Process: Openr (not running)\nAgent: Bgpcpp (not running)",
        ):
            with self.subTest(output=output):
                with patch(f"{_MODULE}._run_shell", AsyncMock(return_value=output)):
                    with self.assertRaisesRegex(
                        RuntimeError, "unambiguous stopped status"
                    ):
                        await lifecycle_module._require_stopped_file_writers(
                            MagicMock(), ("Openr",)
                        )

    async def test_late_refusal_never_writes_or_removes_file(self) -> None:
        for exists in (False, True):
            with self.subTest(exists=exists):
                file = _RestorableFile(
                    operation_id="store",
                    destination="/mnt/flash/openr_persistent_config_store.bin",
                    exists=exists,
                    content=b"original" if exists else b"",
                    metadata=("664", 0, 88) if exists else None,
                    stopped_writer_daemon="Openr",
                )
                write, remove = AsyncMock(), AsyncMock()
                with (
                    patch(
                        f"{_MODULE}._run_shell",
                        AsyncMock(return_value="Process: Openr (running)"),
                    ),
                    patch(f"{_MODULE}._write_file", write),
                    patch(f"{_MODULE}._remove_file", remove),
                    patch(f"{_MODULE}.asyncio.sleep", AsyncMock()) as sleep,
                ):
                    with self.assertRaisesRegex(
                        RuntimeError, "requires stopped daemons"
                    ):
                        await lifecycle_module._restore_stopped_writer_files(
                            MagicMock(), (file,), MagicMock()
                        )
                write.assert_not_awaited()
                remove.assert_not_awaited()
                self.assertEqual(
                    lifecycle_module._DAEMON_RECONCILE_ATTEMPTS - 1, sleep.await_count
                )

    @staticmethod
    def _guarded_store() -> _RestorableFile:
        return _RestorableFile(
            operation_id="store",
            destination="/mnt/flash/openr_persistent_config_store.bin",
            exists=False,
            content=b"",
            metadata=None,
            stopped_writer_daemon="Openr",
        )

    async def test_restore_waits_for_shutdown_pid_to_disappear(self) -> None:
        read = AsyncMock(
            side_effect=[
                "Process: Openr (shutdown with PID 123)",
                "Process: Openr (shutting down)",
                "Process: Openr (not running)",
            ]
        )
        restore = AsyncMock()
        logger = MagicMock()
        with (
            patch(f"{_MODULE}._run_shell", read),
            patch(f"{_MODULE}._restore_file", restore),
            patch(f"{_MODULE}.asyncio.sleep", AsyncMock()) as sleep,
        ):
            await lifecycle_module._restore_stopped_writer_files(
                MagicMock(), (self._guarded_store(),), logger
            )
        self.assertEqual(3, read.await_count)
        self.assertEqual(2, sleep.await_count)
        self.assertEqual(2, logger.warning.call_count)
        restore.assert_awaited_once()

    async def test_unknown_or_refused_writer_read_is_not_retried(self) -> None:
        for output in (
            "",
            "% Permission denied",
            "Process: Openr (not running)\nError: status query failed",
            "Process: Bgpcpp (not running)",
        ):
            with self.subTest(output=output):
                read = AsyncMock(side_effect=[output, "Process: Openr (not running)"])
                restore = AsyncMock()
                with (
                    patch(f"{_MODULE}._run_shell", read),
                    patch(f"{_MODULE}._restore_file", restore),
                    patch(f"{_MODULE}.asyncio.sleep", AsyncMock()) as sleep,
                ):
                    with self.assertRaisesRegex(
                        RuntimeError, "unambiguous stopped status"
                    ):
                        await lifecycle_module._restore_stopped_writer_files(
                            MagicMock(), (self._guarded_store(),), MagicMock()
                        )
                read.assert_awaited_once()
                sleep.assert_not_awaited()
                restore.assert_not_awaited()

    async def test_wait_deadline_retains_last_writer_residue(self) -> None:
        calls = 0
        blocked = asyncio.Event()

        async def read(*_args: object) -> str:
            nonlocal calls
            calls += 1
            if calls == 1:
                return "Process: Openr (shutdown with PID 123)"
            await blocked.wait()
            return "Process: Openr (not running)"

        restore = AsyncMock()
        with (
            patch(f"{_MODULE}._run_shell", AsyncMock(side_effect=read)),
            patch(f"{_MODULE}._restore_file", restore),
            patch(f"{_MODULE}._DAEMON_RECONCILE_DELAY_SECONDS", 0.002),
            patch(f"{_MODULE}.asyncio.sleep", AsyncMock()),
        ):
            with self.assertRaisesRegex(
                RuntimeError, "did not prove stopped within"
            ) as raised:
                await lifecycle_module._restore_stopped_writer_files(
                    MagicMock(), (self._guarded_store(),), MagicMock()
                )
        self.assertEqual(2, calls)
        self.assertIsInstance(raised.exception.__cause__, RuntimeError)
        self.assertIn("shutdown with PID 123", str(raised.exception.__cause__))
        restore.assert_not_awaited()

    async def test_writer_wait_preserves_cancellation_and_read_errors(self) -> None:
        for error in (
            asyncio.CancelledError(),
            CommandExecutionError("read failed"),
            TimeoutError("transport read timed out"),
        ):
            with self.subTest(error=type(error).__name__):
                read = AsyncMock(side_effect=error)
                restore = AsyncMock()
                with (
                    patch(f"{_MODULE}._run_shell", read),
                    patch(f"{_MODULE}._restore_file", restore),
                    patch(f"{_MODULE}.asyncio.sleep", AsyncMock()) as sleep,
                ):
                    with self.assertRaises(type(error)) as raised:
                        await lifecycle_module._restore_stopped_writer_files(
                            MagicMock(), (self._guarded_store(),), MagicMock()
                        )
                self.assertIs(error, raised.exception)
                read.assert_awaited_once()
                sleep.assert_not_awaited()
                restore.assert_not_awaited()

    async def test_transport_timeout_after_live_writer_keeps_its_identity(self) -> None:
        error = TimeoutError("transport read timed out")
        read = AsyncMock(side_effect=["Process: Openr (shutdown with PID 123)", error])
        restore = AsyncMock()
        with (
            patch(f"{_MODULE}._run_shell", read),
            patch(f"{_MODULE}._restore_file", restore),
            patch(f"{_MODULE}.asyncio.sleep", AsyncMock()) as sleep,
        ):
            with self.assertRaises(TimeoutError) as raised:
                await lifecycle_module._restore_stopped_writer_files(
                    MagicMock(), (self._guarded_store(),), MagicMock()
                )
        self.assertIs(error, raised.exception)
        self.assertEqual(2, read.await_count)
        sleep.assert_awaited_once()
        restore.assert_not_awaited()

    async def test_late_restore_refuses_a_writer_still_running(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "requires stopped daemons"):
            await self._restore_store(b"original", writer_running=True)


class EosInterfaceScopedStateTest(TestCase):
    """The helper guard owns only its link's interface sections."""

    async def _run(
        self,
        device: _FakeEosDevice,
        shared_data: dict[object, object],
        *params: dict[str, object],
    ) -> None:
        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=device.driver()),
        ):
            for task_params in params:
                await _helper_task(shared_data).run(task_params)

    async def test_restore_returns_only_the_link_to_its_baseline(self) -> None:
        device = _FakeEosDevice(_HELPER_BASELINE)
        shared_data: dict[object, object] = {}
        await self._run(device, shared_data, _interface_snapshot_params())
        self.assertEqual({_HELPER_SNAPSHOT_KEY: _helper_snapshot_record()}, shared_data)

        # Setup's helper mutation, plus the peer binding's own in-flight change.
        device.sections[_MEMBER] = [
            "description OPENR_STANDALONE_TO_nrqeb008.ash6",
            "mtu 9000",
            "speed 400g-8",
            "no switchport",
            "channel-group 100308 mode active",
        ]
        device.sections[_PORT_CHANNEL] = ["no switchport", "ip address 10.0.0.1/31"]
        device.sections[_PEER_MEMBER] = ["description PEER_IN_FLIGHT"]
        device.commands.clear()
        await self._run(device, shared_data, _interface_restore_params())

        self.assertEqual(
            {
                _MEMBER: _HELPER_BASELINE[_MEMBER],
                _PEER_MEMBER: ["description PEER_IN_FLIGHT"],
            },
            device.sections,
        )
        self.assertEqual({}, device.sessions)
        staged = [
            line
            for command in device.commands
            if command.endswith("\nend")
            for line in command.split("\n")[2:-1]
        ]
        self.assertEqual(
            [
                f"default interface {_MEMBER}",
                f"no interface {_PORT_CHANNEL}",
                f"interface {_MEMBER}",
                *_HELPER_BASELINE[_MEMBER],
            ],
            staged,
        )
        self.assertFalse(
            any(
                "configure replace" in command or _PEER_MEMBER in command
                for command in device.commands
            )
        )

    async def test_repeated_restore_converges_with_fresh_sessions(self) -> None:
        device = _FakeEosDevice(_HELPER_BASELINE)
        shared_data: dict[object, object] = {
            _HELPER_SNAPSHOT_KEY: _helper_snapshot_record()
        }
        device.sections[_PORT_CHANNEL] = ["no switchport"]

        await self._run(
            device,
            shared_data,
            _interface_restore_params(),
            _interface_restore_params(),
        )

        self.assertEqual(_HELPER_BASELINE, device.sections)
        sessions = {
            command.split("\n")[1]
            for command in device.commands
            if command.endswith("\nend")
        }
        self.assertEqual(2, len(sessions))

    async def test_untrustworthy_readback_never_becomes_absence(self) -> None:
        good_payload = base64.b64encode(
            b'{"Ethernet3/1/1": [], "Port-Channel100308": null}'
        )
        for raw_output in (
            "",
            "switch#",
            "Traceback (most recent call last):\n  RuntimeError: boom",
            "% Permission denied",
            "   % Invalid input",
            "taac-interface-readback:not-base64!",
            "taac-interface-readback:" + good_payload.decode()[:-4],
            "taac-interface-readback:" + good_payload.decode() * 2,
            "taac-interface-readback:"
            + good_payload.decode()
            + "\ntaac-interface-readback:"
            + good_payload.decode(),
            "taac-interface-readback:"
            + base64.b64encode(b'{"Ethernet3/1/1": []}').decode(),
        ):
            with self.subTest(raw_output=raw_output):
                device = _FakeEosDevice(_HELPER_BASELINE)
                device.raw_output = raw_output
                shared_data: dict[object, object] = {}
                with self.assertRaisesRegex(RuntimeError, "interface readback"):
                    await self._run(device, shared_data, _interface_snapshot_params())
                self.assertEqual({}, shared_data)

    async def test_incomplete_or_failed_running_config_fails_the_snapshot(
        self,
    ) -> None:
        complete = _FakeEosDevice(_HELPER_BASELINE).running_config().encode()
        for completed, message in (
            (
                subprocess.CompletedProcess([], 1, stdout=complete, stderr=b""),
                "readback failed",
            ),
            (
                subprocess.CompletedProcess([], 0, stdout=complete, stderr=b"denied"),
                "readback failed",
            ),
            (
                subprocess.CompletedProcess(
                    [], 0, stdout=complete.removesuffix(b"end\n"), stderr=b""
                ),
                "incomplete",
            ),
            (
                subprocess.CompletedProcess(
                    [],
                    0,
                    stdout=complete.replace(
                        b"   speed 400g-8\n", b"   speed 400g-8\n      nested\n"
                    ),
                    stderr=b"",
                ),
                "nested config",
            ),
        ):
            with self.subTest(message=message):
                device = _FakeEosDevice(_HELPER_BASELINE)
                device.fastcli = completed
                shared_data: dict[object, object] = {}
                with self.assertRaisesRegex(RuntimeError, message):
                    await self._run(device, shared_data, _interface_snapshot_params())
                self.assertEqual({}, shared_data)

    async def test_missing_physical_member_fails_the_snapshot(self) -> None:
        device = _FakeEosDevice({_PEER_MEMBER: ["description PEER_BASELINE"]})
        shared_data: dict[object, object] = {}

        with self.assertRaisesRegex(RuntimeError, "invalid interface-config snapshot"):
            await self._run(device, shared_data, _interface_snapshot_params())

        self.assertEqual({}, shared_data)

    async def test_unreplayable_baseline_fails_the_snapshot(self) -> None:
        for line in ("daemon Bgpcpp", "router bgp 65000", "exit", "comment"):
            with self.subTest(line=line):
                device = _FakeEosDevice({_MEMBER: [line]})
                shared_data: dict[object, object] = {}
                with self.assertRaisesRegex(
                    RuntimeError, "invalid interface-config snapshot"
                ):
                    await self._run(device, shared_data, _interface_snapshot_params())
                self.assertEqual({}, shared_data)

    async def test_global_commands_behind_allowed_heads_are_rejected(self) -> None:
        for line in (
            "ip route 0.0.0.0/0 10.0.0.1",
            "ip access-list EVIL",
            "ipv6 prefix-list EVIL",
            "logging host 10.0.0.1",
            "lldp run",
            "no ip routing",
        ):
            with self.subTest(line=line):
                record = _helper_snapshot_record()
                interfaces = t.cast(list[dict[str, object]], record["interfaces"])
                interfaces[0]["lines"] = [line]
                with self.assertRaisesRegex(
                    RuntimeError, "invalid interface-config snapshot"
                ):
                    await _helper_task({_HELPER_SNAPSHOT_KEY: record}).run(
                        _interface_restore_params()
                    )

    async def test_existing_snapshot_must_match_the_requested_interfaces(
        self,
    ) -> None:
        record = _helper_snapshot_record()
        interfaces = t.cast(list[dict[str, object]], record["interfaces"])
        record["interfaces"] = interfaces[:1]
        get_driver = AsyncMock()
        with patch(f"{_MODULE}.async_get_device_driver", get_driver):
            with self.assertRaisesRegex(RuntimeError, "different interfaces"):
                await _helper_task({_HELPER_SNAPSHOT_KEY: record}).run(
                    _interface_snapshot_params()
                )
        get_driver.assert_not_awaited()

    async def test_snapshot_targets_must_be_typed_and_unique(self) -> None:
        for interfaces in (
            [_MEMBER, _PORT_CHANNEL],
            [{"name": _MEMBER, "kind": "physical"}] * 2,
            [{"name": "Et3/1/1", "kind": "physical"}],
            [{"name": _PORT_CHANNEL, "kind": "physical"}],
            [{"name": _MEMBER, "kind": "physical", "exists": True}],
            [],
        ):
            with self.subTest(interfaces=interfaces):
                params = _interface_snapshot_params()
                params["interfaces"] = interfaces
                get_driver = AsyncMock()
                with patch(f"{_MODULE}.async_get_device_driver", get_driver):
                    with self.assertRaises(ValueError):
                        await _helper_task({}).run(params)
                get_driver.assert_not_awaited()

    async def test_invalid_snapshot_fails_before_device_io(self) -> None:
        member = {"name": _MEMBER, "kind": "physical", "exists": True, "lines": []}
        for snapshot in (
            {},
            {"interfaces": []},
            {"interfaces": [member], "extra": True},
            {"interfaces": [member, member]},
            {"interfaces": [{**member, "exists": False}]},
            {
                "interfaces": [
                    {
                        "name": _PORT_CHANNEL,
                        "kind": "port_channel",
                        "exists": False,
                        "lines": ["mtu 9000"],
                    }
                ]
            },
            {"interfaces": [{**member, "name": "Ethernet1; reload"}]},
            {"interfaces": [{**member, "kind": "virtual"}]},
            {"interfaces": [{k: v for k, v in member.items() if k != "kind"}]},
            *(
                {"interfaces": [{**member, "lines": [line]}]}
                for line in (
                    "exit",
                    "end",
                    "!",
                    "daemon Bgpcpp",
                    "interface Ethernet9",
                    "no interface Ethernet9",
                    "default interface Ethernet9",
                    "router bgp 1",
                    " description padded",
                    "description a\tb",
                )
            ),
        ):
            with self.subTest(snapshot=snapshot):
                get_driver = AsyncMock()
                with patch(f"{_MODULE}.async_get_device_driver", get_driver):
                    with self.assertRaisesRegex(
                        RuntimeError, "interface-config snapshot"
                    ):
                        await _helper_task({_HELPER_SNAPSHOT_KEY: snapshot}).run(
                            _interface_restore_params()
                        )
                get_driver.assert_not_awaited()

    async def test_cli_error_aborts_the_session(self) -> None:
        device = _FakeEosDevice(_HELPER_BASELINE)
        shared_data: dict[object, object] = {
            _HELPER_SNAPSHOT_KEY: _helper_snapshot_record()
        }
        original = device.execute

        async def execute(command: str, *, configure: bool = False) -> str:
            output = await original(command, configure=configure)
            return "   % Invalid input" if command.endswith("\nend") else output

        device.execute = execute  # type: ignore[method-assign]

        with self.assertRaisesRegex(RuntimeError, "interface restore staging"):
            await self._run(device, shared_data, _interface_restore_params())

        self.assertEqual({}, device.sessions)
        self.assertTrue(device.commands[-1].endswith(" abort"))
        self.assertFalse(
            any(command.endswith(" commit") for command in device.commands)
        )

    async def test_cancelled_restore_aborts_the_session(self) -> None:
        device = _FakeEosDevice(_HELPER_BASELINE)
        shared_data: dict[object, object] = {
            _HELPER_SNAPSHOT_KEY: _helper_snapshot_record()
        }
        original = device.execute

        async def execute(command: str, *, configure: bool = False) -> str:
            output = await original(command, configure=configure)
            if command.endswith("\nend"):
                raise asyncio.CancelledError()
            return output

        device.execute = execute  # type: ignore[method-assign]

        with self.assertRaises(asyncio.CancelledError):
            await self._run(device, shared_data, _interface_restore_params())

        self.assertEqual({}, device.sessions)
        self.assertTrue(device.commands[-1].endswith(" abort"))

    async def test_restore_rejects_readback_drift(self) -> None:
        device = _FakeEosDevice(_HELPER_BASELINE)
        shared_data: dict[object, object] = {
            _HELPER_SNAPSHOT_KEY: _helper_snapshot_record()
        }
        original = device._commit

        def drop_last_line(session: str) -> None:
            original(session)
            device.sections[_MEMBER] = device.sections[_MEMBER][:-1]

        device._commit = drop_last_line  # type: ignore[method-assign]

        with self.assertRaisesRegex(RuntimeError, "interface restore mismatch"):
            await self._run(device, shared_data, _interface_restore_params())


_RESTORE_STAGES = (
    "_quiesce_daemons_for_restore",
    "_restore_file",
    "_restore_component_startup",
    "_configure_replace",
    "_restore_firewall_chain",
    "_restore_directory",
    "_reconcile_daemon_states",
)


class EosRoutingComponentCancellationTest(TestCase):
    """A cancelled DUT restore finishes, bounded, before cancellation leaves."""

    @staticmethod
    def _shared_data() -> dict[object, object]:
        return {
            "__eos_compiler_lifecycle__:routing_component_snapshot:"
            "component:dut0/routing_control_plane": {
                "backup_file": "flash:taac_backup",
                "startup_exists": False,
                "startup_content": "",
                "daemon_states": [{"name": "Bgpcpp", "running": True}],
                "directories": [{"path": "/mnt/fb/certs", "exists": False}],
                "firewall_chains": [
                    {"family": "ipv4", "chain": "EOS_BGP", "exists": False, "rules": []}
                ],
            },
            "__eos_compiler_lifecycle__:routing_config_snapshot:routing_config:dut0": {
                "exists": False,
                "content_base64": "",
            },
        }

    @staticmethod
    def _params() -> dict[str, object]:
        params = _routing_component_params("routing_component_restore")
        params["force_restart_daemons"] = ["Bgpcpp"]
        params["file_restores"] = [
            {
                "operation_id": "routing_config:dut0",
                "destination": "/mnt/flash/bgpcpp_config",
            }
        ]
        return params

    async def _restore(
        self,
        stage_effects: dict[str, list[BaseException | None]],
        *,
        overrides: dict[str, t.Callable[..., t.Awaitable[None]]] | None = None,
        recovery_seconds: float = 5,
    ) -> tuple[list[str], AsyncMock, BaseException | None]:
        events: list[str] = []

        def stage(name: str) -> AsyncMock:
            effects = list(stage_effects.get(name, ()))

            async def run(*args: object, **kwargs: object) -> None:
                events.append(name)
                effect = effects.pop(0) if effects else None
                if isinstance(effect, BaseException):
                    raise effect

            return AsyncMock(side_effect=run)

        delete_backup = AsyncMock()
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data=self._shared_data(),
        )
        raised: BaseException | None = None
        with contextlib.ExitStack() as stack:
            stack.enter_context(
                patch(f"{_MODULE}.async_get_device_driver", AsyncMock())
            )
            stack.enter_context(
                patch(f"{_MODULE}.arista_utils.delete_backup_config", delete_backup)
            )
            stack.enter_context(
                patch.object(
                    lifecycle_module,
                    "_CANCELLED_RESTORE_RECOVERY_SECONDS",
                    recovery_seconds,
                )
            )
            for name in _RESTORE_STAGES:
                replacement = (overrides or {}).get(name) or stage(name)
                stack.enter_context(patch(f"{_MODULE}.{name}", replacement))
            try:
                await task.run(self._params())
            except (asyncio.CancelledError, Exception) as error:
                raised = error
        return events, delete_backup, raised

    async def test_cancellation_at_each_stage_reruns_the_whole_restore(self) -> None:
        for index, stage in enumerate(_RESTORE_STAGES):
            with self.subTest(stage=stage):
                events, delete_backup, raised = await self._restore(
                    {stage: [asyncio.CancelledError()]}
                )
                self.assertIsInstance(raised, asyncio.CancelledError)
                self.assertEqual(
                    [*_RESTORE_STAGES[: index + 1], *_RESTORE_STAGES], events
                )
                delete_backup.assert_awaited_once()

    async def test_failed_recovery_retains_the_backup(self) -> None:
        events, delete_backup, raised = await self._restore(
            {
                "_configure_replace": [
                    asyncio.CancelledError(),
                    RuntimeError("replace failed"),
                ]
            }
        )

        self.assertIsInstance(raised, asyncio.CancelledError)
        assert raised is not None
        self.assertIn("restore recovery failed", raised.__notes__[-1])
        self.assertTrue(
            any("restore recovery wait failed" in note for note in raised.__notes__)
        )
        delete_backup.assert_not_awaited()
        # The failed rerun still brings daemons back to their snapshot state.
        self.assertEqual("_reconcile_daemon_states", events[-1])

    async def test_recovery_is_bounded_and_retains_the_backup(self) -> None:
        hang = asyncio.Event()
        calls = 0

        async def quiesce(*args: object, **kwargs: object) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise asyncio.CancelledError()
            await hang.wait()

        _, delete_backup, raised = await self._restore(
            {},
            overrides={"_quiesce_daemons_for_restore": quiesce},
            recovery_seconds=0.05,
        )

        self.assertIsInstance(raised, asyncio.CancelledError)
        assert raised is not None
        self.assertIn("did not finish", raised.__notes__[-1])
        delete_backup.assert_not_awaited()

    async def test_repeated_cancellation_waits_for_recovery(self) -> None:
        started = asyncio.Event()
        release = asyncio.Event()
        calls = 0

        async def startup(*args: object, **kwargs: object) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise asyncio.CancelledError()
            started.set()
            await release.wait()

        restore = asyncio.create_task(
            self._restore({}, overrides={"_restore_component_startup": startup})
        )
        await started.wait()
        restore.cancel()
        await asyncio.sleep(0)
        self.assertFalse(restore.done())
        release.set()
        events, delete_backup, raised = await restore

        self.assertIsInstance(raised, asyncio.CancelledError)
        self.assertEqual("_reconcile_daemon_states", events[-1])
        delete_backup.assert_awaited_once()


class EosVerifiedConfigureReplaceTest(TestCase):
    def test_verify_script_compares_statements_with_the_backup(self) -> None:
        running = (
            "> show running-config\n"
            "! Command: show running-config\n! device: dut\nhostname dut\n!\nend\n"
        )
        for backup, expected in (
            ("! saved 2026\nhostname dut\n!\nend\n", "verified"),
            ("hostname other\n!\nend\n", "differs"),
            ("hostname dut\n", "incomplete"),
        ):
            with self.subTest(backup=backup), tempfile.TemporaryDirectory() as root:
                path = os.path.join(root, "taac_backup")
                with open(path, "w") as saved:
                    saved.write(backup)
                script = _running_config_verify_script(path)
                completed = subprocess.CompletedProcess(
                    [], 0, stdout=running.encode(), stderr=b""
                )
                with patch("subprocess.run", return_value=completed):
                    if expected == "verified":
                        self.assertEqual(
                            "taac-running-config-verified\n", _run_script(script)
                        )
                    else:
                        with self.assertRaisesRegex(RuntimeError, expected):
                            _run_script(script)

    async def test_replace_requires_cli_success_and_equivalence(self) -> None:
        for replace_output, verify_output, error in (
            ("", "taac-running-config-verified", None),
            ("% Invalid input", "taac-running-config-verified", "configure replace"),
            ("", "Traceback (most recent call last):", "not verified"),
        ):
            with self.subTest(replace_output=replace_output, verify=verify_output):
                commands: list[str] = []

                async def execute(
                    command: str,
                    *,
                    configure: bool = False,
                    replace_output: str = replace_output,
                    verify_output: str = verify_output,
                    commands: list[str] = commands,
                ) -> str:
                    commands.append(command)
                    return (
                        verify_output
                        if _on_device_script(command) is not None
                        else replace_output
                    )

                driver = MagicMock()
                driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
                    side_effect=execute
                )
                if error is None:
                    await lifecycle_module._configure_replace(
                        driver, "flash:taac_backup_1"
                    )
                else:
                    with self.assertRaisesRegex(RuntimeError, error):
                        await lifecycle_module._configure_replace(
                            driver, "flash:taac_backup_1"
                        )
                self.assertEqual(
                    "enable\nconfigure replace flash:taac_backup_1", commands[0]
                )
                self.assertEqual(
                    1 if error == "configure replace" else 2, len(commands)
                )
                if len(commands) == 2:
                    script = _on_device_script(commands[1])
                    assert script is not None
                    self.assertIn("/mnt/flash/taac_backup_1", script)

    async def test_replace_rejects_unsupported_backup_names(self) -> None:
        driver = MagicMock()
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock()
        for backup in ("taac_backup", "flash:", "flash:../x", "flash:a b"):
            with self.subTest(backup=backup):
                with self.assertRaisesRegex(RuntimeError, "unsupported"):
                    await lifecycle_module._configure_replace(driver, backup)
        driver.async_execute_show_or_configure_cmd_on_shell.assert_not_awaited()


_COMPONENT_KEY = "__eos_compiler_lifecycle__:routing_component_snapshot:ns:component"
_FILE_KEY = "__eos_compiler_lifecycle__:routing_config_snapshot:ns:file"


class EosStateGuardArmTest(TestCase):
    @staticmethod
    def _arm_params(*snapshots: dict[str, object]) -> dict[str, object]:
        return {
            "action": "state_guard_arm",
            "hostname": "nrqeb008.ash6",
            "operation_id": "ns:armed",
            "snapshots": list(snapshots),
        }

    @staticmethod
    def _snapshots() -> tuple[dict[str, object], ...]:
        return (
            {"kind": "routing_component", "operation_id": "ns:component"},
            {
                "kind": "routing_config",
                "operation_id": "ns:file",
                "destination": "/mnt/flash/openr_config",
            },
            {"kind": "interface_config", "operation_id": _HELPER_LINK_OPERATION},
        )

    @staticmethod
    def _shared_data() -> dict[object, object]:
        return {
            _COMPONENT_KEY: {
                "backup_file": "flash:taac_backup",
                "startup_exists": False,
                "startup_content": "",
            },
            _FILE_KEY: {"exists": False, "content_base64": ""},
            _HELPER_SNAPSHOT_KEY: _helper_snapshot_record(),
        }

    async def test_arms_only_when_every_snapshot_is_valid(self) -> None:
        get_driver = AsyncMock()
        with patch(f"{_MODULE}.async_get_device_driver", get_driver):
            await _helper_task(self._shared_data()).run(
                self._arm_params(*self._snapshots())
            )
            for key, broken in (
                (_HELPER_SNAPSHOT_KEY, None),
                (_HELPER_SNAPSHOT_KEY, {}),
                (_HELPER_SNAPSHOT_KEY, {"interfaces": []}),
                (_FILE_KEY, {"exists": False, "content_base64": "eA=="}),
                (_FILE_KEY, {"exists": True, "content_base64": ""}),
                (_COMPONENT_KEY, {}),
            ):
                with self.subTest(key=key, broken=broken):
                    shared_data = self._shared_data()
                    if broken is None:
                        del shared_data[key]
                    else:
                        shared_data[key] = broken
                    with self.assertRaisesRegex(RuntimeError, "cannot arm"):
                        await _helper_task(shared_data).run(
                            self._arm_params(*self._snapshots())
                        )
        get_driver.assert_not_awaited()

    async def test_rejects_malformed_manifests(self) -> None:
        component, _, interface = self._snapshots()
        cases: tuple[tuple[dict[str, object], ...], ...] = (
            (),
            ({"kind": "physical", "operation_id": "ns:x"},),
            ({"kind": "routing_config", "operation_id": "ns:file"},),
            ({**component, "destination": "/tmp/x"},),
            (interface, interface),
            ({"kind": ["routing_component"], "operation_id": "ns:component"},),
        )
        for snapshots in cases:
            with self.subTest(snapshots=snapshots):
                with self.assertRaises(ValueError):
                    await _helper_task(self._shared_data()).run(
                        self._arm_params(*snapshots)
                    )


class EosCompilerLifecycleTaskTest(TestCase):
    def test_directory_state_preserves_presence_and_metadata(self) -> None:
        self.assertEqual(
            _RestorableDirectory(
                path="/mnt/fb/certs",
                exists=True,
                metadata=("750", 42, 43),
            ),
            _parse_directory_state(
                "switch#\ntaac-directory-state:present:750:42:43\nswitch#",
                "/mnt/fb/certs",
            ),
        )
        self.assertEqual(
            _RestorableDirectory(
                path="/mnt/fb/certs",
                exists=False,
                metadata=None,
            ),
            _parse_directory_state(
                "taac-directory-state:absent",
                "/mnt/fb/certs",
            ),
        )

    def test_firewall_state_requires_exact_chain_rules(self) -> None:
        self.assertEqual(
            (
                "-N EOS_BGP",
                "-A EOS_BGP -s 192.0.2.0/24 -j DROP",
                "-A EOS_BGP -j ACCEPT",
            ),
            _parse_firewall_rules(
                "\n".join(
                    (
                        "-N EOS_BGP",
                        "-A EOS_BGP -s 192.0.2.0/24 -j DROP",
                        "-A EOS_BGP -j ACCEPT",
                    )
                ),
                "EOS_BGP",
            ),
        )
        with self.assertRaisesRegex(RuntimeError, "malformed"):
            _parse_firewall_rules("-A OTHER -j ACCEPT", "EOS_BGP")

    def test_firewall_chain_rejects_leading_option_marker(self) -> None:
        with self.assertRaisesRegex(ValueError, "unsupported characters"):
            _validated_firewall_chain_name("--wait")

    async def test_firewall_snapshot_records_explicit_missing_chain(self) -> None:
        run_shell = AsyncMock(
            side_effect=CommandExecutionError(
                "iptables: No chain/target/match by that name."
            )
        )

        with patch(f"{_MODULE}._run_shell", run_shell):
            state = await _read_firewall_chain_state(MagicMock(), "ipv4", "EOS_BGP")

        self.assertEqual(
            state,
            _RestorableFirewallChain(
                family="ipv4",
                chain="EOS_BGP",
                exists=False,
                rules=(),
            ),
        )
        run_shell.assert_awaited_once()

    async def test_firewall_snapshot_propagates_transient_query_error(self) -> None:
        run_shell = AsyncMock(
            side_effect=CommandExecutionError(
                "Another app is currently holding the xtables lock"
            )
        )

        with (
            patch(f"{_MODULE}._run_shell", run_shell),
            self.assertRaisesRegex(CommandExecutionError, "xtables lock"),
        ):
            await _read_firewall_chain_state(MagicMock(), "ipv4", "EOS_BGP")

        run_shell.assert_awaited_once()

    def test_firewall_restore_script_replays_and_verifies_saved_rules(self) -> None:
        script = _firewall_restore_script(
            _RestorableFirewallChain(
                family="ipv6",
                chain="EOS_BGP",
                exists=True,
                rules=("-N EOS_BGP", "-A EOS_BGP -j DROP"),
            )
        )

        self.assertIn("binary = '/sbin/ip6tables'", script)
        self.assertIn("run([binary, '-F', chain])", script)
        self.assertIn("run([binary, *tokens])", script)
        self.assertIn("line.strip()", script)
        self.assertIn(
            "for line in run([binary, '-S', chain]).stdout.splitlines()",
            script,
        )
        self.assertIn("firewall restore mismatch", script)
        self.assertIn("snapshot owns only the chain's rules", script)

    def test_absent_firewall_restore_removes_inbound_references(self) -> None:
        script = _firewall_restore_script(
            _RestorableFirewallChain(
                family="ipv4",
                chain="EOS_BGP",
                exists=False,
                rules=(),
            )
        )

        self.assertIn("{'-j', '--jump', '-g', '--goto'}", script)
        self.assertIn("run([binary, '-D', *tokens[1:]])", script)
        self.assertIn("belongs to the test state being rolled back", script)
        self.assertLess(script.index("'-D'"), script.index("'-X'"))

    def test_absent_directory_restore_unlinks_symlinks(self) -> None:
        script = _directory_restore_script(
            _RestorableDirectory(
                path="/mnt/fb/certs",
                exists=False,
                metadata=None,
            )
        )

        self.assertIn("if path.is_symlink():", script)
        self.assertIn("path.unlink()", script)
        self.assertIn("Fail closed on unexpected contents", script)
        self.assertLess(script.index("path.unlink()"), script.index("path.rmdir()"))

    def test_startup_option_rejects_space_separated_value(self) -> None:
        self.assertFalse(
            _has_exact_startup_option(
                "--bgp_resolve_nexthops_from_interface_state true",
                "bgp_resolve_nexthops_from_interface_state",
                "true",
            )
        )

    def test_startup_option_rejects_bare_flag_followed_by_flag(self) -> None:
        self.assertFalse(
            _has_exact_startup_option(
                "--bgp_resolve_nexthops_from_interface_state --verbose",
                "bgp_resolve_nexthops_from_interface_state",
                "--verbose",
            )
        )

    async def test_physical_apply_captures_once_and_verifies_exact_readback(
        self,
    ) -> None:
        driver = MagicMock()
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=("", _readback("Ethernet1"), "", _readback("Ethernet1"))
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        params = _physical_params(
            "physical_interface:dut0/reuse_group/ebgp", "Ethernet1"
        )

        with (
            patch(f"{_MODULE}.async_get_device_driver", AsyncMock(return_value=driver)),
            patch(
                f"{_MODULE}.arista_utils.save_running_config",
                AsyncMock(return_value="flash:taac-original"),
            ) as save_running_config,
        ):
            await task.run(params)
            await task.run(params)

        save_running_config.assert_awaited_once_with(
            driver,
            backup_name=None,
            logger_instance=task.logger,
        )
        configure_call = (
            driver.async_execute_show_or_configure_cmd_on_shell.await_args_list[0]
        )
        command = configure_call.args[0]
        self.assertIn("default interface Ethernet1", command)
        self.assertIn("speed 100g-2", command)
        self.assertIn("ip address 192.0.2.1/31", command)
        self.assertIn("ipv6 address 2001:db8::1/127", command)
        self.assertTrue(configure_call.kwargs["configure"])

    async def test_physical_apply_rejects_readback_drift(self) -> None:
        driver = MagicMock()
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=("", "interface Ethernet1\n   speed 400g-8")
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )

        with (
            patch(f"{_MODULE}.async_get_device_driver", AsyncMock(return_value=driver)),
            patch(
                f"{_MODULE}.arista_utils.save_running_config",
                AsyncMock(return_value="flash:taac-original"),
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, "exact readback"):
                await task.run(
                    _physical_params(
                        "physical_interface:dut0/reuse_group/ebgp",
                        "Ethernet1",
                    )
                )

    async def test_physical_restore_unwinds_snapshots_in_declared_order(self) -> None:
        driver = MagicMock()

        async def execute(command: str, *, configure: bool = False) -> str:
            if configure:
                return ""
            interface = "Ethernet2" if "Ethernet2" in command else "Ethernet1"
            return _readback(interface)

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=execute
        )
        shared_data: dict[object, object] = {}
        logger = MagicMock()
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=logger,
            shared_data=shared_data,
        )
        first_id = "physical_interface:dut0/reuse_group/first"
        second_id = "physical_interface:dut0/reuse_group/second"
        restore = AsyncMock()
        delete = AsyncMock()

        with (
            patch(f"{_MODULE}.async_get_device_driver", AsyncMock(return_value=driver)),
            patch(
                f"{_MODULE}.arista_utils.save_running_config",
                AsyncMock(side_effect=("flash:first", "flash:second")),
            ),
            patch(
                f"{_MODULE}.arista_utils.restore_running_config",
                restore,
            ),
            patch(
                f"{_MODULE}.arista_utils.delete_backup_config",
                delete,
            ),
        ):
            await task.run(_physical_params(first_id, "Ethernet1"))
            await task.run(_physical_params(second_id, "Ethernet2"))
            await task.run(
                {
                    "action": "physical_restore",
                    "hostname": "dut.example.com",
                    "operations": [
                        {"operation_id": second_id, "interface": "Ethernet2"},
                        {"operation_id": first_id, "interface": "Ethernet1"},
                    ],
                }
            )

        self.assertEqual(
            [
                call(driver, "flash:second", logger_instance=task.logger),
                call(driver, "flash:first", logger_instance=task.logger),
            ],
            restore.await_args_list,
        )
        self.assertEqual(2, delete.await_count)

    async def test_routing_config_restores_prior_absence(self) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(side_effect=FileNotFoundError)
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(return_value="")
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            await task.run(_routing_config_params("routing_config_snapshot"))
            await task.run(_routing_config_params("routing_config_restore"))

        remove_call = driver.async_execute_show_or_configure_cmd_on_shell.await_args
        assert remove_call is not None
        self.assertEqual(
            "bash sudo rm -f '/mnt/flash/bgpcpp_config' && sudo test ! -e "
            "'/mnt/flash/bgpcpp_config' && sudo test ! -L "
            "'/mnt/flash/bgpcpp_config'",
            remove_call.args[0],
        )

    async def test_snapshot_rejects_a_leftover_setup_artifact(self) -> None:
        """R335 nrqeb009: an OOM-killed run left the peer file behind."""
        driver = MagicMock()
        driver.async_read_file = AsyncMock(return_value="[]")
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock()
        shared_data: dict[object, object] = {}
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data=shared_data,
        )
        params = _file_snapshot_params(
            "ns:peer_input_json", "/tmp/experiment_peers.json"
        )
        params["require_absent"] = True

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "found /tmp/experiment_peers.json on dut.example.com before setup",
            ):
                await task.run(params)

        self.assertEqual({}, shared_data)
        driver.async_execute_show_or_configure_cmd_on_shell.assert_not_awaited()

    async def test_snapshot_records_an_absent_setup_artifact(self) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(side_effect=FileNotFoundError)
        shared_data: dict[object, object] = {}
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data=shared_data,
        )
        params = _file_snapshot_params(
            "ns:peer_input_json", "/tmp/experiment_peers.json"
        )
        params["require_absent"] = True

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            await task.run(params)

        self.assertEqual(
            {
                "__eos_compiler_lifecycle__:routing_config_snapshot:ns:peer_input_json": {
                    "exists": False,
                    "content_base64": "",
                }
            },
            shared_data,
        )

    async def test_symlink_snapshot_rejects_a_leftover_setup_artifact(self) -> None:
        for kind_line in (
            "taac-file-kind:symlink:"
            + base64.b64encode(_OPENR_CONFIG_TARGET).decode("ascii")
            + ":0:0",
            "taac-file-kind:file",
        ):
            with self.subTest(kind_line=kind_line):
                driver = MagicMock()
                driver.async_read_file = AsyncMock()
                driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
                    return_value=f"switch#\n{kind_line}\nswitch#"
                )
                shared_data: dict[object, object] = {}
                task = EosCompilerLifecycleTask(
                    hostname="dut.example.com",
                    logger=MagicMock(),
                    shared_data=shared_data,
                )
                params = _symlink_snapshot_params()
                params["require_absent"] = True

                with patch(
                    f"{_MODULE}.async_get_device_driver",
                    AsyncMock(return_value=driver),
                ):
                    with self.assertRaisesRegex(
                        RuntimeError, "earlier run did not finish teardown"
                    ):
                        await task.run(params)

                self.assertEqual({}, shared_data)
                driver.async_read_file.assert_not_awaited()

    async def test_symlink_snapshot_records_an_absent_setup_artifact(self) -> None:
        driver = MagicMock()
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            return_value="switch#\ntaac-file-kind:absent\nswitch#"
        )
        shared_data: dict[object, object] = {}
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data=shared_data,
        )
        params = _symlink_snapshot_params()
        params["require_absent"] = True

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            await task.run(params)

        self.assertEqual(
            {_SYMLINK_SNAPSHOT_KEY: {"exists": False, "content_base64": ""}},
            shared_data,
        )

    async def test_invalid_require_absent_flag_is_rejected(self) -> None:
        params = _routing_config_params("routing_config_snapshot")
        params["require_absent"] = "yes"
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        get_driver = AsyncMock()

        with patch(f"{_MODULE}.async_get_device_driver", get_driver):
            with self.assertRaisesRegex(ValueError, "require_absent must be a bool"):
                await task.run(params)

        get_driver.assert_not_awaited()

    async def test_snapshot_removes_a_leftover_persistent_artifact(self) -> None:
        """R345 nrqeb006: the Deploy EOS reload cleared everything the killed R344
        run left except /mnt/flash/openr_config, and every later run refused."""
        for kind_line in (
            "taac-file-kind:file",
            "taac-file-kind:symlink:"
            + base64.b64encode(b"/tmp/stale").decode("ascii")
            + ":0:0",
        ):
            with self.subTest(kind_line=kind_line):
                driver = MagicMock()
                driver.async_read_file = AsyncMock()
                driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
                    side_effect=[
                        f"switch#\n{kind_line}\nswitch#",
                        "switch#",
                        "switch#\ntaac-file-kind:absent\nswitch#",
                    ]
                )
                logger = MagicMock()
                shared_data: dict[object, object] = {}
                task = EosCompilerLifecycleTask(
                    hostname="dut.example.com",
                    logger=logger,
                    shared_data=shared_data,
                )
                params = _file_snapshot_params(
                    "ns:openr_config", "/mnt/flash/openr_config"
                )
                params["preserve_symlink"] = True
                params["remove_leftover"] = True

                with patch(
                    f"{_MODULE}.async_get_device_driver",
                    AsyncMock(return_value=driver),
                ):
                    await task.run(params)

                self.assertEqual(
                    {
                        "__eos_compiler_lifecycle__:routing_config_snapshot:ns:openr_config": {
                            "exists": False,
                            "content_base64": "",
                        }
                    },
                    shared_data,
                )
                commands = [
                    shell_call.args[0]
                    for shell_call in driver.async_execute_show_or_configure_cmd_on_shell.await_args_list
                ]
                self.assertEqual(
                    "bash sudo rm -f '/mnt/flash/openr_config' && sudo test ! -e "
                    "'/mnt/flash/openr_config' && sudo test ! -L "
                    "'/mnt/flash/openr_config'",
                    commands[1],
                )
                self.assertIn(
                    "Removing leftover /mnt/flash/openr_config from dut.example.com",
                    logger.warning.call_args.args[0],
                )
                driver.async_read_file.assert_not_awaited()

    async def test_snapshot_does_not_touch_an_absent_persistent_artifact(
        self,
    ) -> None:
        driver = MagicMock()
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            return_value="switch#\ntaac-file-kind:absent\nswitch#"
        )
        logger = MagicMock()
        shared_data: dict[object, object] = {}
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=logger,
            shared_data=shared_data,
        )
        params = _file_snapshot_params("ns:openr_config", "/mnt/flash/openr_config")
        params["remove_leftover"] = True

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            await task.run(params)

        self.assertEqual(
            [{"exists": False, "content_base64": ""}], list(shared_data.values())
        )
        driver.async_execute_show_or_configure_cmd_on_shell.assert_awaited_once()
        logger.warning.assert_not_called()

    async def test_snapshot_refuses_a_persistent_artifact_it_cannot_remove(
        self,
    ) -> None:
        driver = MagicMock()
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=[
                "switch#\ntaac-file-kind:file\nswitch#",
                "rm: cannot remove '/mnt/flash/openr_config': Read-only file system",
                "switch#\ntaac-file-kind:file\nswitch#",
            ]
        )
        shared_data: dict[object, object] = {}
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data=shared_data,
        )
        params = _file_snapshot_params("ns:openr_config", "/mnt/flash/openr_config")
        params["remove_leftover"] = True

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "could not remove leftover /mnt/flash/openr_config on dut.example.com",
            ):
                await task.run(params)

        self.assertEqual({}, shared_data)

    async def test_invalid_remove_leftover_flags_are_rejected(self) -> None:
        for flags, message in (
            ({"remove_leftover": "yes"}, "remove_leftover must be a bool"),
            (
                {"require_absent": True, "remove_leftover": True},
                "require_absent and remove_leftover are exclusive",
            ),
        ):
            with self.subTest(flags=flags):
                params = {**_routing_config_params("routing_config_snapshot"), **flags}
                task = EosCompilerLifecycleTask(
                    hostname="dut.example.com",
                    logger=MagicMock(),
                    shared_data={},
                )
                get_driver = AsyncMock()

                with patch(f"{_MODULE}.async_get_device_driver", get_driver):
                    with self.assertRaisesRegex(ValueError, message):
                        await task.run(params)

                get_driver.assert_not_awaited()

    async def test_routing_config_snapshot_reports_transport_failure(self) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(
            side_effect=CommandExecutionError("transport failed")
        )
        shared_data: dict[object, object] = {}
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data=shared_data,
        )

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "snapshot failed before install: unable to read ",
            ):
                await task.run(_routing_config_params("routing_config_snapshot"))

        self.assertEqual({}, shared_data)

    async def test_routing_config_restore_without_snapshot_fails_loudly(
        self,
    ) -> None:
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        get_driver = AsyncMock()

        with patch(f"{_MODULE}.async_get_device_driver", get_driver):
            with self.assertRaisesRegex(
                RuntimeError,
                "restore invoked without snapshot for routing_config:dut0",
            ):
                await task.run(_routing_config_params("routing_config_restore"))

        get_driver.assert_not_awaited()

    async def test_routing_config_install_uses_configerator_and_typed_overrides(
        self,
    ) -> None:
        source = '{"1":{"rec":{"5":{"i32":1},"36":{"i32":1000}}}}\n'
        expected = '{"1":{"rec":{"5":{"i32":1},"36":{"i32":60000}}}}\n'
        driver = MagicMock()
        driver.async_read_file = AsyncMock(side_effect=("old config", expected))

        async def execute(command: str, *, configure: bool = False) -> str:
            if "stat -c" in command:
                return "taac-file-metadata:640:42:43"
            if "sha256sum" in command:
                return f"{hashlib.sha256(expected.encode()).hexdigest()}  install.tmp"
            return ""

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=execute
        )
        logger = MagicMock()
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=logger,
            shared_data={},
        )
        client = MagicMock()
        client.__enter__.return_value.get_config_contents.return_value = source
        params = _routing_config_params("routing_config_install")
        params["json_i32_overrides"] = [
            {"path": ["1", "rec", "36", "i32"], "value": 60_000}
        ]

        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                AsyncMock(return_value=driver),
            ),
            patch(f"{_MODULE}.ConfigeratorClient", return_value=client),
        ):
            await task.run(params)

        client.__enter__.return_value.get_config_contents.assert_called_once_with(
            "configerator/raw_configs/test/bgpcpp.json"
        )
        commands = tuple(
            item.args[0]
            for item in driver.async_execute_show_or_configure_cmd_on_shell.await_args_list
        )
        encoded_expected = base64.b64encode(expected.encode()).decode("ascii")
        self.assertTrue(any(encoded_expected in command for command in commands))
        self.assertTrue(any("chown +42:+43" in command for command in commands))
        self.assertTrue(any("chmod '640'" in command for command in commands))
        self.assertTrue(any("mv -f" in command for command in commands))
        logger.info.assert_called_once()

    async def test_routing_config_install_rejects_invalid_override_before_io(
        self,
    ) -> None:
        get_driver = AsyncMock()
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        params = _routing_config_params("routing_config_install")
        params["json_i32_overrides"] = [
            {"path": ["1", "rec", "36", "i32"], "value": True}
        ]

        with patch(f"{_MODULE}.async_get_device_driver", get_driver):
            with self.assertRaisesRegex(ValueError, "signed i32"):
                await task.run(params)

        get_driver.assert_not_awaited()

    async def test_routing_config_install_rejects_missing_override_path_before_io(
        self,
    ) -> None:
        get_driver = AsyncMock()
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        client = MagicMock()
        client.__enter__.return_value.get_config_contents.return_value = (
            '{"1":{"rec":{}}}\n'
        )
        params = _routing_config_params("routing_config_install")
        params["json_i32_overrides"] = [
            {"path": ["1", "rec", "36", "i32"], "value": 60_000}
        ]

        with (
            patch(f"{_MODULE}.async_get_device_driver", get_driver),
            patch(f"{_MODULE}.ConfigeratorClient", return_value=client),
        ):
            with self.assertRaisesRegex(ValueError, "missing path component"):
                await task.run(params)

        get_driver.assert_not_awaited()

    async def test_routing_config_install_rejects_malformed_source_before_device_io(
        self,
    ) -> None:
        get_driver = AsyncMock()
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        client = MagicMock()
        client.__enter__.return_value.get_config_contents.return_value = "not-json"
        params = _routing_config_params("routing_config_install")
        params["json_i32_overrides"] = [
            {"path": ["1", "rec", "36", "i32"], "value": 60_000}
        ]

        with (
            patch(f"{_MODULE}.async_get_device_driver", get_driver),
            patch(f"{_MODULE}.ConfigeratorClient", return_value=client),
        ):
            with self.assertRaisesRegex(ValueError, "valid JSON"):
                await task.run(params)

        get_driver.assert_not_awaited()

    async def test_routing_config_verifies_source_and_restores_prior_bytes(
        self,
    ) -> None:
        prior_bytes: bytes = b"prior\xffbytes"
        driver = MagicMock()
        driver.async_read_file = AsyncMock(
            side_effect=(
                prior_bytes.decode("utf-8", errors="surrogateescape"),
                "new bytes",
            )
        )

        async def execute(command: str, *, configure: bool = False) -> str:
            if "stat -c" in command:
                return "switch#\n10:23:45\ntaac-file-metadata:640:42:43\nswitch#"
            if "sha256sum" in command:
                return (
                    "switch#\n"
                    f"{hashlib.sha256(prior_bytes).hexdigest()}  restore.tmp\n"
                    "switch#"
                )
            return ""

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=execute
        )
        shared_data: dict[object, object] = {}
        logger = MagicMock()
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=logger,
            shared_data=shared_data,
        )
        client = MagicMock()
        client.__enter__.return_value.get_config_contents.return_value = "new bytes"

        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                AsyncMock(return_value=driver),
            ),
            patch(f"{_MODULE}.ConfigeratorClient", return_value=client),
        ):
            await task.run(_routing_config_params("routing_config_snapshot"))
            await task.run(_routing_config_params("routing_config_verify"))
            await task.run(_routing_config_params("routing_config_restore"))

        commands = tuple(
            item.args[0]
            for item in driver.async_execute_show_or_configure_cmd_on_shell.await_args_list
        )
        self.assertTrue(any("base64 -d" in command for command in commands))
        self.assertTrue(any("sha256sum" in command for command in commands))
        self.assertTrue(any("chown +42:+43" in command for command in commands))
        self.assertTrue(any("chmod '640'" in command for command in commands))
        self.assertTrue(any("mv -f" in command for command in commands))
        encoded_prior_bytes = base64.b64encode(prior_bytes).decode("ascii")
        self.assertTrue(any(encoded_prior_bytes in command for command in commands))
        self.assertTrue(
            all("/mnt/flash/bgpcpp_config" in command for command in commands)
        )
        logger.info.assert_any_call(
            "Verified exact Configerator routing artifact bytes"
        )
        logger.info.assert_any_call(
            "EOS routing-config snapshot /mnt/flash/bgpcpp_config: "
            "mode=640, uid=42, gid=43"
        )

    async def test_routing_config_rejects_exact_readback_drift(self) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(return_value="unexpected")
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        client = MagicMock()
        client.__enter__.return_value.get_config_contents.return_value = "expected"

        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                AsyncMock(return_value=driver),
            ),
            patch(f"{_MODULE}.ConfigeratorClient", return_value=client),
        ):
            with self.assertRaisesRegex(RuntimeError, "exact readback"):
                await task.run(_routing_config_params("routing_config_verify"))

    async def test_routing_config_reports_missing_installed_file(self) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(side_effect=FileNotFoundError)
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        client = MagicMock()
        client.__enter__.return_value.get_config_contents.return_value = "expected"

        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                AsyncMock(return_value=driver),
            ),
            patch(f"{_MODULE}.ConfigeratorClient", return_value=client),
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "installed file missing at /mnt/flash/bgpcpp_config",
            ):
                await task.run(_routing_config_params("routing_config_verify"))

    async def test_routing_config_restore_rejects_metadata_drift(self) -> None:
        expected = ("644", 11420360, 88)
        for label, actual in (
            ("mode", ("600", 11420360, 88)),
            ("uid", ("644", 80556623, 88)),
            ("gid", ("644", 11420360, 88088)),
        ):
            with self.subTest(field=label):
                metadata_reads = iter((expected, actual))
                driver = MagicMock()
                driver.async_read_file = AsyncMock(return_value="prior bytes")

                async def execute(
                    command: str,
                    *,
                    configure: bool = False,
                    metadata_values: Iterator[tuple[str, int, int]] = metadata_reads,
                ) -> str:
                    if "stat -c" in command:
                        mode, uid, gid = next(metadata_values)
                        return f"taac-file-metadata:{mode}:{uid}:{gid}"
                    if "sha256sum" in command:
                        return hashlib.sha256(b"prior bytes").hexdigest()
                    return ""

                driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
                    side_effect=execute
                )
                logger = MagicMock()
                task = EosCompilerLifecycleTask(
                    hostname="dut.example.com", logger=logger, shared_data={}
                )
                with patch(
                    f"{_MODULE}.async_get_device_driver", AsyncMock(return_value=driver)
                ):
                    await task.run(_routing_config_params("routing_config_snapshot"))
                    with self.assertRaisesRegex(
                        RuntimeError, "restored file metadata mismatch"
                    ) as context:
                        await task.run(_routing_config_params("routing_config_restore"))

                self.assertIn(f"expected={expected}", str(context.exception))
                self.assertIn(f"actual={actual}", str(context.exception))
                logger.info.assert_any_call(
                    "EOS restored file /mnt/flash/bgpcpp_config: "
                    f"expected_metadata={expected}, actual_metadata={actual}"
                )

    async def test_routing_config_restore_rejects_malformed_checksum_output(
        self,
    ) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(return_value="prior bytes")

        async def execute(command: str, *, configure: bool = False) -> str:
            return "taac-file-metadata:640:42:43" if "stat -c" in command else ""

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=execute
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            await task.run(_routing_config_params("routing_config_snapshot"))
            with self.assertRaisesRegex(RuntimeError, "checksum output is malformed"):
                await task.run(_routing_config_params("routing_config_restore"))

        commands = tuple(
            item.args[0]
            for item in driver.async_execute_show_or_configure_cmd_on_shell.await_args_list
        )
        self.assertTrue(any("rm -f" in command for command in commands))

    async def test_routing_config_restore_logs_scratch_cleanup_failure(self) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(return_value="prior bytes")

        async def execute(command: str, *, configure: bool = False) -> str:
            if "stat -c" in command:
                return "taac-file-metadata:640:42:43"
            if "sha256sum" in command:
                return hashlib.sha256(b"prior bytes").hexdigest()
            if "rm -f" in command:
                raise RuntimeError("scratch cleanup failed")
            return ""

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=execute
        )
        logger = MagicMock()
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=logger,
            shared_data={},
        )

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            await task.run(_routing_config_params("routing_config_snapshot"))
            await task.run(_routing_config_params("routing_config_restore"))

        logger.warning.assert_called_once()

    async def test_restore_failure_preserves_cleanup_failure_note(self) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(return_value="prior bytes")

        async def execute(command: str, *, configure: bool = False) -> str:
            if "stat -c" in command:
                return "taac-file-metadata:640:42:43"
            if "base64 -d" in command:
                raise RuntimeError("primary restore failed")
            if "rm -f" in command:
                raise RuntimeError("scratch cleanup failed")
            return ""

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=execute
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            await task.run(_routing_config_params("routing_config_snapshot"))
            with self.assertRaisesRegex(
                RuntimeError, "primary restore failed"
            ) as context:
                await task.run(_routing_config_params("routing_config_restore"))

        self.assertIn(
            "restore cleanup also failed: scratch cleanup failed",
            context.exception.__notes__,
        )

    async def test_routing_config_restore_retries_checksum_mismatch(self) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(return_value="prior bytes")
        checksum_attempts = 0

        async def execute(command: str, *, configure: bool = False) -> str:
            nonlocal checksum_attempts
            if "stat -c" in command:
                return "taac-file-metadata:640:42:43"
            if "sha256sum" in command:
                checksum_attempts += 1
                if checksum_attempts == 1:
                    return "0" * 64
                return hashlib.sha256(b"prior bytes").hexdigest()
            return ""

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=execute
        )
        logger = MagicMock()
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=logger,
            shared_data={},
        )

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            await task.run(_routing_config_params("routing_config_snapshot"))
            await task.run(_routing_config_params("routing_config_restore"))

        # Two staging attempts, then one exact post-install verification.
        self.assertEqual(3, checksum_attempts)
        logger.warning.assert_called_once()

    async def test_routing_config_rejects_parent_path_components(self) -> None:
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        get_driver = AsyncMock()

        with patch(f"{_MODULE}.async_get_device_driver", get_driver):
            snapshot_params = _routing_config_params("routing_config_snapshot")
            snapshot_params["destination"] = "/mnt/flash/../../etc/passwd"
            with self.assertRaisesRegex(ValueError, "safe absolute path"):
                await task.run(snapshot_params)

            verify_params = _routing_config_params("routing_config_verify")
            verify_params["source_path"] = "configerator/raw/../secret"
            with self.assertRaisesRegex(ValueError, "safe Configerator path"):
                await task.run(verify_params)

        get_driver.assert_not_awaited()

    async def test_routing_config_cancellation_does_not_start_cleanup(self) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(return_value="prior bytes")

        async def execute(command: str, *, configure: bool = False) -> str:
            if "stat -c" in command:
                return "taac-file-metadata:640:42:43"
            raise asyncio.CancelledError

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=execute
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            await task.run(_routing_config_params("routing_config_snapshot"))
            with self.assertRaises(asyncio.CancelledError):
                await task.run(_routing_config_params("routing_config_restore"))

        commands = tuple(
            item.args[0]
            for item in driver.async_execute_show_or_configure_cmd_on_shell.await_args_list
        )
        self.assertFalse(any("rm -f" in command for command in commands))

    async def test_routing_component_restores_startup_and_running_config(self) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(return_value="original startup")

        async def execute(command: str, *, configure: bool = False) -> str:
            if "stat -c" in command:
                return "taac-file-metadata:755:0:0"
            if "sha256sum" in command:
                return hashlib.sha256(b"original startup").hexdigest()
            return ""

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=execute
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        restore = AsyncMock()
        delete = AsyncMock()

        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                AsyncMock(return_value=driver),
            ),
            patch(
                f"{_MODULE}.arista_utils.save_running_config",
                AsyncMock(return_value="flash:component-original"),
            ),
            patch(f"{_MODULE}._configure_replace", restore),
            patch(f"{_MODULE}.arista_utils.delete_backup_config", delete),
        ):
            await task.run(_routing_component_params("routing_component_snapshot"))
            await task.run(_routing_component_params("routing_component_restore"))

        commands = tuple(
            item.args[0]
            for item in driver.async_execute_show_or_configure_cmd_on_shell.await_args_list
        )
        self.assertTrue(
            any("b3JpZ2luYWwgc3RhcnR1cA==" in command for command in commands)
        )
        self.assertTrue(any("chown +0:+0" in command for command in commands))
        self.assertTrue(any("chmod '755'" in command for command in commands))
        restore.assert_awaited_once_with(
            driver,
            "flash:component-original",
            logger_instance=task.logger,
        )
        delete.assert_awaited_once_with(
            driver,
            "flash:component-original",
            logger_instance=task.logger,
        )

    async def test_routing_component_restores_directories_and_firewall(self) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(side_effect=FileNotFoundError)
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(return_value="")
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        directory = _RestorableDirectory(
            path="/mnt/fb/certs",
            exists=True,
            metadata=("750", 42, 43),
        )
        firewall = _RestorableFirewallChain(
            family="ipv4",
            chain="EOS_BGP",
            exists=True,
            rules=("-N EOS_BGP", "-A EOS_BGP -j DROP"),
        )
        snapshot_params = _routing_component_params("routing_component_snapshot")
        snapshot_params["directory_paths"] = [directory.path]
        snapshot_params["firewall_chains"] = [
            {"family": firewall.family, "chain": firewall.chain}
        ]
        snapshot_params["daemon_names"] = ["Bgpcpp"]
        restore_order: list[str] = []
        restore_directory = AsyncMock(
            side_effect=lambda *_args: restore_order.append("directory")
        )
        restore_firewall = AsyncMock(
            side_effect=lambda *_args: restore_order.append("firewall")
        )
        reconcile_daemons = AsyncMock(
            side_effect=lambda *_args: restore_order.append("daemons")
        )

        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                AsyncMock(return_value=driver),
            ),
            patch(
                f"{_MODULE}.arista_utils.save_running_config",
                AsyncMock(return_value="flash:component-original"),
            ),
            patch(
                f"{_MODULE}._configure_replace",
                AsyncMock(),
            ),
            patch(
                f"{_MODULE}.arista_utils.delete_backup_config",
                AsyncMock(),
            ),
            patch(
                f"{_MODULE}._read_directory_state",
                AsyncMock(return_value=directory),
            ),
            patch(
                f"{_MODULE}._read_firewall_chain_state",
                AsyncMock(return_value=firewall),
            ),
            patch(
                f"{_MODULE}._read_daemon_states",
                AsyncMock(return_value=(("Bgpcpp", True),)),
            ),
            patch(f"{_MODULE}._quiesce_daemons_for_restore", AsyncMock()),
            patch(f"{_MODULE}._reconcile_daemon_states", reconcile_daemons),
            patch(f"{_MODULE}._restore_directory", restore_directory),
            patch(f"{_MODULE}._restore_firewall_chain", restore_firewall),
        ):
            await task.run(snapshot_params)
            restore_firewall.side_effect = RuntimeError("firewall restore failed")
            with self.assertRaisesRegex(RuntimeError, "firewall restore failed"):
                await task.run(_routing_component_params("routing_component_restore"))

            # A dependency restore failure must not strand the captured daemon
            # state in the quiesced/down state.
            reconcile_daemons.assert_awaited_once()

            restore_order.clear()
            restore_firewall.reset_mock()
            restore_firewall.side_effect = lambda *_args: restore_order.append(
                "firewall"
            )
            restore_directory.reset_mock()
            reconcile_daemons.reset_mock()
            await task.run(_routing_component_params("routing_component_restore"))

        restore_firewall.assert_awaited_once_with(driver, firewall)
        restore_directory.assert_awaited_once_with(driver, directory)
        reconcile_daemons.assert_awaited_once()
        self.assertEqual(["firewall", "directory", "daemons"], restore_order)

    async def test_routing_component_snapshot_cleans_backup_on_failure(self) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(return_value="original startup")
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            return_value="malformed metadata"
        )
        shared_data: dict[object, object] = {}
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data=shared_data,
        )
        delete = AsyncMock()

        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                AsyncMock(return_value=driver),
            ),
            patch(
                f"{_MODULE}.arista_utils.save_running_config",
                AsyncMock(return_value="flash:component-original"),
            ),
            patch(f"{_MODULE}.arista_utils.delete_backup_config", delete),
        ):
            with self.assertRaisesRegex(RuntimeError, "metadata readback"):
                await task.run(_routing_component_params("routing_component_snapshot"))

        delete.assert_awaited_once_with(
            driver,
            "flash:component-original",
            logger_instance=task.logger,
        )
        self.assertEqual({}, shared_data)

    async def test_snapshot_failure_preserves_error_when_backup_cleanup_fails(
        self,
    ) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(return_value="original startup")
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            return_value="malformed metadata"
        )
        logger = MagicMock()
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=logger,
            shared_data={},
        )

        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                AsyncMock(return_value=driver),
            ),
            patch(
                f"{_MODULE}.arista_utils.save_running_config",
                AsyncMock(return_value="flash:component-original"),
            ),
            patch(
                f"{_MODULE}.arista_utils.delete_backup_config",
                AsyncMock(side_effect=RuntimeError("backup cleanup failed")),
            ),
            self.assertRaisesRegex(RuntimeError, "metadata readback") as context,
        ):
            await task.run(_routing_component_params("routing_component_snapshot"))

        self.assertIn(
            "provisional snapshot backup cleanup also failed: backup cleanup failed",
            context.exception.__notes__,
        )
        logger.warning.assert_called_once()

    async def test_routing_component_restore_retains_backup_on_failure(self) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(side_effect=FileNotFoundError)
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(return_value="")
        logger = MagicMock()
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=logger,
            shared_data={},
        )
        restore = AsyncMock(side_effect=ValueError("restore failed"))
        delete = AsyncMock()

        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                AsyncMock(return_value=driver),
            ),
            patch(
                f"{_MODULE}.arista_utils.save_running_config",
                AsyncMock(return_value="flash:component-original"),
            ),
            patch(f"{_MODULE}._configure_replace", restore),
            patch(f"{_MODULE}.arista_utils.delete_backup_config", delete),
        ):
            await task.run(_routing_component_params("routing_component_snapshot"))
            with self.assertRaisesRegex(ValueError, "restore failed"):
                await task.run(_routing_component_params("routing_component_restore"))

        delete.assert_not_awaited()
        logger.warning.assert_called_once()

    async def test_routing_component_snapshot_keeps_first_daemon_state(self) -> None:
        daemon_states: dict[str, bool] = {
            "FibGrpc": True,
            "FibAgent": False,
            "Bgpcpp": False,
            "bgpcpp": True,
            "BgpTcpdump": True,
        }
        driver = MagicMock()
        driver.async_read_file = AsyncMock(return_value="original startup")

        async def execute(command: str, *, configure: bool = False) -> str:
            if "stat -c" in command:
                return "taac-file-metadata:755:0:0"
            if command.startswith("show daemon"):
                daemon_name = next(
                    name for name in reversed(_STATE_GUARD_DAEMONS) if name in command
                )
                state = (
                    "running with PID 123"
                    if daemon_states[daemon_name]
                    else "not running"
                )
                return f"Process: {daemon_name} ({state})"
            return ""

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=execute
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        save = AsyncMock(return_value="flash:component-original")

        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                AsyncMock(return_value=driver),
            ),
            patch(f"{_MODULE}.arista_utils.save_running_config", save),
        ):
            params = _state_guard_component_params("routing_component_snapshot")
            await task.run(params)
            daemon_states["bgpcpp"] = False
            driver.async_read_file.return_value = "changed startup"
            await task.run(params)

        save.assert_awaited_once_with(
            driver,
            backup_name=(
                "taac_state_guard_"
                f"{hashlib.sha256(b'component:dut0/routing_control_plane').hexdigest()[:16]}"
            ),
            logger_instance=task.logger,
        )
        driver.async_read_file.assert_awaited_once_with("/usr/sbin/run_bgpcpp.sh")
        daemon_queries = [
            item.args[0]
            for item in driver.async_execute_show_or_configure_cmd_on_shell.await_args_list
            if item.args[0].startswith("show daemon")
        ]
        self.assertEqual(len(_STATE_GUARD_DAEMONS), len(daemon_queries))

    async def test_routing_component_restore_restores_files_then_daemons(self) -> None:
        startup_bytes = b"original startup\n"
        bgpcpp_bytes = b"config\xffbytes"
        rib_policy_bytes = b"\x00rib-policy\xfe"
        files: dict[str, bytes] = {
            "/usr/sbin/run_bgpcpp.sh": startup_bytes,
            "/mnt/flash/bgpcpp_config": bgpcpp_bytes,
            _RIB_POLICY_STATE_PATH: rib_policy_bytes,
        }
        metadata: dict[str, tuple[str, int, int]] = {
            "/usr/sbin/run_bgpcpp.sh": ("755", 0, 0),
            "/mnt/flash/bgpcpp_config": ("644", 11420360, 88),
            _RIB_POLICY_STATE_PATH: ("600", 44, 45),
        }
        staged_metadata: dict[str, tuple[str, int, int]] = {}
        expected_metadata = dict(metadata)
        daemon_states: dict[str, bool] = {
            "FibGrpc": True,
            "FibAgent": False,
            "Bgpcpp": False,
            "bgpcpp": True,
            "BgpTcpdump": True,
        }
        transitions: list[tuple[str, bool]] = []
        events: list[str] = []
        driver = MagicMock()

        async def read_file(path: str) -> str:
            return files[path].decode("utf-8", errors="surrogateescape")

        async def execute(command: str, *, configure: bool = False) -> str:
            if command.startswith("show daemon"):
                daemon_name = next(
                    name for name in reversed(_STATE_GUARD_DAEMONS) if name in command
                )
                state = (
                    "running with PID 123"
                    if daemon_states[daemon_name]
                    else "not running"
                )
                return f"Process: {daemon_name} ({state})"
            if configure and command.startswith("daemon"):
                daemon_name = next(
                    name for name in reversed(_STATE_GUARD_DAEMONS) if name in command
                )
                running = "no shutdown" in command
                daemon_states[daemon_name] = running
                transitions.append((daemon_name, running))
                events.append(f"daemon:{daemon_name}:{running}")
                return ""
            if "stat -c" in command:
                path = next(path for path in files if path in command)
                mode, owner_uid, owner_gid = metadata[path]
                return f"taac-file-metadata:{mode}:{owner_uid}:{owner_gid}"
            if "sha256sum" in command:
                path = next(path for path in files if path in command)
                return hashlib.sha256(files[path]).hexdigest()
            if "chown" in command:
                parts = shlex.split(command)
                owner, group = parts[3].split(":")
                uid = (
                    int(owner)
                    if owner.startswith("+")
                    else {"11420360": 80556623, "0": 11420360}.get(owner, int(owner))
                )
                gid = (
                    int(group)
                    if group.startswith("+")
                    else {"88": 88088}.get(group, int(group))
                )
                staged_metadata[parts[4]] = ("664", uid, gid)
            if "chmod" in command:
                parts = shlex.split(command)
                _, uid, gid = staged_metadata[parts[4]]
                staged_metadata[parts[4]] = (parts[3], uid, gid)
            if "mv -f" in command:
                parts = shlex.split(command)
                path = parts[-1]
                metadata[path] = staged_metadata.pop(parts[-2])
                events.append(f"file:{path}")
            return ""

        driver.async_read_file = AsyncMock(side_effect=read_file)
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=execute
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )

        async def restore_running_config(*args: object, **kwargs: object) -> None:
            events.append("running-config")

        delete = AsyncMock()
        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                AsyncMock(return_value=driver),
            ),
            patch(
                f"{_MODULE}.arista_utils.save_running_config",
                AsyncMock(return_value="flash:component-original"),
            ),
            patch(
                f"{_MODULE}._configure_replace",
                side_effect=restore_running_config,
            ),
            patch(f"{_MODULE}.arista_utils.delete_backup_config", delete),
        ):
            await task.run(_state_guard_component_params("routing_component_snapshot"))
            await task.run(
                _file_snapshot_params(
                    "routing_config:dut0",
                    "/mnt/flash/bgpcpp_config",
                )
            )
            await task.run(
                _file_snapshot_params(
                    "rib_policy_state:dut0",
                    _RIB_POLICY_STATE_PATH,
                )
            )
            daemon_states.update(
                {
                    "FibGrpc": False,
                    "FibAgent": True,
                    "Bgpcpp": True,
                    "bgpcpp": False,
                    "BgpTcpdump": False,
                }
            )
            await task.run(_state_guard_component_params("routing_component_restore"))

        self.assertEqual(expected_metadata, metadata)
        self.assertEqual({}, staged_metadata)
        self.assertEqual(
            [
                ("Bgpcpp", False),
                ("FibAgent", False),
                ("FibGrpc", True),
                ("bgpcpp", True),
                ("BgpTcpdump", True),
            ],
            transitions,
        )
        self.assertEqual(
            {
                "FibGrpc": True,
                "FibAgent": False,
                "Bgpcpp": False,
                "bgpcpp": True,
                "BgpTcpdump": True,
            },
            daemon_states,
        )
        self.assertLess(
            events.index("daemon:Bgpcpp:False"),
            events.index("file:/mnt/flash/bgpcpp_config"),
        )
        self.assertLess(
            events.index("file:/mnt/flash/bgpcpp_config"),
            events.index("file:/dev/shm/bgp_rp_state.txt"),
        )
        self.assertLess(
            events.index("file:/dev/shm/bgp_rp_state.txt"),
            events.index("file:/usr/sbin/run_bgpcpp.sh"),
        )
        self.assertLess(
            events.index("file:/usr/sbin/run_bgpcpp.sh"), events.index("running-config")
        )
        self.assertLess(
            events.index("running-config"), events.index("daemon:bgpcpp:True")
        )

        commands = tuple(
            item.args[0]
            for item in driver.async_execute_show_or_configure_cmd_on_shell.await_args_list
        )
        for path, content in files.items():
            self.assertTrue(
                any(
                    base64.b64encode(content).decode("ascii") in command
                    for command in commands
                )
            )
            mode, owner_uid, owner_gid = metadata[path]
            self.assertTrue(
                any(
                    f"chown +{owner_uid}:+{owner_gid}" in command and path in command
                    for command in commands
                )
            )
            self.assertTrue(
                any(
                    f"chmod '{mode}'" in command and path in command
                    for command in commands
                )
            )
        delete.assert_awaited_once_with(
            driver,
            "flash:component-original",
            logger_instance=task.logger,
        )

    async def test_routing_component_does_not_reload_originally_stopped_bgp(
        self,
    ) -> None:
        daemon_running = False
        transitions: list[bool] = []
        driver = MagicMock()
        driver.async_read_file = AsyncMock(side_effect=FileNotFoundError)

        async def execute(command: str, *, configure: bool = False) -> str:
            nonlocal daemon_running
            if command.startswith("show daemon"):
                state = "running with PID 123" if daemon_running else "not running"
                return f"Process: Bgpcpp ({state})"
            if configure and command.startswith("daemon"):
                daemon_running = "no shutdown" in command
                transitions.append(daemon_running)
            return ""

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=execute
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        snapshot_params = _routing_component_params("routing_component_snapshot")
        snapshot_params["daemon_names"] = ["Bgpcpp"]
        restore_params = _routing_component_params("routing_component_restore")
        restore_params["force_restart_daemons"] = ["Bgpcpp"]

        with (
            patch(
                f"{_MODULE}.async_get_device_driver",
                AsyncMock(return_value=driver),
            ),
            patch(
                f"{_MODULE}.arista_utils.save_running_config",
                AsyncMock(return_value="flash:component-original"),
            ),
            patch(
                f"{_MODULE}._configure_replace",
                AsyncMock(),
            ),
            patch(
                f"{_MODULE}.arista_utils.delete_backup_config",
                AsyncMock(),
            ),
        ):
            await task.run(snapshot_params)
            daemon_running = True
            await task.run(restore_params)

        self.assertEqual([False], transitions)
        self.assertFalse(daemon_running)

    async def test_routing_component_validates_all_file_snapshots_before_restore(
        self,
    ) -> None:
        driver = MagicMock()
        driver.async_read_file = AsyncMock(side_effect=FileNotFoundError)
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(return_value="")
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        get_driver = AsyncMock(return_value=driver)
        delete = AsyncMock()

        with (
            patch(f"{_MODULE}.async_get_device_driver", get_driver),
            patch(
                f"{_MODULE}.arista_utils.save_running_config",
                AsyncMock(return_value="flash:component-original"),
            ),
            patch(f"{_MODULE}.arista_utils.delete_backup_config", delete),
        ):
            await task.run(_routing_component_params("routing_component_snapshot"))
            get_driver.reset_mock()
            restore_params = _routing_component_params("routing_component_restore")
            restore_params["file_restores"] = [
                {
                    "operation_id": "missing",
                    "destination": "/mnt/flash/bgpcpp_config",
                }
            ]
            with self.assertRaisesRegex(
                RuntimeError,
                "restore invoked without snapshot for missing",
            ):
                await task.run(restore_params)

        get_driver.assert_not_awaited()
        delete.assert_not_awaited()

    async def test_routing_component_acknowledges_daemons_and_startup_option(
        self,
    ) -> None:
        driver = MagicMock()

        async def daemon_status(command: str) -> str:
            names = (
                "FibBgpGrpc",
                "FibAgentBgp",
                "FibGrpc",
                "FibAgent",
                "Openr",
                "Bgpcpp",
            )
            name = next(name for name in names if name in command)
            state = "not running" if name == "Openr" else "running with PID 123"
            return f"Process: {name} ({state})"

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=daemon_status
        )
        driver.async_read_file = AsyncMock(
            return_value="\n".join(
                (
                    "--bgp_resolve_nexthops_from_interface_state=\\",
                    "true",
                )
            )
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            await task.run(_routing_component_params("routing_component_acknowledge"))

        self.assertEqual(
            6,
            driver.async_execute_show_or_configure_cmd_on_shell.await_count,
        )
        driver.async_read_file.assert_awaited_once_with("/usr/sbin/run_bgpcpp.sh")

    async def test_routing_component_acknowledge_skips_unused_startup_file(
        self,
    ) -> None:
        driver = MagicMock()

        async def daemon_status(command: str) -> str:
            names = (
                "FibBgpGrpc",
                "FibAgentBgp",
                "FibGrpc",
                "FibAgent",
                "Openr",
                "Bgpcpp",
            )
            name = next(name for name in names if name in command)
            state = "not running" if name == "Openr" else "running with PID 123"
            return f"Process: {name} ({state})"

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=daemon_status
        )
        driver.async_read_file = AsyncMock()
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )
        params = _routing_component_params("routing_component_acknowledge")
        params["startup_options"] = []

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            await task.run(params)

        driver.async_read_file.assert_not_awaited()

    async def test_routing_component_acknowledge_reports_startup_read_failure(
        self,
    ) -> None:
        driver = MagicMock()

        async def daemon_status(command: str) -> str:
            names = (
                "FibBgpGrpc",
                "FibAgentBgp",
                "FibGrpc",
                "FibAgent",
                "Openr",
                "Bgpcpp",
            )
            name = next(name for name in names if name in command)
            state = "not running" if name == "Openr" else "running with PID 123"
            return f"Process: {name} ({state})"

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=daemon_status
        )
        driver.async_read_file = AsyncMock(
            side_effect=CommandExecutionError("transport failed")
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "failed to read EOS routing component startup file ",
            ):
                await task.run(
                    _routing_component_params("routing_component_acknowledge")
                )

    async def test_routing_component_rejects_unacknowledged_daemon(self) -> None:
        driver = MagicMock()
        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            return_value="Process: FibGrpc (not running)"
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            with self.assertRaisesRegex(RuntimeError, "acknowledgement mismatch"):
                await task.run(
                    _routing_component_params("routing_component_acknowledge")
                )

    async def test_routing_component_rejects_inexact_startup_option(self) -> None:
        driver = MagicMock()

        async def daemon_status(command: str) -> str:
            names = (
                "FibBgpGrpc",
                "FibAgentBgp",
                "FibGrpc",
                "FibAgent",
                "Openr",
                "Bgpcpp",
            )
            name = next(name for name in names if name in command)
            state = "not running" if name == "Openr" else "running with PID 123"
            return f"Process: {name} ({state})"

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=daemon_status
        )
        driver.async_read_file = AsyncMock(
            return_value=(
                "# --bgp_resolve_nexthops_from_interface_state=true\n"
                "--bgp_resolve_nexthops_from_interface_state=true0"
            )
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            with self.assertRaisesRegex(RuntimeError, "was not acknowledged"):
                await task.run(
                    _routing_component_params("routing_component_acknowledge")
                )

    async def test_routing_component_rejects_duplicate_startup_option(self) -> None:
        driver = MagicMock()

        async def daemon_status(command: str) -> str:
            names = (
                "FibBgpGrpc",
                "FibAgentBgp",
                "FibGrpc",
                "FibAgent",
                "Openr",
                "Bgpcpp",
            )
            name = next(name for name in names if name in command)
            state = "not running" if name == "Openr" else "running with PID 123"
            return f"Process: {name} ({state})"

        driver.async_execute_show_or_configure_cmd_on_shell = AsyncMock(
            side_effect=daemon_status
        )
        driver.async_read_file = AsyncMock(
            return_value=(
                "--bgp_resolve_nexthops_from_interface_state=false "
                "--bgp_resolve_nexthops_from_interface_state=true"
            )
        )
        task = EosCompilerLifecycleTask(
            hostname="dut.example.com",
            logger=MagicMock(),
            shared_data={},
        )

        with patch(
            f"{_MODULE}.async_get_device_driver",
            AsyncMock(return_value=driver),
        ):
            with self.assertRaisesRegex(RuntimeError, "was not acknowledged"):
                await task.run(
                    _routing_component_params("routing_component_acknowledge")
                )


_PROTECTED_OPENR_INTERFACES: list[str] = [
    "Ethernet3/1/1",
    "Ethernet3/2/1",
    "Port-Channel100306",
    "Port-Channel100307",
]


def _scoped_readback(command: str, running_config: str) -> str:
    script = base64.b64decode(shlex.split(command)[3])
    output = io.StringIO()
    with (
        patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess(
                [], 0, running_config.encode(), b""
            ),
        ),
        contextlib.redirect_stdout(output),
    ):
        exec(script, {})
    return output.getvalue()


def _route_scope(asn: int, interface: str = "Ethernet3/35/1") -> dict[str, object]:
    return {
        "interfaces": [interface],
        "bgp_asn": asn,
        "protected_interfaces": _PROTECTED_OPENR_INTERFACES,
    }


class ScopedEbbRestoreTest(TestCase):
    async def test_managed_daemon_exec_trailing_spaces_preserved(self) -> None:
        openr = "   exec /usr/sbin/run_openr.sh "
        bgpcpp = "   exec /usr/sbin/run_bgpcpp.sh "
        config = f"daemon Openr\n{openr}\n!\ndaemon Bgpcpp\n{bgpcpp}\n!\nend\n"
        drift = config.replace("!\ndaemon", "   shutdown\n!\ndaemon", 1)
        outputs = iter((config, drift, config.replace(openr, openr.rstrip())))
        driver = AsyncMock()

        def execute(command: str) -> str:
            if command.startswith("enable\nconfigure terminal\n"):
                return ""
            return _scoped_readback(command, next(outputs))

        cli = driver.async_execute_show_or_configure_cmd_on_shell
        cli.side_effect = execute
        snapshot = await lifecycle_module._snapshot_scoped_routing_config(
            driver, _route_scope(65007), ("Openr", "Bgpcpp")
        )
        self.assertEqual((openr,), snapshot.sections["daemon Openr"])
        self.assertEqual((bgpcpp,), snapshot.sections["daemon Bgpcpp"])
        with self.assertRaisesRegex(RuntimeError, "restore mismatch.*daemon Openr"):
            await lifecycle_module._restore_scoped_routing_config(driver, snapshot)
        self.assertEqual(
            f"enable\nconfigure terminal\nno daemon Openr\ndaemon Openr\n{openr[3:]}\nexit\nend",
            cli.await_args_list[2].args[0],
        )

    def test_daemon_whitespace_exception_is_limited_to_exec_spaces(self) -> None:
        for header, line in (
            ("daemon Openr", "   exec /usr/sbin/run_openr.sh\t"),
            ("daemon Openr", "   exec  "),
            ("daemon Openr", "   shutdown "),
            ("interface Ethernet3/35/1", "   description IXIA "),
        ):
            with self.subTest(header=header, line=line):
                with self.assertRaises(RuntimeError):
                    lifecycle_module._validate_routing_section(header, (line,))

    async def test_managed_acl_restores_by_sequence_without_replaying_comments(
        self,
    ) -> None:
        header = "ipv6 access-list aiv6-control-plane-acl"
        baseline = f"""{header}
   !! Netstate
   !! Open/R - Thrift / KVStore exchanges
   !! Open/R - Neighbor Discovery / Spark exchanges
   !! Snapshot Agent
   !! local_drainer
   !! GNMI Port
   !! Device Versioner - Thrift
   counters per-entry
   10 permit icmpv6 any any
   20 permit ipv6 any any tracked
   170 permit tcp any eq bgp any
!
interface Ethernet3/35/1
   !! IXIA annotation
   description IXIA-baseline
!
end
"""
        drift = baseline.replace("   counters per-entry\n", "").replace(
            "   10 permit icmpv6 any any\n   20 permit ipv6 any any tracked\n",
            "   10 deny icmpv6 any any\n   30 permit udp any any eq bfd hop-limit eq 255\n",
        )
        for comment_drift in (False, True):
            with self.subTest(comment_drift=comment_drift):
                current = drift
                if comment_drift:
                    current = drift.replace("!! Netstate", "!! new annotation").replace(
                        "IXIA-baseline", "IXIA-workload"
                    )
                outputs = iter((baseline, current, baseline))
                driver = AsyncMock()
                writes: list[str] = []

                def execute(
                    command: str,
                    writes: list[str] = writes,
                    outputs: Iterator[str] = outputs,
                ) -> str:
                    if command.startswith("enable\nconfigure terminal\n"):
                        writes.append(command)
                        return ""
                    return _scoped_readback(command, next(outputs))

                driver.async_execute_show_or_configure_cmd_on_shell.side_effect = (
                    execute
                )
                snapshot = await lifecycle_module._snapshot_scoped_routing_config(
                    driver, _route_scope(65007), ()
                )
                self.assertEqual(
                    tuple(baseline.splitlines()[1:12]), snapshot.sections[header]
                )
                self.assertEqual(
                    ("   !! IXIA annotation", "   description IXIA-baseline"),
                    snapshot.sections["interface Ethernet3/35/1"],
                )
                if comment_drift:
                    with self.assertRaisesRegex(RuntimeError, "comment drift"):
                        await lifecycle_module._restore_scoped_routing_config(
                            driver, snapshot
                        )
                    self.assertEqual([], writes)
                    continue
                await lifecycle_module._restore_scoped_routing_config(driver, snapshot)
                self.assertEqual(
                    [
                        f"enable\nconfigure terminal\n{header}\nno 10\nno 30\n"
                        "10 permit icmpv6 any any\n20 permit ipv6 any any tracked\n"
                        "counters per-entry\nexit\nend"
                    ],
                    writes,
                )

    async def test_scoped_snapshot_rejects_unsafe_mode_comments(self) -> None:
        for comment in ("!", "!!x\x1b", "!!x\v", "!!x\ry"):
            with self.subTest(comment=comment):
                self.assertFalse(
                    lifecycle_module._is_replayable_interface_line(comment)
                )
                driver = AsyncMock()
                config = f"ipv6 access-list aiv6-control-plane-acl\n   {comment}\nend"
                driver.async_execute_show_or_configure_cmd_on_shell.side_effect = (
                    lambda command, config=config: _scoped_readback(command, config)
                )
                with self.assertRaisesRegex(RuntimeError, "configuration|restoration"):
                    await lifecycle_module._snapshot_scoped_routing_config(
                        driver, _route_scope(65007), ()
                    )

    def test_interface_comment_is_replayed_in_original_position(self) -> None:
        target = "Ethernet3/35/1"
        lines = ("description IXIA-baseline", "!! x", "no shutdown")
        section = lifecycle_module._InterfaceSection(target, "physical", True, lines)
        self.assertEqual(
            (section,),
            lifecycle_module._validated_interface_sections(
                lifecycle_module._section_records((section,)), "test"
            ),
        )
        self.assertEqual(
            (f"default interface {target}", f"interface {target}", *lines),
            lifecycle_module._interface_restore_commands((section,)),
        )

    def test_scoped_reset_replays_daemon_and_interface_comments_in_order(self) -> None:
        for header, reset, first, last in (
            ("daemon Openr", "no", "exec /usr/sbin/run_openr.sh ", "no shutdown"),
            (
                "interface Ethernet3/35/1",
                "default",
                "description IXIA-baseline",
                "no shutdown",
            ),
        ):
            with self.subTest(header=header):
                baseline = (f"   {first}", "   !! x", f"   {last}")
                current = (*baseline[:2], "   shutdown")
                self.assertEqual(
                    (f"{reset} {header}", header, first, "!! x", last, "exit"),
                    lifecycle_module._routing_section_restore_commands(
                        header, baseline, current
                    ),
                )

    async def test_scoped_readback_never_sends_other_sections(self) -> None:
        driver = AsyncMock()
        states = (
            "interface Ethernet3/35/1\n   description IXIA-baseline\n!\n"
            "interface Ethernet3/2/1\n   description private-other-link\nend"
        )
        observed = []

        async def execute(command: str) -> str:
            output = _scoped_readback(command, states)
            observed.append(output)
            return output

        driver.async_execute_show_or_configure_cmd_on_shell.side_effect = execute
        result = await lifecycle_module._snapshot_scoped_routing_config(
            driver, _route_scope(65007), ()
        )
        self.assertEqual(
            ("   description IXIA-baseline",),
            result.sections["interface Ethernet3/35/1"],
        )
        (output,) = observed
        self.assertNotIn("private-other-link", output)
        self.assertNotIn("Ethernet3/2/1", output)
        self.assertNotIn("Port-Channel", output)

    async def test_scoped_restore_rejects_bad_readback(self) -> None:
        driver = AsyncMock()
        for output in (
            "",
            "taac-scoped-running-config:{bad json}",
            "taac-scoped-running-config:{}",
        ):
            with self.subTest(output=output):
                driver.async_execute_show_or_configure_cmd_on_shell.return_value = (
                    output
                )
                with self.assertRaisesRegex(
                    RuntimeError, "readback is (missing or ambiguous|malformed)"
                ):
                    await lifecycle_module._snapshot_scoped_routing_config(
                        driver, _route_scope(65007), ()
                    )

    async def test_unconfigured_protected_member_cannot_be_scoped(self) -> None:
        driver = AsyncMock()
        with self.assertRaisesRegex(
            ValueError, "scope overlaps modeled Open/R interfaces.*Ethernet3/2/1"
        ):
            await lifecycle_module._snapshot_scoped_routing_config(
                driver, _route_scope(65007, "Ethernet3/2/1"), ()
            )
        driver.async_execute_show_or_configure_cmd_on_shell.assert_not_called()

    async def test_owned_end_rejects_wrong_saved_or_current_channel_group(self) -> None:
        driver = AsyncMock()
        good = (
            lifecycle_module._InterfaceSection(
                "Ethernet3/2/1", "physical", True, ("channel-group 100307 mode active",)
            ),
            lifecycle_module._InterfaceSection(
                "Port-Channel100307", "port_channel", True, ()
            ),
        )
        wrong = (
            lifecycle_module._InterfaceSection(
                "Ethernet3/2/1", "physical", True, ("channel-group 100306 mode active",)
            ),
            good[1],
        )
        for saved, current in ((wrong, good), (good, wrong)):
            task = EosCompilerLifecycleTask()
            task._data["interface_config_snapshot:owned"] = {
                "interfaces": lifecycle_module._section_records(saved)
            }
            with (
                patch(f"{_MODULE}.async_get_device_driver", return_value=driver),
                patch(f"{_MODULE}._read_interface_sections", return_value=current),
                self.assertRaisesRegex(
                    RuntimeError, "conflicts with owned Port-Channel100307"
                ),
            ):
                await task.run(
                    {
                        "action": "interface_config_restore",
                        "hostname": "nrqeb007.ash6",
                        "operation_id": "owned",
                        "incremental": True,
                        "expected_channel_group": 100307,
                    }
                )
            driver.async_execute_show_or_configure_cmd_on_shell.assert_not_called()

    async def test_either_reciprocal_job_can_restore_first_after_helper_drift(
        self,
    ) -> None:
        for first in (6, 7):
            with self.subTest(first=first):
                order = (first, 13 - first)
                drivers = {n: AsyncMock() for n in order}
                snapshots = {}
                baselines = {}
                for n in order:
                    # 006 owns po100306; 007 owns po100307. At snapshot the
                    # other's helper endpoint is missing on 006, and already
                    # configured (with a different old description) on 007.
                    foreign = (
                        ""
                        if n == 6
                        else "interface Ethernet3/1/1\n   channel-group 100306 mode active\n!\n"
                        "interface Port-Channel100306\n   description old\n!\n"
                    )
                    baseline = (
                        "interface Ethernet3/35/1\n   description IXIA-baseline\n!\n"
                        f"{foreign}router bgp 6500{n}\n   router-id 192.0.2.1\nend"
                    )
                    baselines[n] = baseline
                    driver = drivers[n]
                    driver.async_execute_show_or_configure_cmd_on_shell.side_effect = (
                        lambda command, baseline=baseline: _scoped_readback(
                            command, baseline
                        )
                    )
                    snapshots[
                        n
                    ] = await lifecycle_module._snapshot_scoped_routing_config(
                        driver,
                        _route_scope(65000 + n),
                        (),
                    )
                for n in order:
                    foreign_id = 100300 + 13 - n
                    foreign_member = f"Ethernet3/{2 if n == 6 else 1}/1"
                    if n == 6:
                        final = baselines[n].replace(
                            "router bgp",
                            f"interface {foreign_member}\n   channel-group {foreign_id} mode active\n!\n"
                            f"interface Port-Channel{foreign_id}\n   description new\n!\nrouter bgp",
                        )
                    else:
                        final = baselines[n].replace(
                            "description old", "description new"
                        )
                    current = final.replace("IXIA-baseline", "IXIA-workload").replace(
                        "   router-id", "   shutdown\n   router-id"
                    )
                    own_member = f"Ethernet3/{1 if n == 6 else 2}/1"
                    own_poc = f"Port-Channel10030{n}"
                    own_sections = (
                        lifecycle_module._InterfaceSection(
                            own_member,
                            "physical",
                            True,
                            ("description original member",),
                        ),
                        lifecycle_module._InterfaceSection(
                            own_poc, "port_channel", True, ("description original PoC",)
                        ),
                    )
                    task = EosCompilerLifecycleTask(hostname=f"nrqeb{n:03}")
                    task._data[f"interface_config_snapshot:local-{n}"] = {
                        "interfaces": lifecycle_module._section_records(own_sections)
                    }
                    show = drivers[n].async_execute_show_or_configure_cmd_on_shell
                    after_first_read = final.replace(
                        "description new", "description new-during-restore"
                    )
                    outputs = iter((current, after_first_read))

                    def execute(command: str, outputs: Iterator[str] = outputs) -> str:
                        if command.startswith("enable\nconfigure terminal\n"):
                            return ""
                        return _scoped_readback(command, next(outputs))

                    show.side_effect = execute
                    own_current = (
                        lifecycle_module._InterfaceSection(
                            own_member, "physical", True, ()
                        ),
                        lifecycle_module._InterfaceSection(
                            own_poc, "port_channel", False, ()
                        ),
                    )
                    with (
                        patch(
                            f"{_MODULE}.async_get_device_driver",
                            return_value=drivers[n],
                        ),
                        patch(
                            f"{_MODULE}._read_interface_sections",
                            side_effect=(own_current, own_sections),
                        ),
                    ):
                        await task.run(
                            {
                                "action": "interface_config_restore",
                                "hostname": f"nrqeb{n:03}",
                                "operation_id": f"local-{n}",
                                "incremental": True,
                                "expected_channel_group": 100300 + n,
                            }
                        )
                    await lifecycle_module._restore_scoped_routing_config(
                        drivers[n], snapshots[n]
                    )
                    interface_commands = show.await_args_list[1].args[0]
                    self.assertIn(
                        f"{own_member}\ndescription original member", interface_commands
                    )
                    self.assertIn(
                        f"{own_poc}\ndescription original PoC", interface_commands
                    )
                    routing_commands = show.await_args_list[3].args[0]
                    self.assertIn("description IXIA-baseline", routing_commands)
                    self.assertIn(f"router bgp 6500{n}\nno shutdown", routing_commands)
                    for commands in (interface_commands, routing_commands):
                        self.assertNotIn(foreign_member, commands)
                        self.assertNotIn(f"Port-Channel{foreign_id}", commands)
                        self.assertNotIn("configure replace", commands)
                        self.assertNotIn("configure session", commands)
                        self.assertIn("configure terminal", commands)


class StandingOpenRLinkLifecycleTest(TestCase):
    @staticmethod
    def _preflight_params() -> dict[str, object]:
        return {
            "action": "verify_openr_standalone_link",
            "operation_id": "standing-openr:007",
            "hostname": "nrqeb007.ash6",
            "peer_hostname": "nrqeb006.ash6",
            "interface": "Ethernet3/2/1",
            "port_channel_id": 100307,
            "ipv4_cidr": "192.0.2.1/31",
            "ipv6_cidr": "2001:db8::1/127",
            "link_local_cidr": "fe80::1/64",
        }

    async def test_preflight_timeout_is_not_config_drift(self) -> None:
        async def slow_read(_command: str) -> None:
            await asyncio.sleep(0)

        endpoint = "nrqeb007.ash6 Port-Channel100307/Ethernet3/2/1 toward nrqeb006.ash6"
        for budget, read, expected in (
            (0, slow_read, "exceeded the 0s preflight deadline"),
            (
                60,
                TimeoutError(),
                "EOS read timed out before the 60s preflight deadline",
            ),
            (
                60,
                ConnectionError("FCR read unavailable"),
                "EOS readback failed (ConnectionError: FCR read unavailable)",
            ),
        ):
            with self.subTest(expected=expected):
                driver = AsyncMock()
                driver.async_execute_show_json_on_shell.side_effect = read
                with (
                    patch(f"{_MODULE}.async_get_device_driver", return_value=driver),
                    patch(
                        f"{_MODULE}._STANDING_OPENR_PREFLIGHT_TIMEOUT_SECONDS", budget
                    ),
                    self.assertRaises(RuntimeError) as raised,
                ):
                    await EosCompilerLifecycleTask().run(self._preflight_params())
                message = str(raised.exception)
                self.assertIn(endpoint, message)
                self.assertIn(expected, message)
                self.assertIn("reachability", message)
                self.assertNotIn("bootstrap", message)
                self.assertNotIn("repair", message)
                self.assertEqual(
                    [call.async_execute_show_json_on_shell("show hostname | json")],
                    driver.mock_calls,
                )

    async def test_preflight_is_read_only_and_fails_closed(self) -> None:
        params = self._preflight_params()
        member, channel = "Ethernet3/2/1", "Port-Channel100307"
        correct = {
            "activePorts": {member: {}},
            "inactivePorts": {},
            "inactiveLag": False,
        }
        for identity, state, line_protocol, group, reason in (
            ("nrqeb007", correct, "up", 100307, ""),
            ("nrqeb006", correct, "up", 100307, "wrong EOS hostname"),
            ("nrqeb007", None, "down", 100307, "port-channel is missing"),
            (
                "nrqeb007",
                {"activePorts": {}, "inactiveLag": True},
                "down",
                100307,
                "sole active LACP member",
            ),
            (
                "nrqeb007",
                {"activePorts": {"Ethernet3/1/1": {}}},
                "up",
                100307,
                "sole active LACP member",
            ),
            ("nrqeb007", correct, "down", 100307, "line protocol is not up"),
            ("nrqeb007", correct, "up", 100306, "channel-group 100307 mode active"),
        ):
            with self.subTest(reason=reason):
                driver = AsyncMock()
                driver.async_execute_show_json_on_shell.side_effect = [
                    {"hostname": identity},
                    {"interfaces": {channel: {"lineProtocolStatus": line_protocol}}},
                ]
                driver.async_get_port_channel_detailed_info.return_value = {
                    "portChannels": {channel: state} if state is not None else {},
                }
                driver.async_execute_show_or_configure_cmd_on_shell.side_effect = [
                    f"interface {member}\n   channel-group {group} mode active",
                    f"interface {channel}\n   description OPENR_STANDALONE_TO_nrqeb006.ash6\n"
                    "   no switchport\n   ip address 192.0.2.1/31\n"
                    "   ipv6 address 2001:db8::1/127\n   ipv6 address fe80::1/64 link-local",
                ]
                with patch(
                    f"{_MODULE}.async_get_device_driver", return_value=driver
                ) as get_driver:
                    task = EosCompilerLifecycleTask()
                    if reason:
                        with self.assertRaisesRegex(
                            RuntimeError,
                            f"nrqeb007.ash6 {channel}/{member}.*{reason}.*will not repair",
                        ):
                            await task.run(params)
                    else:
                        await task.run(params)
                    get_driver.assert_awaited_once_with("nrqeb007.ash6")
                for (
                    args,
                    kwargs,
                ) in (
                    driver.async_execute_show_or_configure_cmd_on_shell.await_args_list
                ):
                    self.assertIn(
                        args[0],
                        (
                            f"show running-config interface {member}",
                            f"show running-config interface {channel}",
                        ),
                    )
                    self.assertEqual({}, kwargs)

    async def test_failed_standing_preflight_cannot_arm_dut_teardown(self) -> None:
        params = self._preflight_params()
        for state in (None, {"activePorts": {}, "inactiveLag": True}):
            with self.subTest(state=state):
                driver = AsyncMock()
                driver.async_execute_show_json_on_shell.return_value = {
                    "hostname": "nrqeb007"
                }
                driver.async_get_port_channel_detailed_info.return_value = {
                    "portChannels": {}
                    if state is None
                    else {"Port-Channel100307": state}
                }
                task = EosCompilerLifecycleTask()
                with patch(f"{_MODULE}.async_get_device_driver", return_value=driver):
                    with self.assertRaisesRegex(RuntimeError, "failed preflight"):
                        await task.run(params)
                    with self.assertRaisesRegex(
                        RuntimeError, "standing link preflight has not succeeded"
                    ):
                        await task.run(
                            {
                                "action": "state_guard_arm",
                                "hostname": "nrqeb007.ash6",
                                "operation_id": "arm:test",
                                "snapshots": [
                                    {
                                        "kind": "standing_openr",
                                        "operation_id": params["operation_id"],
                                    }
                                ],
                            }
                        )
                self.assertEqual(
                    [
                        call.async_execute_show_json_on_shell("show hostname | json"),
                        call.async_get_port_channel_detailed_info(),
                    ],
                    driver.mock_calls,
                )


class StandingOpenRScopedNativePhysicalTest(TestCase):
    async def test_scoped_physical_restore_preserves_other_interfaces(self) -> None:
        driver = AsyncMock()
        target = "Ethernet3/35/1"
        baseline = lifecycle_module._InterfaceSection(
            target, "physical", True, ("description IXIA baseline",)
        )
        current = lifecycle_module._InterfaceSection(
            target, "physical", True, ("description IXIA workload",)
        )
        apply = {
            **_physical_params("scoped-native", target),
            "scoped_interface_restore": True,
        }
        restore = {
            "action": "scoped_physical_restore",
            "hostname": "dut.example.com",
            "operations": [{"operation_id": "scoped-native", "interface": target}],
        }
        driver.async_execute_show_or_configure_cmd_on_shell.side_effect = [
            "",
            _readback(target),
            "",
        ]
        task = EosCompilerLifecycleTask()
        with (
            patch(f"{_MODULE}.async_get_device_driver", return_value=driver),
            patch(
                f"{_MODULE}._read_interface_sections",
                side_effect=[(baseline,), (baseline,), (current,), (baseline,)],
            ) as read,
            patch(f"{_MODULE}.arista_utils.save_running_config") as whole_snapshot,
            patch(f"{_MODULE}.arista_utils.restore_running_config") as whole_restore,
        ):
            await task.run(
                {
                    "action": "scoped_physical_snapshot",
                    "hostname": "dut.example.com",
                    "operation_id": "scoped-native",
                    "interface": target,
                }
            )
            await task.run(apply)
            await task.run(restore)
        whole_snapshot.assert_not_called()
        whole_restore.assert_not_called()
        self.assertEqual(
            [call(driver, ((target, "physical"),))] * 4, read.await_args_list
        )
        self.assertEqual(
            f"enable\nconfigure terminal\ndefault interface {target}\ninterface {target}\ndescription IXIA baseline\nend",
            driver.async_execute_show_or_configure_cmd_on_shell.await_args.args[0],
        )

    async def test_scoped_physical_restore_continues_after_readback_mismatch(
        self,
    ) -> None:
        first, second = "Ethernet3/35/1", "Ethernet3/35/2"
        baseline = {
            target: lifecycle_module._InterfaceSection(
                target, "physical", True, ("description IXIA baseline",)
            )
            for target in (first, second)
        }
        workload = {
            target: lifecycle_module._InterfaceSection(
                target, "physical", True, ("description IXIA workload",)
            )
            for target in (first, second)
        }
        for second_matches in (True, False):
            with self.subTest(second_matches=second_matches):
                await self._assert_scoped_restore_attempts_both(
                    first, second, baseline, workload, second_matches
                )

    async def _assert_scoped_restore_attempts_both(
        self,
        first: str,
        second: str,
        baseline: dict[str, lifecycle_module._InterfaceSection],
        workload: dict[str, lifecycle_module._InterfaceSection],
        second_matches: bool,
    ) -> None:
        driver = AsyncMock()
        cli = driver.async_execute_show_or_configure_cmd_on_shell
        cli.return_value = ""
        hostname = "dut.example.com"
        task = EosCompilerLifecycleTask()
        operations = [
            {"operation_id": f"scoped-native:{target}", "interface": target}
            for target in (first, second)
        ]
        second_readback = baseline[second] if second_matches else workload[second]
        with (
            patch(f"{_MODULE}.async_get_device_driver", return_value=driver),
            patch(
                f"{_MODULE}._read_interface_sections",
                side_effect=[
                    (baseline[first],),
                    (baseline[second],),
                    (workload[first],),
                    (workload[first],),
                    (workload[second],),
                    (second_readback,),
                ],
            ) as read,
        ):
            for operation in operations:
                await task.run(
                    {
                        "action": "scoped_physical_snapshot",
                        "hostname": hostname,
                        **operation,
                    }
                )
            expected_error = RuntimeError if second_matches else ExceptionGroup
            with self.assertRaises(expected_error) as raised:
                await task.run(
                    {
                        "action": "scoped_physical_restore",
                        "hostname": hostname,
                        "operations": operations,
                    }
                )
        errors = (
            raised.exception.exceptions
            if isinstance(raised.exception, ExceptionGroup)
            else (raised.exception,)
        )
        self.assertEqual(
            [
                f"Scoped physical restore mismatch for {target}"
                for target in ((first,) if second_matches else (first, second))
            ],
            [str(error) for error in errors],
        )
        self.assertEqual(
            [
                call(driver, ((target, "physical"),))
                for target in (first, second, first, first, second, second)
            ],
            read.await_args_list,
        )
        self.assertEqual(2, cli.await_count)
        self.assertIn(f"default interface {second}\n", cli.await_args_list[1].args[0])

    async def test_scoped_physical_restore_rechecks_baseline_after_cancellation(
        self,
    ) -> None:
        target = "Ethernet3/35/1"
        baseline = lifecycle_module._InterfaceSection(
            target, "physical", True, ("description IXIA baseline",)
        )
        workload = lifecycle_module._InterfaceSection(
            target, "physical", True, ("description IXIA workload",)
        )
        writes_started = asyncio.Event()
        driver = AsyncMock()

        async def write(_command: str) -> str:
            if not writes_started.is_set():
                writes_started.set()
                await asyncio.Future()
            return ""

        cli = driver.async_execute_show_or_configure_cmd_on_shell
        cli.side_effect = write
        task = EosCompilerLifecycleTask()
        with (
            patch(f"{_MODULE}.async_get_device_driver", return_value=driver) as acquire,
            patch(
                f"{_MODULE}._read_interface_sections",
                side_effect=[(baseline,), (workload,), (workload,), (baseline,)],
            ) as read,
            patch(f"{_MODULE}.arista_utils.restore_running_config") as whole_restore,
        ):
            await task.run(
                {
                    "action": "scoped_physical_snapshot",
                    "hostname": "dut.example.com",
                    "operation_id": "scoped-native",
                    "interface": target,
                }
            )
            restore = {
                "action": "scoped_physical_restore",
                "hostname": "dut.example.com",
                "operations": [{"operation_id": "scoped-native", "interface": target}],
            }
            with self.assertRaisesRegex(
                RuntimeError, "No matching scoped physical snapshot"
            ):
                await task.run({**restore, "hostname": "other-dut.example.com"})
            acquire.assert_awaited_once_with("dut.example.com")
            cli.assert_not_awaited()

            running = asyncio.create_task(task.run(restore))
            try:
                await asyncio.wait_for(writes_started.wait(), timeout=5)
                running.cancel("caller cancelled during incremental write")
                with self.assertRaisesRegex(asyncio.CancelledError, "caller cancelled"):
                    await asyncio.wait_for(running, timeout=5)
            finally:
                if not running.done():
                    running.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await running

        whole_restore.assert_not_called()
        self.assertEqual(
            [call(driver, ((target, "physical"),))] * 4, read.await_args_list
        )
        self.assertEqual(2, cli.await_count)
        self.assertEqual(cli.await_args_list[0], cli.await_args_list[1])
