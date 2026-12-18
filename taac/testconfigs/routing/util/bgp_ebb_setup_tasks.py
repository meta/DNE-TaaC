# pyre-unsafe
"""
Common setup and teardown tasks shared across EBB BGP++ conveyor test configs.

These functions generate the standard set of tasks needed for any EBB BGP++
conveyor test, parameterized by device-specific values (hostname, interfaces,
BGP ASN, speed, configerator paths, etc.).

The following tasks are included:
    Helper functions:
    - _get_pre_ixia_interface_tasks: Configure IXIA interfaces pre-IXIA
    - _get_bgpcpp_deployment_tasks: Deploy BGP++ configs, certs, daemons
    - _get_control_plane_tasks: ACLs + daemon enable
    - _get_full_scale_ip_config_tasks: Full-scale IP config (140 EBGP + 8 planes)
    - _get_legacy_openr_setup_tasks: Legacy profile-based OpenR delegation
    - _get_iptables_flush_tasks: Flush EOS_BGP iptables
"""

import base64
import ipaddress
import json
import typing as t

from taac.abstractions.eos_bgpcpp_setup_tasks import (
    create_bgpcpp_logging_setup_task,
    create_bgpcpp_peer_replacement_tasks,
    create_eos_disable_ecmp_shrinkage_setup_task,
    get_bgpcpp_startup_tasks_for_openr_mode,
    get_openr_standalone_setup_tasks,
    openr_mode_for_bgpcpp_profile,
)
from taac.abstractions.topology import (
    OpenRMode,
    OpenRStandaloneLink,
)
from taac.constants import BgpPlusPlusProfile
from taac.task_definitions import (
    create_arista_create_file_from_config_task,
    create_arista_daemon_control_task,
    create_bgp_lifecycle_convergence_task,
    create_deploy_tls_certs_task,
    create_eos_compiler_lifecycle_task,
    create_interface_ip_cleanup_task,
    create_interface_ip_configuration_task,
    create_invoke_ixia_api_task,
    create_run_commands_on_shell_task,
    create_set_bgp_setting_config_task,
    create_validate_bgpcpp_update_group_state_task,
)
from taac.testconfigs.routing.util.bgp_ebb_constants import (
    ACL_COMMANDS,
    ADD_INTERN_USER_IDS_CMD,
    BGP_MON_PEER_COUNT,
    BGPCPP_DAEMONS,
    EBB_BGPCPP_LOGGING_CONFIG,
    EBGP_PEER_COUNT_V4,
    EBGP_PEER_COUNT_V6,
    FIBAGENT_BGP_CONF_CONFIGERATOR_PATH,
    FIBAGENT_BGP_CONF_DEPLOY_CMD,
    FIBAGENT_BGP_CONF_DEVICE_PATH,
    FIBAGENT_CONF_DEPLOY_CMD,
    FIBAGENT_CONF_DEVICE_PATH,
    IBGP_PEER_SCALE_PER_PLANE,
    IXIA_BGP_MON_IC_PARENT_NETWORK,
    IXIA_EBGP_IC_PARENT_NETWORK_V4,
    IXIA_EBGP_IC_PARENT_NETWORK_V6,
    IXIA_IBGP_IC_PARENT_NETWORK_V4_DC_PLANE1,
    IXIA_IBGP_IC_PARENT_NETWORK_V4_DC_PLANE2,
    IXIA_IBGP_IC_PARENT_NETWORK_V4_DC_PLANE3,
    IXIA_IBGP_IC_PARENT_NETWORK_V4_DC_PLANE4,
    IXIA_IBGP_IC_PARENT_NETWORK_V4_MP_PLANE1,
    IXIA_IBGP_IC_PARENT_NETWORK_V4_MP_PLANE2,
    IXIA_IBGP_IC_PARENT_NETWORK_V4_MP_PLANE3,
    IXIA_IBGP_IC_PARENT_NETWORK_V4_MP_PLANE4,
    IXIA_IBGP_IC_PARENT_NETWORK_V6_DC_PLANE1,
    IXIA_IBGP_IC_PARENT_NETWORK_V6_DC_PLANE2,
    IXIA_IBGP_IC_PARENT_NETWORK_V6_DC_PLANE3,
    IXIA_IBGP_IC_PARENT_NETWORK_V6_DC_PLANE4,
    IXIA_IBGP_IC_PARENT_NETWORK_V6_MP_PLANE1,
    IXIA_IBGP_IC_PARENT_NETWORK_V6_MP_PLANE2,
    IXIA_IBGP_IC_PARENT_NETWORK_V6_MP_PLANE3,
    IXIA_IBGP_IC_PARENT_NETWORK_V6_MP_PLANE4,
    IXIA_IPV4_START_OFFSET,
    IXIA_IPV6_START_OFFSET,
    POST_ACL_RESTART_DAEMONS,
    REQUIRE_THRIFT_ACL_FILES_CMD,
    THRIFT_ACL_FILES,
    UPDATE_GROUP_CONFIG,
    VERIFY_THRIFT_ACL_USER_IDS_CMD,
)
from pyre_extensions import none_throws
from taac.test_as_a_config.types import Task

BGPCPP_CONFIG_PATH = "/mnt/flash/bgpcpp_config"
BGPCPP_STARTUP_PATH = "/usr/sbin/run_bgpcpp.sh"
# patternlint-disable-next-line no-dev-shm-usage
BGP_RP_STATE_PATH = "/dev/shm/bgp_rp_state.txt"
_STATE_GUARD_DAEMONS = (*BGPCPP_DAEMONS, "bgpcpp", "BgpTcpdump")
_STATE_GUARD_DIRECTORIES = (
    "/usr/facebook/thrift_acls",
    "/mnt/fb/agent_configs",
    "/mnt/fb/certs",
)
_STATE_GUARD_FILES = (
    ("bgpcpp_config", BGPCPP_CONFIG_PATH),
    ("bgp_rp_state", BGP_RP_STATE_PATH),
    ("auth_kill_switch", "/usr/facebook/thrift_acls/auth_kill_switch_file"),
    ("fib_agent_bgp_config", FIBAGENT_BGP_CONF_DEVICE_PATH),
    ("fib_agent_config", FIBAGENT_CONF_DEVICE_PATH),
    *((f"thrift_acl_{index}", path) for index, path in enumerate(THRIFT_ACL_FILES)),
    ("tls_fib_agent", "/mnt/fb/certs/AristaFibAgent_server.pem"),
    ("tls_bgpcpp", "/mnt/fb/certs/Bgpcpp_server.pem"),
    ("tls_openr", "/mnt/fb/certs/fb-openr_server.pem"),
    ("peer_input_base64", "/tmp/peers.b64"),
    ("peer_input_json", "/tmp/experiment_peers.json"),
)
_STATE_GUARD_FIREWALL_CHAINS = (
    {"family": "ipv4", "chain": "EOS_BGP"},
    {"family": "ipv6", "chain": "EOS_BGP"},
)


def _validate_fibagent_bgp_thrift_queue_timeout_ms(
    queue_timeout_ms: int | None,
) -> int | None:
    if queue_timeout_ms is None:
        return None
    if (
        isinstance(queue_timeout_ms, bool)
        or not isinstance(queue_timeout_ms, int)
        or not 0 < queue_timeout_ms <= 2_147_483_647
    ):
        raise ValueError(
            "FibAgentBgp Thrift queue timeout must be a positive i32 value"
        )
    return queue_timeout_ms


def create_ebb_bgpcpp_logging_setup_task(
    device_name: str,
    logging_config: str = EBB_BGPCPP_LOGGING_CONFIG,
) -> Task:
    return create_bgpcpp_logging_setup_task(
        hostname=device_name,
        logging_config=logging_config,
    )


# =============================================================================
# Helper: Add user IDs to thrift ACL files
# =============================================================================
def _get_add_intern_userid_tasks(
    device_name: str,
    require_all_files: bool = False,
) -> t.List[Task]:
    """
    Add intern userids to thrift ACL files on the device if not already present.

    Writes a Python script to /tmp on the device via base64 encoding (avoiding
    shell quoting issues with FCR), then executes it.

    For each ACL file, reads the JSON, checks every permission action's entries
    for each userid, and appends it if missing. Skips files that don't exist.

    Args:
        device_name: Device hostname
        require_all_files: Fail if any required Thrift ACL file is missing

    Returns:
        List of Task objects to add intern userids to ACL files
    """
    commands = []
    if require_all_files:
        commands.append(REQUIRE_THRIFT_ACL_FILES_CMD)
    commands.append(ADD_INTERN_USER_IDS_CMD)
    return [
        create_run_commands_on_shell_task(
            hostname=device_name,
            cmds=commands,
            set_outer_hostname=True,
            ixia_needed=True,
            validate_output=True,
        ),
    ]


def _get_verify_intern_userid_tasks(device_name: str) -> t.List[Task]:
    return [
        create_run_commands_on_shell_task(
            hostname=device_name,
            cmds=[VERIFY_THRIFT_ACL_USER_IDS_CMD],
            set_outer_hostname=True,
            ixia_needed=True,
            validate_output=True,
        )
    ]


# =============================================================================
# Helper 1: Pre-IXIA interface configuration
# =============================================================================
def _get_pre_ixia_interface_tasks(
    device_name: str,
    ixia_interfaces: t.List[t.Tuple[str, str]],
) -> t.List[Task]:
    """
    Configure IXIA interfaces so they are UP before IXIA connects.

    After device reload, interface config (speed, switchport) is lost.
    These MUST run before IXIA setup (ixia_needed=False).

    Args:
        device_name: Device hostname
        ixia_interfaces: List of (interface_name, description) tuples

    Returns:
        List of Task objects for pre-IXIA interface configuration
    """
    tasks: t.List[Task] = []
    for interface_name, description in ixia_interfaces:
        tasks.append(
            create_run_commands_on_shell_task(
                hostname=device_name,
                cmds=[
                    "configure\n"
                    f"interface {interface_name}\n"
                    f"description {description}\n"
                    "no shutdown\n"
                    "speed 100g-2\n"
                    "no switchport\n"
                    "ipv6 enable\n"
                    "end",
                ],
                set_outer_hostname=True,
                ixia_needed=False,
            )
        )

    # Sleep to allow links to come up after image update/interface config
    tasks.append(
        create_run_commands_on_shell_task(
            hostname=device_name,
            cmds=["bash sleep 30"],
            set_outer_hostname=True,
            ixia_needed=False,
        )
    )
    return tasks


# =============================================================================
# Helper 2: BGP++ config deployment
# =============================================================================
def _get_bgpcpp_deployment_tasks(
    device_name: str,
    bgp_asn: int,
    bgpcpp_configerator_path: str,
    openr_configerator_path: t.Optional[str] = None,
    fibagent_bgp_thrift_queue_timeout_ms: int | None = None,
) -> t.List[Task]:
    """
    Deploy BGP++ configuration, certificates, and supporting agent configs.

    Includes: directories, TLS certs, EOS BGP shutdown, bgpcpp_config
    deployment + client cert patch, FibAgent configs, OpenR config.

    Args:
        device_name: Device hostname
        bgp_asn: BGP AS number to shutdown
        bgpcpp_configerator_path: Configerator path for bgpcpp_config
        openr_configerator_path: Configerator path for OpenR config
        fibagent_bgp_thrift_queue_timeout_ms: Optional FibAgentBgp server-side
            Thrift queue timeout override in milliseconds.

    Returns:
        List of Task objects for BGP++ deployment
    """
    tasks: t.List[Task] = []

    # Create required directories
    tasks.append(
        create_run_commands_on_shell_task(
            hostname=device_name,
            cmds=[
                "bash mkdir -p /usr/facebook/thrift_acls",
                "bash mkdir -p /mnt/fb/agent_configs",
                "bash mkdir -p /mnt/fb/certs",
                "bash touch /usr/facebook/thrift_acls/auth_kill_switch_file",
            ],
            set_outer_hostname=True,
            ixia_needed=True,
        )
    )

    # Deploy self-signed TLS certs for FibAgent and BGP++ daemons
    tasks.append(create_deploy_tls_certs_task(hostname=device_name))

    # Shutdown EOS native BGP (must be done before enabling BGP++ daemons)
    tasks.append(
        create_run_commands_on_shell_task(
            hostname=device_name,
            cmds=[f"configure\nrouter bgp {bgp_asn}\nshutdown\nend"],
            set_outer_hostname=True,
            ixia_needed=True,
        )
    )

    tasks.append(create_eos_disable_ecmp_shrinkage_setup_task(device_name))

    # Deploy base bgpcpp_config from configerator
    tasks.append(
        create_arista_create_file_from_config_task(
            hostname=device_name,
            configerator_path=bgpcpp_configerator_path,
            file_path=BGPCPP_CONFIG_PATH,
            ixia_needed=True,
        )
    )

    # Patch bgpcpp_config to disable client cert verification
    # This allows the TAAC framework to query BGP++ Thrift APIs
    # without proper infrasec authorization (test environment only).
    # ``sudo`` is required because ``/mnt/flash/bgpcpp_config`` is
    # root-owned on EOS; without it the ``open(...,'w')`` raises
    # PermissionError, the python process exits non-zero, but the
    # outer ``bash`` swallows the error so the task reports success
    # while the patch silently never lands on disk.
    tasks.append(
        create_run_commands_on_shell_task(
            hostname=device_name,
            cmds=[
                'bash sudo python3 -c "'
                "import json; "
                f"f=open('{BGPCPP_CONFIG_PATH}'); c=json.load(f); f.close(); "
                "c.setdefault('thrift_server_config',{})['verify_client_type']=0; "
                f"f=open('{BGPCPP_CONFIG_PATH}','w'); "
                "json.dump(c,f,indent=2); f.close(); "
                "print('Patched verify_client_type to 0')"
                '"',
            ],
            set_outer_hostname=True,
            ixia_needed=True,
            validate_output=True,
        )
    )

    queue_timeout_ms = _validate_fibagent_bgp_thrift_queue_timeout_ms(
        fibagent_bgp_thrift_queue_timeout_ms
    )
    if queue_timeout_ms is None:
        # Preserve the established full-scale path when no characteristic
        # override is requested. The SC6 override path below intentionally
        # reads the canary-aware Configerator source at task runtime.
        tasks.append(
            create_run_commands_on_shell_task(
                hostname=device_name,
                cmds=[FIBAGENT_BGP_CONF_DEPLOY_CMD],
                set_outer_hostname=True,
                ixia_needed=True,
            )
        )
    else:
        tasks.append(
            create_eos_compiler_lifecycle_task(
                hostname=device_name,
                action="routing_config_install",
                source_path=FIBAGENT_BGP_CONF_CONFIGERATOR_PATH,
                destination=FIBAGENT_BGP_CONF_DEVICE_PATH,
                json_i32_overrides=[
                    {
                        "path": ["1", "rec", "36", "i32"],
                        "value": queue_timeout_ms,
                    }
                ],
                ixia_needed=True,
            )
        )

    # Deploy fib_agent.conf via embedded base64
    tasks.append(
        create_run_commands_on_shell_task(
            hostname=device_name,
            cmds=[FIBAGENT_CONF_DEPLOY_CMD],
            set_outer_hostname=True,
            ixia_needed=True,
        )
    )

    # Deploy OpenR config from configerator (if provided)
    if openr_configerator_path is not None:
        tasks.append(
            create_arista_create_file_from_config_task(
                hostname=device_name,
                configerator_path=openr_configerator_path,
                file_path="/mnt/flash/openr_config",
                ixia_needed=True,
            )
        )
        tasks.append(
            create_run_commands_on_shell_task(
                hostname=device_name,
                cmds=[
                    "bash sudo ln -sf /mnt/flash/openr_config /etc/openr_config",
                ],
                set_outer_hostname=True,
                ixia_needed=True,
            )
        )

    return tasks


# =============================================================================
# Helper 3: Control plane tasks (ACLs + daemon enable)
# =============================================================================
def _get_control_plane_tasks(
    device_name: str,
    profile: BgpPlusPlusProfile,
    consolidate_acl_restart: bool = True,
) -> t.List[Task]:
    """
    Apply control-plane ACLs and enable BGP++ daemons.

    Open/R is bounced (disable -> enable) only for the WITH_OPEN_R profile. For
    WITHOUT_OPEN_R no ``openr_config`` is deployed, so enabling a config-less
    Open/R daemon just produces cores without contributing to BGP++ validation;
    it is left disabled instead.

    Args:
        device_name: Device hostname
        profile: BGP++ profile -- controls whether the Open/R daemon is enabled.
        consolidate_acl_restart: When True, requires and patches all Thrift ACL
            files before stopping the daemons, then performs one
            reverse-stop/forward-start cycle and verifies that startup preserved
            the patched user IDs. Pass False only to restore the legacy two-cycle
            sequence.

    Returns:
        List of Task objects for ACLs and daemon enable
    """
    tasks: t.List[Task] = []

    # Add control plane ACLs on device
    tasks.append(
        create_run_commands_on_shell_task(
            hostname=device_name,
            cmds=[ACL_COMMANDS],
            set_outer_hostname=True,
            ixia_needed=True,
        )
    )

    enable_open_r = profile == BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R
    if consolidate_acl_restart:
        tasks.extend(
            _get_add_intern_userid_tasks(
                device_name=device_name,
                require_all_files=True,
            )
        )
        for daemon in reversed(BGPCPP_DAEMONS):
            tasks.append(
                create_arista_daemon_control_task(
                    hostname=device_name,
                    daemon_name=daemon,
                    action="disable",
                    ixia_needed=True,
                )
            )
        for daemon in BGPCPP_DAEMONS:
            if daemon == "Openr" and not enable_open_r:
                continue
            tasks.append(
                create_arista_daemon_control_task(
                    hostname=device_name,
                    daemon_name=daemon,
                    action="enable",
                    ixia_needed=True,
                )
            )
        tasks.extend(_get_verify_intern_userid_tasks(device_name))
    else:
        # Explicit rollback path for the original two-cycle sequence.
        for daemon in BGPCPP_DAEMONS:
            tasks.append(
                create_arista_daemon_control_task(
                    hostname=device_name,
                    daemon_name=daemon,
                    action="disable",
                    ixia_needed=True,
                )
            )
            if daemon == "Openr" and not enable_open_r:
                continue
            tasks.append(
                create_arista_daemon_control_task(
                    hostname=device_name,
                    daemon_name=daemon,
                    action="enable",
                    ixia_needed=True,
                )
            )

        tasks.extend(_get_add_intern_userid_tasks(device_name=device_name))
        for daemon in POST_ACL_RESTART_DAEMONS:
            tasks.append(
                create_arista_daemon_control_task(
                    hostname=device_name,
                    daemon_name=daemon,
                    action="disable",
                    ixia_needed=True,
                )
            )
            tasks.append(
                create_arista_daemon_control_task(
                    hostname=device_name,
                    daemon_name=daemon,
                    action="enable",
                    ixia_needed=True,
                )
            )

    return tasks


# =============================================================================
# Helper 4: Full-scale IP configuration
# =============================================================================
def _get_full_scale_ip_config_tasks(
    device_name: str,
    ixia_interface_mimic_ebgp: str,
    ixia_interface_mimic_ibgp: str,
    ixia_interface_mimic_bgp_mon: t.Optional[str] = None,
    include_bgp_mon: bool = True,
) -> t.List[Task]:
    """
    Configure full-scale IP addresses for all IXIA interfaces.

    Full-scale EBB logical_topology:
    - eBGP: 140 peers, dual-stack (IPv4 + IPv6)
    - iBGP: 8 planes (4 DC + 4 MP) × 63 peers each, dual-stack
    - BGP MON: 2 peers, IPv6 only (only when ``include_bgp_mon`` is True)

    Args:
        device_name: Device hostname
        ixia_interface_mimic_ebgp: eBGP IXIA interface
        ixia_interface_mimic_ibgp: iBGP IXIA interface
        ixia_interface_mimic_bgp_mon: BGP MON IXIA interface. Required when
            ``include_bgp_mon`` is True; ignored otherwise.
        include_bgp_mon: When False, skip the BGP-MON IP block entirely.
            Callers on 2-port physical inventories or UG qualification tests that do not
            exercise BGP-MON should pass False.

    Returns:
        List of Task objects for IP configuration
    """
    tasks: t.List[Task] = []

    # Configure eBGP interface IPs
    tasks.append(
        create_interface_ip_configuration_task(
            interface=ixia_interface_mimic_ebgp,
            peer_count=EBGP_PEER_COUNT_V6,
            ipv4_base_network=IXIA_EBGP_IC_PARENT_NETWORK_V4,
            ipv6_base_network=IXIA_EBGP_IC_PARENT_NETWORK_V6,
            address_families=["ipv4", "ipv6"],
            clear_existing=True,
            ipv4_start_offset=IXIA_IPV4_START_OFFSET,
            ipv6_start_offset=IXIA_IPV6_START_OFFSET,
            hostname=device_name,
            ixia_needed=True,
            save_running_config_backup=False,
        )
    )

    # Configure iBGP interface IPs (all 8 planes: 4 DC + 4 MP)
    ibgp_plane_networks = [
        (
            IXIA_IBGP_IC_PARENT_NETWORK_V4_DC_PLANE1,
            IXIA_IBGP_IC_PARENT_NETWORK_V6_DC_PLANE1,
        ),
        (
            IXIA_IBGP_IC_PARENT_NETWORK_V4_DC_PLANE2,
            IXIA_IBGP_IC_PARENT_NETWORK_V6_DC_PLANE2,
        ),
        (
            IXIA_IBGP_IC_PARENT_NETWORK_V4_DC_PLANE3,
            IXIA_IBGP_IC_PARENT_NETWORK_V6_DC_PLANE3,
        ),
        (
            IXIA_IBGP_IC_PARENT_NETWORK_V4_DC_PLANE4,
            IXIA_IBGP_IC_PARENT_NETWORK_V6_DC_PLANE4,
        ),
        (
            IXIA_IBGP_IC_PARENT_NETWORK_V4_MP_PLANE1,
            IXIA_IBGP_IC_PARENT_NETWORK_V6_MP_PLANE1,
        ),
        (
            IXIA_IBGP_IC_PARENT_NETWORK_V4_MP_PLANE2,
            IXIA_IBGP_IC_PARENT_NETWORK_V6_MP_PLANE2,
        ),
        (
            IXIA_IBGP_IC_PARENT_NETWORK_V4_MP_PLANE3,
            IXIA_IBGP_IC_PARENT_NETWORK_V6_MP_PLANE3,
        ),
        (
            IXIA_IBGP_IC_PARENT_NETWORK_V4_MP_PLANE4,
            IXIA_IBGP_IC_PARENT_NETWORK_V6_MP_PLANE4,
        ),
    ]
    for plane_idx, (ipv4_network, ipv6_network) in enumerate(ibgp_plane_networks):
        tasks.append(
            create_interface_ip_configuration_task(
                interface=ixia_interface_mimic_ibgp,
                peer_count=IBGP_PEER_SCALE_PER_PLANE,
                ipv4_base_network=ipv4_network,
                ipv6_base_network=ipv6_network,
                address_families=["ipv4", "ipv6"],
                clear_existing=plane_idx == 0,
                all_secondary=plane_idx > 0,
                ipv4_start_offset=IXIA_IPV4_START_OFFSET,
                ipv6_start_offset=IXIA_IPV6_START_OFFSET,
                hostname=device_name,
                ixia_needed=True,
                save_running_config_backup=False,
            )
        )

    # Configure BGP MON interface IPs (skipped when include_bgp_mon is False)
    if include_bgp_mon:
        assert ixia_interface_mimic_bgp_mon is not None, (
            "include_bgp_mon=True requires ixia_interface_mimic_bgp_mon"
        )
        tasks.append(
            create_interface_ip_configuration_task(
                interface=ixia_interface_mimic_bgp_mon,
                peer_count=BGP_MON_PEER_COUNT,
                ipv6_base_network=IXIA_BGP_MON_IC_PARENT_NETWORK,
                address_families=["ipv6"],
                clear_existing=True,
                ipv4_start_offset=IXIA_IPV4_START_OFFSET,
                ipv6_start_offset=IXIA_IPV6_START_OFFSET,
                hostname=device_name,
                ixia_needed=True,
                save_running_config_backup=False,
            )
        )

    return tasks


# =============================================================================
# Helper 5: OpenR setup tasks
# =============================================================================
def _get_legacy_openr_setup_tasks(
    device_name: str,
    profile: BgpPlusPlusProfile,
    openr_standalone_link: OpenRStandaloneLink | None = None,
) -> t.List[Task]:
    """Verify the standing link before injecting routes on its owner.

    Only runs with the BGP_PLUS_PLUS_WITH_OPEN_R profile. Physical inventory
    supplies both endpoints; this workload does not configure or reserve the
    helper.
    """
    if profile != BgpPlusPlusProfile.BGP_PLUS_PLUS_WITH_OPEN_R:
        return []
    if openr_standalone_link is None:
        raise ValueError("OpenR profile requires openr_standalone_link")
    if openr_standalone_link.owner.hostname != device_name:
        raise ValueError("OpenR link owner must match the setup device")
    return get_openr_standalone_setup_tasks(openr_standalone_link)


# =============================================================================
# Helper 6: iptables flush
# =============================================================================
def _get_iptables_flush_tasks(
    device_name: str,
) -> t.List[Task]:
    """
    Flush EOS_BGP iptables rules that block BGP++.

    Native EOS BGP's BGPSACL creates iptables DROP rules that block BGP++.
    Since BGP++ manages its own peers, we flush EOS_BGP and set ACCEPT.

    Args:
        device_name: Device hostname

    Returns:
        List of Task objects for iptables flush
    """
    return [
        create_run_commands_on_shell_task(
            hostname=device_name,
            cmds=[
                "bash sudo iptables -F EOS_BGP",
                "bash sudo iptables -A EOS_BGP -j ACCEPT",
                "bash sudo ip6tables -F EOS_BGP",
                "bash sudo ip6tables -A EOS_BGP -j ACCEPT",
            ],
            set_outer_hostname=True,
            ixia_needed=True,
        )
    ]


# =============================================================================
# IPv6-only peer entry generation for update packing test
# =============================================================================
def _generate_ixia_v6_peer_entries_for_bgpcpp(
    remote_as: int,
    ixia_ipv6_base: str,
    peer_count: int,
    peer_group_v6: str,
    start_offset: int = 16,
) -> t.List[t.Dict[str, t.Any]]:
    """
    Generate IPv6-only BGP++ peer entries for IXIA-facing sessions.

    These are added to /mnt/flash/bgpcpp_config so BGP++ knows about
    the IXIA peers. Only generates IPv6 peers (no IPv4).

    Args:
        remote_as: IXIA's simulated AS number
        ixia_ipv6_base: IPv6 base for IXIA peering
        peer_count: Number of IXIA peers
        peer_group_v6: Peer group for IPv6 IXIA sessions
        start_offset: Host offset of the first local address (peer = local+1,
            stepping by 2 per peer). Defaults to 16 (``::10``) to match the
            existing conveyor deployments; callers can override to align with a
            specific IXIA-side addressing scheme.

    Returns:
        List of IPv6 peer entry dicts for bgpcpp_config
    """
    peers = []
    for i in range(peer_count):
        addr_idx = i * 2
        v6_local = f"{ixia_ipv6_base}::{start_offset + addr_idx:x}"
        v6_peer = f"{ixia_ipv6_base}::{start_offset + 1 + addr_idx:x}"

        peers.append(
            {
                "remote_as_4_byte": remote_as,
                "local_addr": v6_local,
                "peer_addr": v6_peer,
                "next_hop4": "0.0.0.0",
                "next_hop6": v6_local,
                "description": f"IXIA_V6_PEER_{i + 1}",
                "peer_id": v6_peer,
                "peer_group_name": peer_group_v6,
            }
        )

    return peers


# =============================================================================
# IPv4 peer-entry generator (mirror of the IPv6 version above).
# =============================================================================
def _generate_ixia_v4_peer_entries_for_bgpcpp(
    remote_as: int,
    ixia_ipv4_base: str,
    peer_count: int,
    peer_group_v4: str,
    start_offset: int = 16,
) -> t.List[t.Dict[str, t.Any]]:
    """Generate IPv4 BGP++ peer entries for IXIA-facing sessions.

    Mirror of ``_generate_ixia_v6_peer_entries_for_bgpcpp`` for the v4 AF.
    Used together with the v6 generator to produce a combined v6+v4 peer
    list for dual-stack sweeps (e.g. bag012 performance scaling).

    ``start_offset`` is the host offset of the first local address (peer =
    local+1, stepping by 2 per peer). Defaults to 16 (``.16``) to match the
    existing conveyor deployments; callers can override to align with a
    specific IXIA-side addressing scheme.

    Host offsets beyond 255 roll over into the third octet (e.g. 128 peers
    from ``.10`` span ``X.Y.28.10`` -> ``X.Y.29.*``). This matches both the
    IXIA-side numeric IP increment and the legacy ReplaceBgpPeersTask, and
    is a no-op for the small peer counts the other callers use.
    """
    octets = ixia_ipv4_base.split(".")
    base_third_octet = int(octets[2])
    peers = []
    for i in range(peer_count):
        local_offset = start_offset + i * 2
        peer_offset = local_offset + 1
        v4_local = (
            f"{octets[0]}.{octets[1]}."
            f"{base_third_octet + local_offset // 256}.{local_offset % 256}"
        )
        v4_peer = (
            f"{octets[0]}.{octets[1]}."
            f"{base_third_octet + peer_offset // 256}.{peer_offset % 256}"
        )
        peers.append(
            {
                "remote_as_4_byte": remote_as,
                "local_addr": v4_local,
                "peer_addr": v4_peer,
                "next_hop4": v4_local,
                "next_hop6": "0::0",
                "description": f"IXIA_V4_PEER_{i + 1}",
                "peer_id": v4_peer,
                "peer_group_name": peer_group_v4,
            }
        )
    return peers


# =============================================================================
# Combined v6+v4 peer-list builder for dual-stack sweeps.
# =============================================================================
def build_sweep_peer_list(
    *,
    ebgp_remote_as: int,
    ibgp_remote_as: int,
    ebgp_v6_base: str,
    ebgp_v4_base: str,
    ibgp_v6_base: str,
    ibgp_v4_base: str,
    peergroup_ebgp_v6: str,
    peergroup_ebgp_v4: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    ebgp_peer_count: int,
    ibgp_peer_count: int,
    ebgp_peer_count_v4: t.Optional[int] = None,
    ibgp_peer_count_v4: t.Optional[int] = None,
    v4_peer_start_offset: int = 16,
) -> t.List[t.Dict[str, t.Any]]:
    """Build the full peer-list for one sweep iteration: v6+v4 EBGP + v6+v4 IBGP.

    Just concatenates outputs of the two single-AF generators. Pass the
    result to ``build_bgpcpp_peers_patch_shell_cmds`` to splice it into
    the deployed bgpcpp_config.

    ``ebgp_peer_count``/``ibgp_peer_count`` set the IPv6 peer count.
    ``ebgp_peer_count_v4``/``ibgp_peer_count_v4`` default to the IPv6 count
    (symmetric dual-stack -- the existing SC1 behavior); pass an explicit value
    to make an AF asymmetric -- e.g. 0 for a v6-only test, which omits that AF's
    peers entirely (a 0 count yields no entries from the generator).

    ``v4_peer_start_offset`` is the host offset of the first IPv4 peer's local
    address; it MUST match the device's v4 secondary-interface-IP offset
    (``IXIA_IPV4_START_OFFSET``) or those v4 sessions have no local source
    address and stay IDLE. The v6 offset is fixed at 16 (matches the v6
    interface IPs).
    """
    ebgp_v4_count = (
        ebgp_peer_count if ebgp_peer_count_v4 is None else ebgp_peer_count_v4
    )
    ibgp_v4_count = (
        ibgp_peer_count if ibgp_peer_count_v4 is None else ibgp_peer_count_v4
    )
    return (
        _generate_ixia_v6_peer_entries_for_bgpcpp(
            ebgp_remote_as, ebgp_v6_base, ebgp_peer_count, peergroup_ebgp_v6
        )
        + _generate_ixia_v4_peer_entries_for_bgpcpp(
            ebgp_remote_as,
            ebgp_v4_base,
            ebgp_v4_count,
            peergroup_ebgp_v4,
            start_offset=v4_peer_start_offset,
        )
        + _generate_ixia_v6_peer_entries_for_bgpcpp(
            ibgp_remote_as, ibgp_v6_base, ibgp_peer_count, peergroup_ibgp_v6
        )
        + _generate_ixia_v4_peer_entries_for_bgpcpp(
            ibgp_remote_as,
            ibgp_v4_base,
            ibgp_v4_count,
            peergroup_ibgp_v4,
            start_offset=v4_peer_start_offset,
        )
    )


# =============================================================================
# In-shell bgpcpp_config peers-patch command builder.
# =============================================================================
# EOS shell command-length cap forces base64 chunking of the peers JSON.
_PEERS_B64_CHUNK_SIZE: int = 20000


def build_bgpcpp_peers_patch_shell_cmds(
    peers: t.List[t.Dict[str, t.Any]],
    router_id: t.Optional[str] = None,
    config_path: str = BGPCPP_CONFIG_PATH,
) -> t.List[str]:
    """Build shell commands that splice ``peers`` + ``router_id`` into the
    deployed bgpcpp_config on the device.

    ``router_id=None`` preserves the deployed config's router_id (only the
    peers list is swapped), matching ``_generate_bgpcpp_peers_modification_tasks``
    and the legacy in-shell peer-replace behavior. Passing a real router_id
    yields a byte-identical command string, so existing configs are unchanged.

    Pure string-builder. Output is intended for ``create_run_commands_on_shell_step``.
    Mechanism: base64-encode the peers JSON, chunk-write to /tmp/peers.b64,
    decode to /tmp/peers.json, run an inline ``python3 -c`` that loads
    config, swaps in ``c['peers']`` and ``c['router_id']``, writes back.
    """
    peers_b64 = base64.b64encode(json.dumps(peers).encode()).decode()
    chunks = [
        peers_b64[i : i + _PEERS_B64_CHUNK_SIZE]
        for i in range(0, len(peers_b64), _PEERS_B64_CHUNK_SIZE)
    ]
    cmds: t.List[str] = []
    for i, chunk in enumerate(chunks):
        op = ">" if i == 0 else ">>"
        cmds.append(f"bash echo '{chunk}' {op} /tmp/peers.b64")
    cmds.append("bash base64 -d /tmp/peers.b64 > /tmp/peers.json")
    cmds.append("bash rm -f /tmp/peers.b64")
    # router_id is optional: when None we splice only the peers list and leave
    # the deployed config's router_id untouched. A real router_id reproduces the
    # original command string verbatim, keeping existing configs' golden stable.
    router_id_line = f"c['router_id']='{router_id}'; " if router_id is not None else ""
    # sudo: /mnt/flash/bgpcpp_config is root-owned on some EOS boxes (e.g.
    # bag010); the base config is deployed with privilege, so the peer merge
    # must write as root too — otherwise open('w') raises PermissionError and
    # the device silently keeps the full-scale config.
    merge = (
        'bash sudo python3 -c "import json; '
        f"f=open('{config_path}'); c=json.load(f); f.close(); "
        "p=open('/tmp/peers.json'); c['peers']=json.load(p); p.close(); "
        f"{router_id_line}"
        f"f=open('{config_path}','w'); json.dump(c,f,indent=2); f.close(); "
        "print('Updated peers:',len(c['peers']),'router_id:',c['router_id'])\""
    )
    cmds.append(merge)
    return cmds


# =============================================================================
# Per-iteration step composers (Bgp daemon cycle around peer rewrite, IXIA reset).
# =============================================================================
def build_rescale_bgpcpp_config_steps(
    *,
    device_name: str,
    peers: t.List[t.Dict[str, t.Any]],
    router_id: t.Optional[str] = None,
    config_path: str = BGPCPP_CONFIG_PATH,
) -> list:
    """Disable Bgp daemon, splice the new peer list into bgpcpp_config, re-enable Bgp.

    Returns a 3-Step list: daemon disable, shell-patch, daemon enable. Bgp
    daemon reads the new peers list on enable.
    """
    from taac.steps.step_definitions import (
        create_daemon_control_step,
        create_run_commands_on_shell_step,
    )

    return [
        create_daemon_control_step(
            device_name=device_name,
            daemon_name="Bgpcpp",
            action="disable",
            description=(
                f"Disable Bgp daemon before rewriting {config_path}"
                f" with {len(peers)} peers"
            ),
        ),
        create_run_commands_on_shell_step(
            device_name=device_name,
            cmds=build_bgpcpp_peers_patch_shell_cmds(
                peers=peers, router_id=router_id, config_path=config_path
            ),
            description=(
                f"Rewrite {config_path} with {len(peers)} peer entries"
                " (in-shell base64+python3 merge)"
            ),
        ),
        create_daemon_control_step(
            device_name=device_name,
            daemon_name="Bgpcpp",
            action="enable",
            description=f"Re-enable Bgp daemon with {len(peers)} peers configured",
        ),
    ]


# Upper bound used when stopping IXIA IBGP peers between iterations. Matches
# the long-standing lab convention.
PER_ITERATION_MAX_IBGP_SESSIONS_TO_STOP: int = 500
# Stopping hundreds of IXIA sessions completes asynchronously; a Start issued
# while it is still settling left 65 of 100 IPv6 sessions resetting every DUT
# OPEN on NRQEB008 SC1 (2026-11-06).
PER_ITERATION_IXIA_STOP_SETTLE_SECONDS: int = 30
# The DUT already has this iteration's peers configured, so a started session
# that is not up within a minute is stuck and gets restarted.
PER_ITERATION_IXIA_UP_TIMEOUT_SECONDS: int = 60
_REGEX_IBGP_V6: str = "BGP_PEER_IPV6_IBGP"
_REGEX_IBGP_V4: str = "BGP_PEER_IPV4_IBGP"


_REGEX_EBGP_PREFIX_V6: str = "PREFIX_POOL_IPV6_EBGP"
_REGEX_EBGP_PREFIX_V4: str = "PREFIX_POOL_IPV4_EBGP"


def build_ixia_ebgp_prefix_withdraw_steps() -> list:
    """Withdraw the eBGP route set BEFORE the daemon restart and peer bring-up.

    The eBGP peer is the only advertiser in this topology (the iBGP groups carry
    no route pools); it injects 50K per AF. Left enabled, the sequence is:

        Bgp restart -> eBGP re-establishes -> 100K back in the RIB
        -> N iBGP egress peers come UP -> N initial RIB dumps of 100K each

    At 200 peers that is ~20M path advertisements, and it pinned bgpd at 100%
    CPU for ~110s -- entirely inside the window the measurement step then tried
    to use. Withdrawing first means the iBGP peers establish against an EMPTY
    RIB, so bring-up is cheap and the measurement step's own advertisement is
    the first route event the daemon sees.

    This has to run here rather than in the measurement step: by the time that
    step executes the peers are already up and the dumps have already happened.
    Withdrawing there can only wait the cost out, not avoid it.
    """
    from taac.steps.step_definitions import create_run_task_step

    # A TASK, not an Ixia API: prefix enable/disable is exposed as
    # ``ixia_enable_disable_bgp_prefixes`` and runs as a RUN_TASK_STEP.
    # ``prefix_end_index=None`` means "to the end of the pool".
    return [
        create_run_task_step(
            task_name="ixia_enable_disable_bgp_prefixes",
            params_dict={
                "enable": False,
                "prefix_pool_regex": regex,
                "prefix_start_index": 0,
                "prefix_end_index": None,
            },
            description=(
                f"Withdraw {label} EBGP prefixes so IBGP peers establish "
                f"against an empty RIB"
            ),
            ixia_needed=True,
        )
        for regex, label in (
            (_REGEX_EBGP_PREFIX_V6, "IPv6"),
            (_REGEX_EBGP_PREFIX_V4, "IPv4"),
        )
    ]


def build_ixia_ibgp_subset_activation_steps(n_v6: int, n_v4: int) -> list:
    """Stop any prior IXIA IBGP sessions on both AFs, then start n_v6 + n_v4.

    Skips the start step for an AF whose count is 0.
    """
    from taac.steps.step_definitions import (
        create_ixia_api_step,
        create_longevity_step,
    )

    def _args(start: bool, regex: str, end_idx: int) -> t.Dict[str, t.Any]:
        args: t.Dict[str, t.Any] = {
            "start": start,
            "regex": regex,
            "session_start_idx": 1,
            "session_end_idx": end_idx,
            "verify_started": start,
        }
        if start:
            args["verify_up_timeout_seconds"] = PER_ITERATION_IXIA_UP_TIMEOUT_SECONDS
        return args

    steps = [
        create_ixia_api_step(
            api_name="start_bgp_peers",
            args_dict=_args(False, regex, PER_ITERATION_MAX_IBGP_SESSIONS_TO_STOP),
            description=f"Stop any {label} IBGP peers from prior iterations",
        )
        for regex, label in (
            (_REGEX_IBGP_V6, "IPv6"),
            (_REGEX_IBGP_V4, "IPv4"),
        )
    ]
    steps.append(
        create_longevity_step(
            duration=PER_ITERATION_IXIA_STOP_SETTLE_SECONDS,
            description="Let IXIA finish stopping IBGP peers before restarting them",
            start_traffic=False,
        )
    )
    for regex, label, n in (
        (_REGEX_IBGP_V6, "IPv6", n_v6),
        (_REGEX_IBGP_V4, "IPv4", n_v4),
    ):
        if n > 0:
            steps.append(
                create_ixia_api_step(
                    api_name="start_bgp_peers",
                    args_dict=_args(True, regex, n),
                    description=f"Start {n} {label} IBGP peers for this iteration",
                )
            )
    return steps


# =============================================================================
# Per-iteration setup-steps factory: device-side rescale + IXIA peer activation.
# =============================================================================
def build_per_iteration_factory_v4_capable(
    *,
    device_name: str,
    router_id: t.Optional[str],
    ebgp_remote_as: int,
    ibgp_remote_as: int,
    ebgp_v6_base: str,
    ebgp_v4_base: str,
    ibgp_v6_base: str,
    ibgp_v4_base: str,
    peergroup_ebgp_v6: str,
    peergroup_ebgp_v4: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    ebgp_peer_count: int = 1,
    v4_peer_start_offset: int = 16,
    config_path: str = BGPCPP_CONFIG_PATH,
):
    """Return a closure ``(n_v6, n_v4) -> List[Step]`` for v6+v4 sweeps.

    Each call composes:
      1. Build the combined v6+v4 EBGP+IBGP peers list for this iteration.
      2. Rescale ``/mnt/flash/bgpcpp_config`` (Bgp disable → patch → enable).
      3. Activate the matching IXIA IBGP session subset.

    ``v4_peer_start_offset`` must match the device's v4 secondary-interface-IP
    offset (``IXIA_IPV4_START_OFFSET``); otherwise the per-iteration v4 peers
    are generated with local addresses the interface does not have and stay
    IDLE.

    Plug into ``test_config_for_bgp_plus_plus_on_ebb_arista_performance_scaling``'s
    ``per_iteration_setup_steps_factory`` parameter.
    """

    def factory(n_v6: int, n_v4: int) -> list:
        peers = build_sweep_peer_list(
            ebgp_remote_as=ebgp_remote_as,
            ibgp_remote_as=ibgp_remote_as,
            ebgp_v6_base=ebgp_v6_base,
            ebgp_v4_base=ebgp_v4_base,
            ibgp_v6_base=ibgp_v6_base,
            ibgp_v4_base=ibgp_v4_base,
            peergroup_ebgp_v6=peergroup_ebgp_v6,
            peergroup_ebgp_v4=peergroup_ebgp_v4,
            peergroup_ibgp_v6=peergroup_ibgp_v6,
            peergroup_ibgp_v4=peergroup_ibgp_v4,
            ebgp_peer_count=ebgp_peer_count,
            ibgp_peer_count=max(n_v6, n_v4),
            v4_peer_start_offset=v4_peer_start_offset,
        )
        # Withdraw FIRST: the eBGP route set must be gone before the daemon
        # restarts, or eBGP re-advertises 100K and every iBGP peer that comes up
        # below triggers a full RIB dump of it.
        return (
            build_ixia_ebgp_prefix_withdraw_steps()
            + build_rescale_bgpcpp_config_steps(
                device_name=device_name,
                peers=peers,
                router_id=router_id,
                config_path=config_path,
            )
            + build_ixia_ibgp_subset_activation_steps(n_v6=n_v6, n_v4=n_v4)
        )

    return factory


# =============================================================================
# Ingress (eBGP-sender) sweep variants -- mirror the iBGP-egress helpers above.
# SC4 (char-4, Transient Memory ~independent of PEER scale) sweeps the eBGP
# INGRESS sender count while holding the iBGP egress fan-out fixed. The device-
# side rewrite + generic peer-list builder are shared; only the swept axis and
# the IXIA session subset differ (EBGP sessions instead of IBGP).
# =============================================================================
_REGEX_EBGP_V6: str = "BGP_PEER_IPV6_EBGP"
_REGEX_EBGP_V4: str = "BGP_PEER_IPV4_EBGP"
# Upper bound used when stopping IXIA EBGP peers between iterations.
PER_ITERATION_MAX_EBGP_SESSIONS_TO_STOP: int = 500


def build_ixia_ebgp_subset_activation_steps(n_v6: int, n_v4: int) -> list:
    """Stop any prior IXIA EBGP sessions on both AFs, then start n_v6 + n_v4.

    Ingress (eBGP-sender) sweep counterpart of
    ``build_ixia_ibgp_subset_activation_steps``. Skips the start step for an AF
    whose count is 0.
    """
    from taac.steps.step_definitions import (
        create_ixia_api_step,
        create_longevity_step,
    )

    def _args(start: bool, regex: str, end_idx: int) -> t.Dict[str, t.Any]:
        args: t.Dict[str, t.Any] = {
            "start": start,
            "regex": regex,
            "session_start_idx": 1,
            "session_end_idx": end_idx,
            "verify_started": start,
        }
        if start:
            args["verify_up_timeout_seconds"] = PER_ITERATION_IXIA_UP_TIMEOUT_SECONDS
        return args

    steps = [
        create_ixia_api_step(
            api_name="start_bgp_peers",
            args_dict=_args(False, regex, PER_ITERATION_MAX_EBGP_SESSIONS_TO_STOP),
            description=f"Stop any {label} EBGP peers from prior iterations",
        )
        for regex, label in (
            (_REGEX_EBGP_V6, "IPv6"),
            (_REGEX_EBGP_V4, "IPv4"),
        )
    ]
    steps.append(
        create_longevity_step(
            duration=PER_ITERATION_IXIA_STOP_SETTLE_SECONDS,
            description="Let IXIA finish stopping EBGP peers before restarting them",
            start_traffic=False,
        )
    )
    for regex, label, n in (
        (_REGEX_EBGP_V6, "IPv6", n_v6),
        (_REGEX_EBGP_V4, "IPv4", n_v4),
    ):
        if n > 0:
            steps.append(
                create_ixia_api_step(
                    api_name="start_bgp_peers",
                    args_dict=_args(True, regex, n),
                    description=f"Start {n} {label} EBGP peers for this iteration",
                )
            )
    return steps


def build_per_iteration_factory_ingress_v4_capable(
    *,
    device_name: str,
    router_id: t.Optional[str],
    ebgp_remote_as: int,
    ibgp_remote_as: int,
    ebgp_v6_base: str,
    ebgp_v4_base: str,
    ibgp_v6_base: str,
    ibgp_v4_base: str,
    peergroup_ebgp_v6: str,
    peergroup_ebgp_v4: str,
    peergroup_ibgp_v6: str,
    peergroup_ibgp_v4: str,
    ibgp_peer_count: int,
    ibgp_peer_count_v4: t.Optional[int] = None,
    v4_peer_start_offset: int = 16,
    config_path: str = BGPCPP_CONFIG_PATH,
):
    """Return a closure ``(n_v6, n_v4) -> List[Step]`` for an eBGP-INGRESS sweep.

    Ingress counterpart of ``build_per_iteration_factory_v4_capable``: each
    iteration sweeps the eBGP sender count per AF (``n_v6``/``n_v4`` are threaded
    to the v6/v4 eBGP counts independently, so ``n_v4=0`` yields a v6-only
    ingress) while the iBGP egress fan-out is held constant at ``ibgp_peer_count``
    (v6) with ``ibgp_peer_count_v4`` defaulting to it -- pass 0 for v6-only
    egress. Used by
    SC4 (char-4, transient memory ~independent of peer scale). The fixed iBGP
    egress peers come up once at initial protocol start and are never stopped, so
    only the eBGP session subset is (re)activated per iteration.

    ``v4_peer_start_offset`` must match the device's v4 secondary-interface-IP
    offset (``IXIA_IPV4_START_OFFSET``); otherwise the per-iteration v4 peers are
    generated with local addresses the interface does not have and stay IDLE.
    """

    def factory(n_v6: int, n_v4: int) -> list:
        peers = build_sweep_peer_list(
            ebgp_remote_as=ebgp_remote_as,
            ibgp_remote_as=ibgp_remote_as,
            ebgp_v6_base=ebgp_v6_base,
            ebgp_v4_base=ebgp_v4_base,
            ibgp_v6_base=ibgp_v6_base,
            ibgp_v4_base=ibgp_v4_base,
            peergroup_ebgp_v6=peergroup_ebgp_v6,
            peergroup_ebgp_v4=peergroup_ebgp_v4,
            peergroup_ibgp_v6=peergroup_ibgp_v6,
            peergroup_ibgp_v4=peergroup_ibgp_v4,
            ebgp_peer_count=n_v6,
            ebgp_peer_count_v4=n_v4,
            ibgp_peer_count=ibgp_peer_count,
            ibgp_peer_count_v4=ibgp_peer_count_v4,
            v4_peer_start_offset=v4_peer_start_offset,
        )
        return build_rescale_bgpcpp_config_steps(
            device_name=device_name,
            peers=peers,
            router_id=router_id,
            config_path=config_path,
        ) + build_ixia_ebgp_subset_activation_steps(n_v6=n_v6, n_v4=n_v4)

    return factory


# =============================================================================
# Public API: Dynamic BGP++ setting toggle
# =============================================================================
def get_set_bgp_setting_config_task(
    device_name: str,
    enable_update_group: bool = False,
    update_group_config: t.Optional[t.Dict[str, t.Any]] = None,
    reload_bgp: bool = True,
) -> Task:
    """
    Build a ``set_bgp_setting_config`` Task that dynamically toggles BGP++
    settings on the device.

    The task SSH-patches ``/mnt/flash/bgpcpp_config`` with the requested
    ``bgp_setting_config`` overrides and (by default) reloads the BGP daemon
    so the change takes effect before subsequent steps run.

    Args:
        device_name: Device hostname (e.g. "bag011.ash6")
        enable_update_group: Toggle BGP++ ``enable_update_group`` setting.
            When True the ``update_group_config`` struct (per D100093369) is
            also written.
        update_group_config: Optional override for the ``update_group_config``
            struct. When ``None`` (default) the ``UPDATE_GROUP_CONFIG``
            constant from ``conveyor_constants.py`` is used.
        reload_bgp: When True (default) reloads the BGP daemon after patching.
            Set to False when an upcoming stage will restart BGP anyway.

    Returns:
        A single Task suitable for appending to ``setup_tasks``.
    """
    settings: t.Dict[str, t.Any] = {
        "enable_update_group": enable_update_group,
    }
    if enable_update_group:
        settings["update_group_config"] = (
            update_group_config
            if update_group_config is not None
            else UPDATE_GROUP_CONFIG
        )
    return create_set_bgp_setting_config_task(
        hostname=device_name,
        settings=settings,
        reload_bgp=reload_bgp,
    )


# =============================================================================
# Public API: Full-scale setup (used by bag011 and other full-scale tests)
# =============================================================================
def get_common_setup_tasks(
    device_name: str,
    bgp_asn: int,
    ixia_interface_mimic_ebgp: str,
    ixia_interface_mimic_ibgp: str,
    bgpcpp_configerator_path: str,
    profile: BgpPlusPlusProfile,
    openr_mode: OpenRMode | None = None,
    ixia_interface_mimic_bgp_mon: t.Optional[str] = None,
    include_bgp_mon: bool = True,
    openr_configerator_path: t.Optional[str] = None,
    openr_standalone_link: OpenRStandaloneLink | None = None,
    enable_update_group: bool = False,
    consolidate_acl_restart: bool = True,
) -> t.List[Task]:
    """
    Generate common setup tasks for a full-scale EBB BGP++ conveyor test config.

    Includes core BGP++ setup plus full-scale IP configuration for:
    - 140 eBGP peers (dual-stack)
    - 8 iBGP planes (4 DC + 4 MP) × 63 peers each (dual-stack)
    - 2 BGP MON peers (only when ``include_bgp_mon`` is True)

    Args:
        include_bgp_mon: When False, the BGP-MON IXIA interface + IP config is
            skipped entirely. Callers on 2-port physical inventories (or UG qualification
            tests that do not exercise BGP-MON) should pass False and omit
            ``ixia_interface_mimic_bgp_mon``.
        consolidate_acl_restart: Use the verified one-cycle ACL and daemon
            sequence by default. Pass False only to restore the original
            two-cycle sequence.
    Returns:
        List of setup Task objects.
    """
    if include_bgp_mon:
        assert ixia_interface_mimic_bgp_mon is not None, (
            "include_bgp_mon=True requires ixia_interface_mimic_bgp_mon"
        )
    standalone_tasks = _get_legacy_openr_setup_tasks(
        device_name=device_name,
        profile=profile,
        openr_standalone_link=openr_standalone_link,
    )
    setup_tasks = [task for task in standalone_tasks if not task.ixia_needed]

    # Disable BgpTcpdump daemon before any setup
    # This daemon is not needed for conveyor testing and can interfere.
    setup_tasks.append(
        create_arista_daemon_control_task(
            hostname=device_name,
            daemon_name="BgpTcpdump",
            action="disable",
        )
    )

    # 1. Pre-IXIA interface configuration (2 or 3 interfaces).
    ixia_interfaces: t.List[t.Tuple[str, str]] = [
        (ixia_interface_mimic_ebgp, "IXIA_MIMIC_EBGP"),
        (ixia_interface_mimic_ibgp, "IXIA_MIMIC_IBGP"),
    ]
    if include_bgp_mon:
        ixia_interfaces.append(
            (none_throws(ixia_interface_mimic_bgp_mon), "IXIA_MIMIC_BGP_MON")
        )
    setup_tasks.extend(
        _get_pre_ixia_interface_tasks(
            device_name=device_name,
            ixia_interfaces=ixia_interfaces,
        )
    )

    # 2. BGP++ config deployment
    setup_tasks.extend(
        _get_bgpcpp_deployment_tasks(
            device_name=device_name,
            bgp_asn=bgp_asn,
            bgpcpp_configerator_path=bgpcpp_configerator_path,
            openr_configerator_path=openr_configerator_path,
        )
    )

    # 2b. Configure the RPM-owned launcher after image/config deployment and
    # before the control-plane phase. The subsequent Bgp restart starts DBG3.
    setup_tasks.append(create_ebb_bgpcpp_logging_setup_task(device_name))
    setup_tasks.extend(
        get_bgpcpp_startup_tasks_for_openr_mode(
            device_name,
            (
                openr_mode
                if openr_mode is not None
                else openr_mode_for_bgpcpp_profile(profile)
            ),
        )
    )

    # 3. Control plane (ACLs + daemons)
    setup_tasks.extend(
        _get_control_plane_tasks(
            device_name=device_name,
            profile=profile,
            consolidate_acl_restart=consolidate_acl_restart,
        )
    )
    if enable_update_group:
        setup_tasks.append(
            create_validate_bgpcpp_update_group_state_task(
                hostname=device_name,
                expect_enabled=True,
                ixia_needed=True,
            )
        )

    # 4. Full-scale IP configuration
    setup_tasks.extend(
        _get_full_scale_ip_config_tasks(
            device_name=device_name,
            ixia_interface_mimic_ebgp=ixia_interface_mimic_ebgp,
            ixia_interface_mimic_ibgp=ixia_interface_mimic_ibgp,
            ixia_interface_mimic_bgp_mon=ixia_interface_mimic_bgp_mon,
            include_bgp_mon=include_bgp_mon,
        )
    )

    # 5. OpenR setup (conditional on profile)
    setup_tasks.extend(task for task in standalone_tasks if task.ixia_needed)

    # 6. Flush iptables
    setup_tasks.extend(_get_iptables_flush_tasks(device_name=device_name))

    return setup_tasks


def build_expected_peer_identity(
    parent_networks: t.Optional[t.Dict[str, str]] = None,
    *,
    ibgp_peers_per_plane: int = IBGP_PEER_SCALE_PER_PLANE,
    include_bgp_mon: bool = True,
) -> t.Dict[str, str]:
    """
    Build expected {peer_addr: local_addr} mapping for full-scale EBB tests.

    Uses the same IXIA network constants and address generation logic as
    get_common_setup_tasks to produce a peer identity map suitable for
    passing to create_standard_snapshot_checks(expected_peer_identity=...).

    This is optional — callers that don't need peer identity validation
    can skip calling this entirely.

    Args:
        parent_networks: Per-role IXIA parent networks, keyed as in
            ``EBB_PARENT_NETWORKS`` (``ebgp_v6``, ``ibgp_dc_p1_v4``,
            ``bgpmon_v6``, ...). Defaults to the ixia11 constants. A config
            that drives the secondary chassis has to pass its own map:
            the peers really do come up on that chassis' subnets, so leaving
            this at the default marks every session as unexpected and fails
            the snapshot check on an otherwise healthy run.
        ibgp_peers_per_plane: Peers in each HE and MP iBGP device group, from
            the scale profile the topology was built at.
        include_bgp_mon: Whether the BGP-monitor peers are expected at all.

    Returns:
        Mapping of peer address to the DUT-local address facing it.
    """
    nets = parent_networks or {}

    def _net(key: str, default: str) -> str:
        return nets.get(key, default)

    expected_peer_identity: t.Dict[str, str] = {}

    # IPv6 peers (from _generate_ixia_v6_peer_entries_for_bgpcpp)
    for base, count in [
        (_net("ebgp_v6", IXIA_EBGP_IC_PARENT_NETWORK_V6), EBGP_PEER_COUNT_V6),
        *(
            (_net(f"ibgp_{tier}_p{plane}_v6", default), ibgp_peers_per_plane)
            for tier, defaults in (
                (
                    "dc",
                    (
                        IXIA_IBGP_IC_PARENT_NETWORK_V6_DC_PLANE1,
                        IXIA_IBGP_IC_PARENT_NETWORK_V6_DC_PLANE2,
                        IXIA_IBGP_IC_PARENT_NETWORK_V6_DC_PLANE3,
                        IXIA_IBGP_IC_PARENT_NETWORK_V6_DC_PLANE4,
                    ),
                ),
                (
                    "mp",
                    (
                        IXIA_IBGP_IC_PARENT_NETWORK_V6_MP_PLANE1,
                        IXIA_IBGP_IC_PARENT_NETWORK_V6_MP_PLANE2,
                        IXIA_IBGP_IC_PARENT_NETWORK_V6_MP_PLANE3,
                        IXIA_IBGP_IC_PARENT_NETWORK_V6_MP_PLANE4,
                    ),
                ),
            )
            for plane, default in enumerate(defaults, start=1)
        ),
        *(
            ((_net("bgpmon_v6", IXIA_BGP_MON_IC_PARENT_NETWORK), BGP_MON_PEER_COUNT),)
            if include_bgp_mon
            else ()
        ),
    ]:
        for entry in _generate_ixia_v6_peer_entries_for_bgpcpp(
            remote_as=0,
            ixia_ipv6_base=base,
            peer_count=count,
            peer_group_v6="",
        ):
            expected_peer_identity[entry["peer_addr"]] = entry["local_addr"]

    # IPv4 peers (same offset formula: local = base + start_offset + i*2)
    for base, count in [
        (_net("ebgp_v4", IXIA_EBGP_IC_PARENT_NETWORK_V4), EBGP_PEER_COUNT_V4),
        *(
            (_net(f"ibgp_{tier}_p{plane}_v4", default), ibgp_peers_per_plane)
            for tier, defaults in (
                (
                    "dc",
                    (
                        IXIA_IBGP_IC_PARENT_NETWORK_V4_DC_PLANE1,
                        IXIA_IBGP_IC_PARENT_NETWORK_V4_DC_PLANE2,
                        IXIA_IBGP_IC_PARENT_NETWORK_V4_DC_PLANE3,
                        IXIA_IBGP_IC_PARENT_NETWORK_V4_DC_PLANE4,
                    ),
                ),
                (
                    "mp",
                    (
                        IXIA_IBGP_IC_PARENT_NETWORK_V4_MP_PLANE1,
                        IXIA_IBGP_IC_PARENT_NETWORK_V4_MP_PLANE2,
                        IXIA_IBGP_IC_PARENT_NETWORK_V4_MP_PLANE3,
                        IXIA_IBGP_IC_PARENT_NETWORK_V4_MP_PLANE4,
                    ),
                ),
            )
            for plane, default in enumerate(defaults, start=1)
        ),
    ]:
        base_ip = ipaddress.IPv4Address(f"{base}.{IXIA_IPV4_START_OFFSET}")
        for i in range(count):
            local_ip = str(base_ip + i * 2)
            peer_ip = str(base_ip + i * 2 + 1)
            expected_peer_identity[peer_ip] = local_ip

    return expected_peer_identity


# =============================================================================
# Public API: exact device-state guard for destructive EBB setups
# =============================================================================
def get_ebb_device_state_guard_tasks(
    *,
    device_name: str,
    operation_namespace: str,
) -> tuple[t.List[Task], t.List[Task]]:
    """Return setup snapshots and one dependency-aware exact-state restore.

    Callers must prepend the setup tasks before any device mutation and append
    the teardown task after workload cleanup. In addition to running config,
    startup script, and daemon state, the guard covers every file, directory,
    and firewall chain mutated by the no-OpenR update-packing setup recipe.
    """
    if not operation_namespace:
        raise ValueError("operation_namespace must be nonempty")

    component_operation_id = f"{operation_namespace}:routing_component"
    guarded_files = [
        (f"{operation_namespace}:{suffix}", destination)
        for suffix, destination in _STATE_GUARD_FILES
    ]
    file_restores = [
        {"operation_id": operation_id, "destination": destination}
        for operation_id, destination in guarded_files
    ]
    setup_tasks = [
        create_eos_compiler_lifecycle_task(
            hostname=device_name,
            action="routing_component_snapshot",
            operation_id=component_operation_id,
            startup_path=BGPCPP_STARTUP_PATH,
            daemon_names=list(_STATE_GUARD_DAEMONS),
            directory_paths=list(_STATE_GUARD_DIRECTORIES),
            firewall_chains=list(_STATE_GUARD_FIREWALL_CHAINS),
        ),
        *(
            create_eos_compiler_lifecycle_task(
                hostname=device_name,
                action="routing_config_snapshot",
                operation_id=operation_id,
                destination=destination,
            )
            for operation_id, destination in guarded_files
        ),
    ]
    teardown_tasks = [
        create_eos_compiler_lifecycle_task(
            hostname=device_name,
            action="routing_component_restore",
            operation_id=component_operation_id,
            startup_path=BGPCPP_STARTUP_PATH,
            file_restores=file_restores,
            force_restart_daemons=["Bgpcpp"],
        )
    ]
    return setup_tasks, teardown_tasks


# =============================================================================
# Public API: Update packing setup (used by bag012 update packing test)
# =============================================================================
def get_update_packing_setup_tasks(  # noqa: C901
    device_name: str,
    bgp_asn: int,
    ixia_interface_mimic_ebgp: str,
    ixia_interface_mimic_ibgp: str,
    ebgp_peer_count: int,
    ibgp_peer_count: int,
    ebgp_remote_as: int,
    ibgp_remote_as: int,
    ixia_ebgp_ic_parent_network_v6: str,
    ixia_ibgp_ic_parent_network_v6: str,
    router_id: t.Optional[str],
    bgpcpp_configerator_path: str,
    profile: BgpPlusPlusProfile,
    openr_mode: OpenRMode | None = None,
    ebgp_peer_group_v6: str = "EB-FA-V6",
    ibgp_peer_group_v6: str = "EB-EB-V6",
    openr_configerator_path: t.Optional[str] = None,
    openr_standalone_link: OpenRStandaloneLink | None = None,
    ixia_ebgp_ic_parent_network_v4: t.Optional[str] = None,
    ixia_ibgp_ic_parent_network_v4: t.Optional[str] = None,
    ebgp_peer_group_v4: str = "EB-FA-V4",
    ibgp_peer_group_v4: str = "EB-EB-V4",
    enable_update_group: bool = False,
    v4_peer_start_offset: int = 16,
    bgpcpp_peers: t.Sequence[t.Mapping[str, t.Any]] | None = None,
    interface_ip_tasks: t.Sequence[Task] | None = None,
    bgpcpp_logging_config: str = EBB_BGPCPP_LOGGING_CONFIG,
    fibagent_bgp_thrift_queue_timeout_ms: int | None = None,
) -> t.List[Task]:
    """
    Generate setup tasks for the BGP UPDATE packing validation conveyor test.

    Uses the same core BGP++ setup as full-scale tests but with:
    - Up to 2 active IXIA interfaces (eBGP + iBGP, no BGP MON)
    - Simplified IP configuration (e.g. 10 eBGP + 1 iBGP, IPv6 only)
    - Peer modification to update bgpcpp_config with matching peers

    Args:
        v4_peer_start_offset: Host offset of the first IPv4 peer local address
            (peer = local+1, stepping by 2 per peer). Defaults to 16 to match
            the existing conveyor deployments. Note the interface secondary IPs
            are always laid out from ``IXIA_IPV4_START_OFFSET`` (10). This v4
            offset is only exercised when v4 networks are passed (i.e. v4 peers
            are actually generated); the other conveyor callers (CAS / Queue
            Memory Monitor / Update Packing) pass IPv6 networks only and bring
            up zero v4 sessions, so their v4 peer offset never matters. A test
            that does bring up v4 sessions (e.g. bounded ECMP) must pass
            ``v4_peer_start_offset=IXIA_IPV4_START_OFFSET`` so the generated v4
            peers match the device's v4 secondary IPs and the IXIA-side layout.
        bgpcpp_logging_config: BGP++ logging configuration applied before the
            daemon starts. Defaults to the established EBB DBG5 setting.
        fibagent_bgp_thrift_queue_timeout_ms: Optional server-side queue timeout
            applied to FibAgentBgp before the daemon starts.

    Returns:
        List of setup Task objects.
    """
    if (
        isinstance(ebgp_peer_count, bool)
        or isinstance(ibgp_peer_count, bool)
        or not isinstance(ebgp_peer_count, int)
        or not isinstance(ibgp_peer_count, int)
        or ebgp_peer_count < 0
        or ibgp_peer_count < 0
    ):
        raise ValueError("eBGP and iBGP peer counts must be non-negative integers")
    if ebgp_peer_count == 0 and ibgp_peer_count == 0:
        raise ValueError("at least one IXIA peer count must be positive")

    standalone_tasks = _get_legacy_openr_setup_tasks(
        device_name=device_name,
        profile=profile,
        openr_standalone_link=openr_standalone_link,
    )
    setup_tasks = [task for task in standalone_tasks if not task.ixia_needed]

    # Disable BgpTcpdump daemon before any setup
    # This daemon is not needed for conveyor testing and can interfere.
    setup_tasks.append(
        create_arista_daemon_control_task(
            hostname=device_name,
            daemon_name="BgpTcpdump",
            action="disable",
        )
    )

    # 1. Pre-IXIA interface configuration (active peer-facing interfaces only,
    # no BGP MON). A zero-peer role must not clear or otherwise mutate its
    # placeholder interface.
    active_ixia_interfaces: dict[str, str] = {}
    required_interface_peer_counts: list[tuple[str, int]] = []
    if ebgp_peer_count > 0:
        active_ixia_interfaces[ixia_interface_mimic_ebgp] = "IXIA_MIMIC_EBGP"
        required_interface_peer_counts.append(
            (ixia_interface_mimic_ebgp, ebgp_peer_count)
        )
    if ibgp_peer_count > 0:
        if ixia_interface_mimic_ibgp in active_ixia_interfaces:
            active_ixia_interfaces[ixia_interface_mimic_ibgp] = "IXIA_MIMIC_EBGP_IBGP"
        else:
            active_ixia_interfaces[ixia_interface_mimic_ibgp] = "IXIA_MIMIC_IBGP"
        required_interface_peer_counts.append(
            (ixia_interface_mimic_ibgp, ibgp_peer_count)
        )
    setup_tasks.extend(
        _get_pre_ixia_interface_tasks(
            device_name=device_name,
            ixia_interfaces=list(active_ixia_interfaces.items()),
        )
    )

    # 2. BGP++ config deployment
    setup_tasks.extend(
        _get_bgpcpp_deployment_tasks(
            device_name=device_name,
            bgp_asn=bgp_asn,
            bgpcpp_configerator_path=bgpcpp_configerator_path,
            openr_configerator_path=openr_configerator_path,
            fibagent_bgp_thrift_queue_timeout_ms=(fibagent_bgp_thrift_queue_timeout_ms),
        )
    )

    # Apply the standard TAAC EBB logging level before the control-plane Bgp
    # restart so the newly started process uses it for the full test.
    setup_tasks.append(
        create_ebb_bgpcpp_logging_setup_task(
            device_name,
            logging_config=bgpcpp_logging_config,
        )
    )
    setup_tasks.extend(
        get_bgpcpp_startup_tasks_for_openr_mode(
            device_name,
            (
                openr_mode
                if openr_mode is not None
                else openr_mode_for_bgpcpp_profile(profile)
            ),
        )
    )

    # 3. Control plane (ACLs + daemons)
    setup_tasks.extend(
        _get_control_plane_tasks(
            device_name=device_name,
            profile=profile,
        )
    )

    # 4. Simplified IP configuration (IPv6 + optional IPv4)
    if interface_ip_tasks is not None:
        if not interface_ip_tasks:
            raise ValueError("interface_ip_tasks must not be empty")
        remaining_interface_peer_counts = list(required_interface_peer_counts)
        actual_interface_peer_counts: list[tuple[str, int]] = []
        configured_interfaces: set[str] = set()
        for task in interface_ip_tasks:
            if task.task_name != "interface_ip_configuration":
                raise ValueError(
                    "interface_ip_tasks must contain only "
                    "interface_ip_configuration tasks"
                )
            if task.params is None:
                raise ValueError(
                    "interface_ip_tasks must contain valid JSON object params"
                )
            raw_task_params = task.params.json_params
            if raw_task_params is None:
                raise ValueError(
                    "interface_ip_tasks must contain valid JSON object params"
                )
            try:
                task_params = json.loads(raw_task_params)
            except json.JSONDecodeError as error:
                raise ValueError(
                    "interface_ip_tasks must contain valid JSON object params"
                ) from error
            if not isinstance(task_params, dict):
                raise ValueError(
                    "interface_ip_tasks must contain valid JSON object params"
                )
            interface = task_params.get("interface")
            if not isinstance(interface, str) or not interface:
                raise ValueError("interface_ip_tasks must declare a nonempty interface")
            if interface not in active_ixia_interfaces:
                raise ValueError(
                    "interface_ip_tasks may only target IXIA interfaces with "
                    "positive peer counts"
                )
            peer_count = task_params.get("peer_count")
            if (
                isinstance(peer_count, bool)
                or not isinstance(peer_count, int)
                or peer_count <= 0
            ):
                raise ValueError(
                    "interface_ip_tasks must declare a positive integer peer_count"
                )
            interface_peer_count = (interface, peer_count)
            if interface_peer_count not in remaining_interface_peer_counts:
                raise ValueError(
                    "interface_ip_tasks peer_count does not match the "
                    "topology-derived positive peer counts for "
                    f"{interface}: expected={required_interface_peer_counts}, "
                    f"actual={peer_count}"
                )
            remaining_interface_peer_counts.remove(interface_peer_count)
            actual_interface_peer_counts.append(interface_peer_count)
            clear_existing = task_params.get("clear_existing", True)
            if not isinstance(clear_existing, bool):
                raise ValueError("interface_ip_tasks clear_existing must be a boolean")
            expected_clear_existing = interface not in configured_interfaces
            if clear_existing != expected_clear_existing:
                raise ValueError(
                    "interface_ip_tasks must clear each IXIA interface exactly once: "
                    f"interface={interface}, expected_clear_existing="
                    f"{expected_clear_existing}, actual={clear_existing}"
                )
            configured_interfaces.add(interface)
        if remaining_interface_peer_counts:
            raise ValueError(
                "interface_ip_tasks must cover every topology-derived active "
                "interface and peer count: "
                f"missing={sorted(remaining_interface_peer_counts)}"
            )
        if actual_interface_peer_counts != required_interface_peer_counts:
            raise ValueError(
                "interface_ip_tasks must follow topology-derived eBGP/iBGP role "
                f"order: expected={required_interface_peer_counts}, "
                f"actual={actual_interface_peer_counts}"
            )
        setup_tasks.extend(interface_ip_tasks)
    else:
        configured_interfaces: set[str] = set()
        ebgp_address_families = (
            ["ipv6", "ipv4"] if ixia_ebgp_ic_parent_network_v4 is not None else ["ipv6"]
        )
        ibgp_address_families = (
            ["ipv6", "ipv4"] if ixia_ibgp_ic_parent_network_v4 is not None else ["ipv6"]
        )
        if ebgp_peer_count > 0:
            setup_tasks.append(
                create_interface_ip_configuration_task(
                    interface=ixia_interface_mimic_ebgp,
                    peer_count=ebgp_peer_count,
                    ipv4_base_network=ixia_ebgp_ic_parent_network_v4,
                    ipv6_base_network=ixia_ebgp_ic_parent_network_v6,
                    address_families=ebgp_address_families,
                    clear_existing=(
                        ixia_interface_mimic_ebgp not in configured_interfaces
                    ),
                    ipv4_start_offset=IXIA_IPV4_START_OFFSET,
                    ipv6_start_offset=IXIA_IPV6_START_OFFSET,
                    hostname=device_name,
                    ixia_needed=True,
                    save_running_config_backup=False,
                )
            )
            configured_interfaces.add(ixia_interface_mimic_ebgp)
        if ibgp_peer_count > 0:
            setup_tasks.append(
                create_interface_ip_configuration_task(
                    interface=ixia_interface_mimic_ibgp,
                    peer_count=ibgp_peer_count,
                    ipv4_base_network=ixia_ibgp_ic_parent_network_v4,
                    ipv6_base_network=ixia_ibgp_ic_parent_network_v6,
                    address_families=ibgp_address_families,
                    clear_existing=(
                        ixia_interface_mimic_ibgp not in configured_interfaces
                    ),
                    ipv4_start_offset=IXIA_IPV4_START_OFFSET,
                    ipv6_start_offset=IXIA_IPV6_START_OFFSET,
                    hostname=device_name,
                    ixia_needed=True,
                    save_running_config_backup=False,
                )
            )
            configured_interfaces.add(ixia_interface_mimic_ibgp)

    # 5. Peer modification: update bgpcpp_config with IPv6 (+ optional IPv4) peers
    if bgpcpp_peers is not None:
        all_peers = [dict(peer) for peer in bgpcpp_peers]
    else:
        ebgp_peers = _generate_ixia_v6_peer_entries_for_bgpcpp(
            remote_as=ebgp_remote_as,
            ixia_ipv6_base=ixia_ebgp_ic_parent_network_v6,
            peer_count=ebgp_peer_count,
            peer_group_v6=ebgp_peer_group_v6,
        )
        ibgp_peers = _generate_ixia_v6_peer_entries_for_bgpcpp(
            remote_as=ibgp_remote_as,
            ixia_ipv6_base=ixia_ibgp_ic_parent_network_v6,
            peer_count=ibgp_peer_count,
            peer_group_v6=ibgp_peer_group_v6,
        )
        all_peers = ebgp_peers + ibgp_peers
        if ixia_ebgp_ic_parent_network_v4 is not None:
            all_peers += _generate_ixia_v4_peer_entries_for_bgpcpp(
                remote_as=ebgp_remote_as,
                ixia_ipv4_base=ixia_ebgp_ic_parent_network_v4,
                peer_count=ebgp_peer_count,
                peer_group_v4=ebgp_peer_group_v4,
                start_offset=v4_peer_start_offset,
            )
        if ixia_ibgp_ic_parent_network_v4 is not None:
            all_peers += _generate_ixia_v4_peer_entries_for_bgpcpp(
                remote_as=ibgp_remote_as,
                ixia_ipv4_base=ixia_ibgp_ic_parent_network_v4,
                peer_count=ibgp_peer_count,
                peer_group_v4=ibgp_peer_group_v4,
                start_offset=v4_peer_start_offset,
            )

    setup_tasks.extend(
        create_bgpcpp_peer_replacement_tasks(
            hostname=device_name,
            router_id=router_id,
            peers=all_peers,
        )
    )

    # 5b. Restart Bgp so it re-reads the freshly-rewritten bgpcpp_config.
    # The peer-modification above only rewrites the on-disk
    # /mnt/flash/bgpcpp_config (replacing the deployed base config's peers with
    # THIS test's peer set). bgpcpp loads its config only on (re)start, and the
    # control-plane bounce happened BEFORE the rewrite -- so without this restart
    # Bgp keeps running the base config's full-scale peers and the test's peer
    # set never takes effect (e.g. the device shows 1274 peers instead of the
    # configured count). Restart LAST so the new peers are what bgpcpp loads.
    setup_tasks.append(
        create_arista_daemon_control_task(
            hostname=device_name,
            daemon_name="Bgpcpp",
            action="disable",
            ixia_needed=True,
        )
    )
    setup_tasks.append(
        create_arista_daemon_control_task(
            hostname=device_name,
            daemon_name="Bgpcpp",
            action="enable",
            ixia_needed=True,
        )
    )
    if enable_update_group:
        setup_tasks.append(
            create_validate_bgpcpp_update_group_state_task(
                hostname=device_name,
                expect_enabled=True,
                ixia_needed=True,
            )
        )

    # 6. OpenR setup (conditional on profile)
    setup_tasks.extend(task for task in standalone_tasks if task.ixia_needed)

    # 7. Flush iptables
    setup_tasks.extend(_get_iptables_flush_tasks(device_name=device_name))

    return setup_tasks


def build_update_packing_expected_peer_identity(
    ebgp_peer_count: int,
    ibgp_peer_count: int,
    ebgp_remote_as: int,
    ibgp_remote_as: int,
    ixia_ebgp_ic_parent_network_v6: str,
    ixia_ibgp_ic_parent_network_v6: str,
    ebgp_peer_group_v6: str = "EB-FA-V6",
    ibgp_peer_group_v6: str = "EB-EB-V6",
) -> t.Dict[str, str]:
    """
    Build expected {peer_addr: local_addr} mapping for update packing tests.

    Uses the same peer generation logic as get_update_packing_setup_tasks.
    This is optional — callers that don't need peer identity validation
    can skip calling this entirely.
    """
    ebgp_peers = _generate_ixia_v6_peer_entries_for_bgpcpp(
        remote_as=ebgp_remote_as,
        ixia_ipv6_base=ixia_ebgp_ic_parent_network_v6,
        peer_count=ebgp_peer_count,
        peer_group_v6=ebgp_peer_group_v6,
    )
    ibgp_peers = _generate_ixia_v6_peer_entries_for_bgpcpp(
        remote_as=ibgp_remote_as,
        ixia_ipv6_base=ixia_ibgp_ic_parent_network_v6,
        peer_count=ibgp_peer_count,
        peer_group_v6=ibgp_peer_group_v6,
    )
    return {e["peer_addr"]: e["local_addr"] for e in ebgp_peers + ibgp_peers}


# =============================================================================
# Public API: Teardown
# =============================================================================
def get_teardown_tasks(
    ixia_interface_mimic_ebgp: str,
    ixia_interface_mimic_ibgp: str,
    ixia_interface_mimic_bgp_mon: t.Optional[str] = None,
    device_name: t.Optional[str] = None,
) -> t.List[Task]:
    """
    Generate common teardown tasks for an EBB BGP++ conveyor test config.

    Removes interface IP configurations from all IXIA interfaces.

    Args:
        ixia_interface_mimic_ebgp: eBGP IXIA interface
        ixia_interface_mimic_ibgp: iBGP IXIA interface
        ixia_interface_mimic_bgp_mon: BGP MON IXIA interface (optional,
            not needed for update packing tests)
        device_name: Device hostname for the cleanup tasks

    Returns:
        List of Task objects for test config teardown_tasks
    """
    interfaces = [ixia_interface_mimic_ebgp, ixia_interface_mimic_ibgp]
    if ixia_interface_mimic_bgp_mon is not None:
        interfaces.append(ixia_interface_mimic_bgp_mon)
    return [
        create_interface_ip_cleanup_task(
            interfaces=[interface],
            restore_from_backup=False,
            hostname=device_name,
        )
        for interface in reversed(interfaces)
    ]


def _is_bgpcpp_enable_task(task: Task) -> bool:
    if task.task_name != "arista_daemon_control":
        return False
    try:
        params = json.loads(task.params.json_params or "{}")
    except json.JSONDecodeError:
        return False
    return (
        isinstance(params, dict)
        and params.get("daemon_name") == "Bgpcpp"
        and params.get("action") == "enable"
    )


def insert_gateway_resolution_gate(
    setup_tasks: t.Sequence[Task],
    device_group_names: t.Sequence[str],
) -> t.List[Task]:
    """Gate the first post-IXIA Bgpcpp enable on every named IXIA gateway MAC.

    StartAllProtocols sends its only ARP/NS before the DUT interface IP
    configuration tasks give the DUT its gateway addresses. The gate re-sends
    ARP/NS after the last of those tasks and fails setup while any gateway MAC
    of the named device groups stays unresolved. Raises `ValueError` when no
    device group is named or either anchor task is missing, so the gate cannot
    be dropped silently.
    """
    if not device_group_names:
        raise ValueError("Gateway gate requires at least one IXIA device group")
    tasks = list(setup_tasks)
    interface_ip_indices = [
        index
        for index, task in enumerate(tasks)
        if task.task_name == "interface_ip_configuration"
    ]
    if not interface_ip_indices:
        raise ValueError(
            "Gateway gate requires an interface_ip_configuration setup task"
        )
    # Pre-IXIA tasks all run before post-IXIA tasks, so only post-IXIA interface
    # configuration constrains the gate position.
    last_post_ixia_interface_ip = max(
        (index for index in interface_ip_indices if tasks[index].ixia_needed),
        default=-1,
    )
    bgpcpp_enable_index = next(
        (
            index
            for index in range(last_post_ixia_interface_ip + 1, len(tasks))
            if tasks[index].ixia_needed and _is_bgpcpp_enable_task(tasks[index])
        ),
        None,
    )
    if bgpcpp_enable_index is None:
        raise ValueError(
            "Gateway gate requires a post-IXIA Bgpcpp enable after the DUT "
            "interface IP configuration"
        )
    tasks.insert(
        bgpcpp_enable_index,
        create_invoke_ixia_api_task(
            api_name="refresh_and_verify_gateway_resolution",
            args_dict={"device_group_names": list(device_group_names)},
        ),
    )
    return tasks


# Post-enable checks that fail setup fast on a broken stack; the readiness gate
# waits behind them.
_BGPCPP_FAIL_FAST_SETUP_TASKS: t.FrozenSet[str] = frozenset(
    {"verify_bgpcpp_stack", "validate_bgpcpp_update_group_state"}
)


def insert_bgp_lifecycle_convergence_gate(
    setup_tasks: t.Sequence[Task],
    *,
    device_name: str,
    expected_established_sessions: int,
    hard_timeout_seconds: float,
    parent_prefixes_to_ignore: t.Optional[t.Sequence[str]] = None,
) -> t.List[Task]:
    """Block setup on BGP++ initialization after the post-IXIA Bgpcpp enable.

    The enable returns as soon as the daemon is launched, so without this gate
    setup declares itself DONE on a daemon that is still converging: the
    Open/R route injection that follows, and then the first playbook's
    prechecks, both run against a half-converged device, and the startup
    convergence precheck ends up scoring a boot setup never waited for.

    The gate passes once BGP++ reports INITIALIZED with at least one in-scope
    session established. It does not wait for the whole population: IXIA peers
    that stall after OPEN are recovered by each playbook's
    ``bgp_ixia_session_recovery`` step and checked by its prechecks, so one
    stuck peer must not hold setup to the timeout.

    The gate sits after the post-enable ``verify_bgpcpp_stack`` and
    ``validate_bgpcpp_update_group_state`` checks, so those still fail fast,
    and before the first Open/R ``openr_route_action`` injection.

    The EOS_BGP iptables chain is opened immediately before the enable. After
    an EOS reload, or a state-guard restore of a post-reload snapshot, that
    chain blocks BGP++ until it is flushed, and the flush that compiled setup
    already carries runs last, after the Open/R injection. Without the earlier
    open, no session could form while the gate waits. The final flush is kept.

    Raises ``ValueError`` when the anchor enable task is missing or when an
    Open/R route action already precedes it, so the gate cannot silently land
    in the wrong place.
    """
    tasks = list(setup_tasks)
    enable_index = next(
        (
            index
            for index, task in enumerate(tasks)
            if task.ixia_needed and _is_bgpcpp_enable_task(task)
        ),
        None,
    )
    if enable_index is None:
        raise ValueError(
            "BGP lifecycle convergence gate requires a post-IXIA Bgpcpp enable"
        )
    openr_indices = [
        index
        for index, task in enumerate(tasks)
        if task.task_name == "openr_route_action"
    ]
    if any(index < enable_index for index in openr_indices):
        raise ValueError(
            "BGP lifecycle convergence gate must precede every "
            "openr_route_action setup task"
        )
    gate_anchor = max(
        (
            index
            for index in range(enable_index + 1, min(openr_indices, default=len(tasks)))
            if tasks[index].task_name in _BGPCPP_FAIL_FAST_SETUP_TASKS
        ),
        default=enable_index,
    )
    tasks.insert(
        gate_anchor + 1,
        create_bgp_lifecycle_convergence_task(
            hostname=device_name,
            expected_established_sessions=expected_established_sessions,
            hard_timeout_seconds=hard_timeout_seconds,
            parent_prefixes_to_ignore=parent_prefixes_to_ignore,
            require_initialized=True,
            minimum_established_sessions=1,
        ),
    )
    tasks[enable_index:enable_index] = _get_iptables_flush_tasks(device_name)
    return tasks


# CPU stress constants and task factories are in task_definitions.py.
# Re-export for backwards compatibility.
from taac.task_definitions import (  # noqa: F401
    CPU_STRESS_REMOTE_PATH,
    CPU_STRESS_SCRIPT,
    create_cpu_stress_setup_tasks,
    create_cpu_stress_teardown_task,
)
