# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

"""Platform-generic speed-flip TestConfig builder for two-switch beds.

Builds the automated speed-flip cases for any bed made of a DUT and a peer
joined by two links, on any platform pair: SPDF_001-016, 037, 039 and 040 on
every bed, SPDF_017-021 (to 800G) on beds that support 800G, and SPDF_041
(800G patcher churn on three cages) on beds that list its six links. All
bed-specific facts (switches, ports, default speed, supported speeds) live in a
small ``SpeedFlipBed`` description; one bed file per testbed calls
``build_generic_speed_flip_test_config``.

The cases, flip paths, cycle counts and service events follow the 51.2T
speed-flip cases (``speed_flip_test_configs.py``), which this module copies
from instead of importing, so the two can change independently.

The cases are defined around a 2x200G starting state (as on 51.2T):
SPDF_001 = 200G -> 100G -> 200G, SPDF_002 = 200G -> 400G -> 200G, etc. When a
bed's default speed is not 200G, each case first sets both links to 200G,
runs the 51.2T flow, then removes the speed patchers and checks that the links
are back at the bed's default speed.

Deliberate differences from the test plan (gsheet 239rfz53), same as 51.2T:
3 cycles per case (plan: 50 for SPDF_001-009, 25 for 010-016, 5 for 037;
039/040 run 1), and 2 ports in one dual cage (plan: 4 ports). SPDF_002's plan
text repeats SPDF_001 ("100G to 200G"); like its name and its siblings
SPDF_005/008 it flips 200G <-> 400G. SPDF_013/014 reach the mixed state via
2x200G, as on 51.2T. ``tests/test_generic_speed_flip_test_config.py``
(GenericSpeedFlipTestPlanTest) checks every case against the plan.

800G runs only on a cage's ``/1`` subport and subsumes its ``/5`` subport, which
must then be oper-down or gone from the agent config (Coop removes it where the
``support_add_remove_port`` feature is on, e.g. W800). Moving a port to or from 800G needs an agent cold boot (a
warmboot into 800G aborts the W800 hw agent), so every 800G patcher apply and
remove cold boots the agents on both switches; the plan says "followed by
warmboot". SPDF_017-021 flip link 0 (``/1``) to 800G from five start
states. Each cycle runs twice, once with link 1 (``/5``) admin-up and once with
it admin-down ("first subsumable port up, second down"), on the same cage.
The admin-down is set over thrift, so the 800G cold boot and the re-created
``/5`` drop it: after going back, ``/5`` is expected up in both runs.
SPDF_041 runs 400G -> 800G (plan text: 200G -> 400G, but no port is subsumed
below 800G, so it would not test subsumption). Its sequence: admin-down F
(cage 3 ``/5``), patcher 1 (cages 1-3 to 800G), patcher 2 (cages 2-3 to
800G), then 3 rounds of remove 1, remove 2, reapply 1, reapply 2, remove 2
(rounds 2 and 3 first reapply patcher 2 so each round starts with both
applied). The patchers set only each cage's ``/1``. F is disabled again over
thrift after every cold boot that brings cage 3 back to 400G.

No IXIA is used, so there is no traffic, no IXIA loss / port-stats check and
no BGP setup. Each case is judged on:

* every flip: both links oper-UP and at the expected speed on both switches
  (the speed validations are pointed at both switches; by default a step only
  runs on the DUT);
* prechecks / postchecks: systemctl health of ``bed.systemctl_services``,
  port state of the bed's four ports, and LLDP neighbors. The LLDP check only
  covers links TAAC finds in Skynet (FBNet) circuits, so it reports SKIP on
  beds whose circuits are not in FBNet yet;
* snapshots: port speeds equal at test start and end, no new core dumps.
"""

import re
import typing as t
from dataclasses import dataclass, field

from taac.constants import TESTBED_ISOLATION_BYPASS_TAG
from taac.health_checks.healthcheck_definitions import (
    create_core_dumps_snapshot_check,
    create_lldp_check,
    create_port_speed_snapshot_check,
    create_port_state_check,
    create_systemctl_active_state_check,
)
from taac.playbooks.playbook_definitions import (
    create_bidirectional_speed_flip_playbook,
    create_speed_flip_test_config_playbook,
    create_stateful_bidirectional_speed_flip_playbook,
    SpeedFlipPatcherSpec,
    SpeedFlipPortStateVariant,
)
from taac.stages.stage_definitions import create_steps_stage
from taac.steps.step_definitions import (
    create_drain_undrain_step,
    create_interface_flap_step,
    create_longevity_step,
    create_port_speed_validation_step,
    create_register_speed_flip_patcher_step,
    create_service_convergence_step,
    create_service_interruption_step,
    create_system_reboot_step,
    create_verify_port_operational_state_step,
)
from taac.task_definitions import (
    create_coop_apply_patchers_task,
    create_coop_unregister_patchers_task,
    create_wait_for_agent_convergence_task,
)
from taac.utils.json_thrift_utils import json_to_thrift
from taac.health_check.health_check import types as hc_types
from taac.test_as_a_config import types as taac_types
from taac.test_as_a_config.types import Endpoint, Playbook, Stage, TestConfig


# Starting (and returning) speed of both links in every case, as on 51.2T.
CASE_HOME_SPEED_GBPS = 200

# 800G runs only on a cage's /1 subport and subsumes its /5 subport.
SUBSUMING_SPEED_GBPS = 800

# SPDF_041 starts from (and returns to) 400G on all six links.
CHURN_HOME_SPEED_GBPS = 400

# Flip cycles per test case, as on 51.2T: SPDF_001-016 and 037 run 3 cycles,
# the reboot cases 039/040 run 1.
_UTP_CYCLES = 3
_COLDBOOT_CYCLES = 3
_REBOOT_CYCLES = 1

# Ports and LLDP neighbors can take a while to come back after a warmboot,
# crash or reboot (pre- and postchecks). Recheck every 10 s for ~60 s.
_CHECK_RETRY_COUNT = 6
_CHECK_RETRY_DELAY_S = 10.0

# After an agent warmboot some platforms (seen on the KO3 peer) restart bgpd
# and openr, which stay "activating" for 20+ s. The systemctl pre/postcheck
# rechecks every 10 s for ~2 min, and each service must have been active for
# 30 s so a crash-looping service that is only briefly active still fails.
_SYSTEMCTL_RETRY_COUNT = 12
_SYSTEMCTL_MIN_ACTIVE_S = 30

# Settle time after a crash / cold boot, and after a reboot + undrain.
_SETTLE_S = 180
_REBOOT_SETTLE_S = 300
_REBOOT_AGENT_CONVERGENCE_TIMEOUT_S = 900

_BED_NAME_RE = re.compile(r"^[A-Z0-9][A-Z0-9_]*$")

# Critical services on a single-ASIC NetOS switch with split agents. Dual-ASIC
# platforms also run "fboss_hw_agent@1"; add it in their bed file.
SINGLE_ASIC_SYSTEMCTL_SERVICES: tuple[str, ...] = (
    "fboss_sw_agent",
    "fboss_hw_agent@0",
    "bgpd",
    "fsdb",
    "qsfp_service",
    "openr",
)

TriggerStages = t.Callable[[dict[str, t.Any]], list[Stage]]


@dataclass(frozen=True)
class SpeedFlipBed:
    """A two-switch speed-flip bed.

    ``dut_ports`` and ``peer_ports`` are the two links, in link order:
    ``dut_ports[i]`` is cabled to ``peer_ports[i]``. Normally these are the
    ``/1`` and ``/5`` subports of one dual cage, ``/1`` first; in the
    mixed-speed cases (SPDF_013-016) link 0 takes the first speed and link 1
    the second. Speed changes, crashes and reboots run on the DUT; the peer
    follows every speed change so both ends of a link stay at the same speed.
    """

    # Upper-case bed name, e.g. "W800_BACT". Used in the config, test case
    # and speed-patcher names.
    name: str
    dut: str
    peer: str
    dut_ports: tuple[str, str]
    peer_ports: tuple[str, str]
    # Speed the links run at with no speed patcher applied (check with
    # ``fboss2 show port <port>`` on both switches).
    baseline_speed_gbps: int
    # Speeds both switches support on these ports. Cases that need any other
    # speed are left out of the config.
    supported_speeds_gbps: frozenset[int] = field(
        default_factory=lambda: frozenset({100, 200, 400})
    )
    # Undrain the DUT after the SPDF_039/040 reboots (a reboot leaves it
    # drained). Turn off on beds without an on-box drainer.
    undrain_after_reboot: bool = True
    # Services the systemctl pre/postcheck expects active on both switches.
    # The check's default list includes "fboss_hw_agent@1", which errors on
    # single-ASIC switches, so the list is always passed explicitly.
    systemctl_services: tuple[str, ...] = SINGLE_ASIC_SYSTEMCTL_SERVICES
    # SPDF_041 links A-F, as (cage 1 /1, cage 1 /5, cage 2 /1, cage 2 /5,
    # cage 3 /1, cage 3 /5) on each switch; ``churn_dut_ports[i]`` is cabled
    # to ``churn_peer_ports[i]``. Empty = no SPDF_041. Needs a 400G default
    # speed and 800G support.
    churn_dut_ports: tuple[str, ...] = ()
    churn_peer_ports: tuple[str, ...] = ()
    # Processes whose cores the core-dump snapshot check ignores, for known
    # bed-specific crashes unrelated to speed flips (cite the bug task in the
    # bed file). Cores from every other process still fail the case.
    ignored_core_processes: tuple[str, ...] = ()
    basset_pool: str = "dne.test"

    def __post_init__(self) -> None:
        if not _BED_NAME_RE.match(self.name):
            raise ValueError(
                f"Bed name {self.name!r} must be upper-case letters, digits and _"
            )
        if self.dut == self.peer:
            raise ValueError("DUT and peer must be different switches")
        for role, ports in (("dut", self.dut_ports), ("peer", self.peer_ports)):
            if len(ports) != 2 or ports[0] == ports[1]:
                raise ValueError(f"{role}_ports must be two different ports: {ports}")
        for speed, what in (
            (self.baseline_speed_gbps, "baseline_speed_gbps"),
            (CASE_HOME_SPEED_GBPS, "the case starting speed"),
        ):
            if speed not in self.supported_speeds_gbps:
                raise ValueError(
                    f"{what} ({speed}G) is not in supported_speeds_gbps "
                    f"{sorted(self.supported_speeds_gbps)}"
                )
        if SUBSUMING_SPEED_GBPS in self.supported_speeds_gbps:
            for role, ports in (("dut", self.dut_ports), ("peer", self.peer_ports)):
                _check_dual_cage(role, ports)
        if self.churn_dut_ports or self.churn_peer_ports:
            self._check_churn_ports()

    def _check_churn_ports(self) -> None:
        for role, ports in (
            ("churn_dut", self.churn_dut_ports),
            ("churn_peer", self.churn_peer_ports),
        ):
            if len(ports) != 6:
                raise ValueError(f"{role}_ports must be six ports: {ports}")
            cages = [_check_dual_cage(role, ports[i : i + 2]) for i in (0, 2, 4)]
            if len(set(cages)) != 3:
                raise ValueError(f"{role}_ports must be three different cages")
        if self.baseline_speed_gbps != CHURN_HOME_SPEED_GBPS:
            raise ValueError(
                f"SPDF_041 needs a {CHURN_HOME_SPEED_GBPS}G default speed, "
                f"not {self.baseline_speed_gbps}G"
            )
        if SUBSUMING_SPEED_GBPS not in self.supported_speeds_gbps:
            raise ValueError(f"SPDF_041 needs {SUBSUMING_SPEED_GBPS}G support")

    @property
    def patcher_prefix(self) -> str:
        """Prefix of every speed patcher this bed's config registers."""
        return f"change_speed_test_{self.name.lower()}_"

    @property
    def endpoints(self) -> dict[str, list[str]]:
        return {self.dut: list(self.dut_ports), self.peer: list(self.peer_ports)}

    @property
    def churn_endpoints(self) -> dict[str, list[str]]:
        return {
            self.dut: list(self.churn_dut_ports),
            self.peer: list(self.churn_peer_ports),
        }

    @property
    def device_regexes(self) -> list[str]:
        """Exact-match device regexes for both switches."""
        return [f"^{re.escape(self.dut)}$", f"^{re.escape(self.peer)}$"]

    @property
    def interface_entries(self) -> list[dict[str, str]]:
        """Every bed port as ``{switch_name, interface_name}``."""
        return _interface_entries(self.endpoints)

    def link_endpoints(self, links: t.Iterable[int]) -> dict[str, list[str]]:
        """Both ends of the given links, as ``{switch: [ports]}``."""
        selected = sorted(set(links))
        return {
            self.dut: [self.dut_ports[link] for link in selected],
            self.peer: [self.peer_ports[link] for link in selected],
        }


def _check_dual_cage(role: str, ports: t.Sequence[str]) -> str:
    """Check ``ports`` are the /1 and /5 of one cage; return the cage."""
    cage, first = ports[0].rsplit("/", 1)
    if first != "1" or ports[1] != f"{cage}/5":
        raise ValueError(
            f"{role} ports {tuple(ports)} must be the /1 and /5 of one cage "
            f"(800G runs on /1 and subsumes /5)"
        )
    return cage


def _interface_entries(endpoints: dict[str, list[str]]) -> list[dict[str, str]]:
    return [
        {"switch_name": hostname, "interface_name": port}
        for hostname, ports in endpoints.items()
        for port in ports
    ]


class _StatefulCase(t.NamedTuple):
    """A flip from one explicit per-link state to another and back."""

    utp_id: str
    name_suffix: str
    initial_speeds: tuple[int, int]
    # None = link 1 is subsumed (link 0 at 800G): no patcher, expected down.
    target_speeds: tuple[int, int | None]
    # Intermediate target states, applied in order, when one patcher per
    # state cannot reach the target directly (e.g. 2x100G -> 200G+400G goes
    # through 2x200G). Each entry is (link 0 speed, link 1 speed); None leaves
    # that link unchanged.
    target_transition_speeds: tuple[tuple[int | None, int | None], ...] | None = None

    def speeds(self) -> set[int]:
        used = set(self.initial_speeds)
        for state in (self.target_speeds, *(self.target_transition_speeds or ())):
            used.update(speed for speed in state if speed is not None)
        return used

    @property
    def subsumes_link1(self) -> bool:
        return self.target_speeds[1] is None


# SPDF_010-016: both links start at an explicit speed state and flip to a
# target state.
_REDUCED_CASES = [
    _StatefulCase("SPD_010", "2X100G_TO_2X200G_REDUCED", (100, 100), (200, 200)),
    _StatefulCase("SPD_011", "2X100G_TO_2X400G_REDUCED", (100, 100), (400, 400)),
    _StatefulCase("SPD_012", "2X200G_TO_2X400G_REDUCED", (200, 200), (400, 400)),
    _StatefulCase(
        "SPD_013",
        "2X100G_TO_200G_400G_REDUCED",
        (100, 100),
        (200, 400),
        target_transition_speeds=((200, 200), (None, 400)),
    ),
    _StatefulCase(
        "SPD_014",
        "2X100G_TO_400G_200G_REDUCED",
        (100, 100),
        (400, 200),
        target_transition_speeds=((200, 200), (400, None)),
    ),
    _StatefulCase("SPD_015", "2X200G_TO_200G_400G_REDUCED", (200, 200), (200, 400)),
    _StatefulCase("SPD_016", "2X200G_TO_400G_200G_REDUCED", (200, 200), (400, 200)),
]

# SPDF_017-021: link 0 to 800G (subsuming link 1) from five start states.
_SUBSUME_CASES = [
    _StatefulCase(utp_id, f"{start}_TO_800G_REDUCED", initial, (800, None))
    for utp_id, start, initial in [
        ("SPD_017", "2X400G", (400, 400)),
        ("SPD_018", "2X200G", (200, 200)),
        ("SPD_019", "2X100G", (100, 100)),
        ("SPD_020", "200G_400G", (200, 400)),
        ("SPD_021", "400G_200G", (400, 200)),
    ]
]


# ---------------------------------------------------------------------------
# Trigger stages (copied from the 51.2T speed-flip module). Each runs on the
# DUT at the current speed, then re-validates the expected port speeds.
# ---------------------------------------------------------------------------


def agent_crash_stages(health_check_params: dict[str, t.Any]) -> list[Stage]:
    """Agent crash, wait for convergence, settle, validate speeds."""
    return [
        create_steps_stage(
            steps=[
                create_service_interruption_step(
                    service=taac_types.Service.AGENT,
                    trigger=taac_types.ServiceInterruptionTrigger.CRASH,
                ),
                create_service_convergence_step(services=[taac_types.Service.AGENT]),
                create_longevity_step(duration=_SETTLE_S),
                create_port_speed_validation_step(health_check_params),
            ]
        )
    ]


def coop_crash_warmboot_stages(
    health_check_params: dict[str, t.Any],
) -> list[Stage]:
    """Coop crash, settle, agent warmboot, validate speeds."""
    return [
        create_steps_stage(
            steps=[
                create_service_interruption_step(
                    service=taac_types.Service.COOP,
                    trigger=taac_types.ServiceInterruptionTrigger.CRASH,
                ),
                create_service_convergence_step(services=[taac_types.Service.AGENT]),
                create_longevity_step(duration=_SETTLE_S),
                create_service_interruption_step(
                    service=taac_types.Service.AGENT,
                    trigger=taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
                ),
                create_service_convergence_step(services=[taac_types.Service.AGENT]),
                create_port_speed_validation_step(health_check_params),
            ]
        )
    ]


def agent_coldboot_stages(
    health_check_params: dict[str, t.Any],
) -> list[Stage]:
    """Agent restart with the cold-boot marker, settle, validate speeds."""
    return [
        create_steps_stage(
            steps=[
                create_service_interruption_step(
                    service=taac_types.Service.AGENT,
                    trigger=taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
                    create_cold_boot_file=True,
                ),
                create_service_convergence_step(services=[taac_types.Service.AGENT]),
                create_longevity_step(duration=_SETTLE_S),
                create_port_speed_validation_step(health_check_params),
            ]
        )
    ]


def reboot_stages(
    trigger: taac_types.SystemRebootTrigger, undrain: bool
) -> TriggerStages:
    """Reboot the DUT, wait for the agent, optionally undrain, validate."""

    def build(health_check_params: dict[str, t.Any]) -> list[Stage]:
        steps: list[taac_types.Step] = [
            create_system_reboot_step(trigger=trigger),
            # The local drainer needs the FBOSS services up, so wait for the
            # agent before undraining.
            create_service_convergence_step(
                services=[taac_types.Service.AGENT],
                timeout=_REBOOT_AGENT_CONVERGENCE_TIMEOUT_S,
            ),
        ]
        if undrain:
            # A reboot leaves the device drained. Undrain on-box: the default
            # NDS path sends force_undrain without a mode, which the drainer
            # service rejects.
            steps.append(
                create_drain_undrain_step(
                    drain=False,
                    drain_handler=taac_types.DrainHandler.LOCAL_DRAINER,
                )
            )
        steps += [
            create_longevity_step(duration=_REBOOT_SETTLE_S),
            create_port_speed_validation_step(health_check_params),
        ]
        return [create_steps_stage(steps=steps)]

    return build


# ---------------------------------------------------------------------------
# Playbook builders
# ---------------------------------------------------------------------------


def _playbook_name(bed: SpeedFlipBed, utp_id: str, suffix: str) -> str:
    return f"SPEED_FLIP_{bed.name}_{utp_id}_{suffix}"


def _hc_params(bed: SpeedFlipBed, speeds: tuple[int, int | None]) -> dict[str, t.Any]:
    """Expect link i at speeds[i] (None = not checked), on both switches."""
    return {
        hostname: {
            "interfaces": [
                {"interface_name": port, "expected_speed": speed}
                for port, speed in zip(ports, speeds)
                if speed is not None
            ]
        }
        for hostname, ports in bed.endpoints.items()
    }


def _uniform_hc_params(bed: SpeedFlipBed, speed: int) -> dict[str, t.Any]:
    return _hc_params(bed, (speed, speed))


def _state_patchers(
    bed: SpeedFlipBed,
    utp_id: str,
    order: int,
    state_name: str,
    speeds: tuple[int | None, int | None],
) -> list[SpeedFlipPatcherSpec]:
    """One patcher per distinct speed, covering both ends of its links.

    Coop applies (non-reserved) patchers in lexical NAME order, so when two
    stacked patchers set the same port, the one whose name sorts last wins.
    ``order`` (0 = initial state, 1.. = target states in the order they are
    registered) comes right after the case id, so name order always equals
    stacking order whatever the speeds are.
    """
    if not 0 <= order <= 9:
        # Single digit, so "s10" can never sort before "s2".
        raise ValueError(f"Patcher order must be 0-9, got {order}")
    links_by_speed: dict[int, list[int]] = {}
    for link, speed in enumerate(speeds):
        if speed is not None:
            links_by_speed.setdefault(speed, []).append(link)
    return [
        SpeedFlipPatcherSpec(
            name=(
                f"{bed.patcher_prefix}{utp_id.lower()}_s{order}_{state_name}_"
                f"{speed}g_link{'_'.join(str(link) for link in links)}"
            ),
            endpoints=bed.link_endpoints(links),
            speed_in_gbps=speed,
        )
        for speed, links in links_by_speed.items()
    ]


def _health_checks(
    bed: SpeedFlipBed, endpoints: dict[str, list[str]] | None = None
) -> list[taac_types.PointInTimeHealthCheck]:
    """Prechecks and postchecks (the same list, with retries).

    The prechecks retry too: each case's cleanup warmboots the agents, so the
    next case starts while the peer is still restarting its services. The port
    state check covers ``endpoints`` (default: the bed's two links).
    """
    return [
        create_systemctl_active_state_check(
            services_json=list(bed.systemctl_services),
            retry_count=_SYSTEMCTL_RETRY_COUNT,
            retry_delay_seconds=_CHECK_RETRY_DELAY_S,
            retry_delay_multiplier=1.0,
            min_active_seconds=_SYSTEMCTL_MIN_ACTIVE_S,
        ),
        create_lldp_check(
            retry_count=_CHECK_RETRY_COUNT,
            retry_delay_seconds=_CHECK_RETRY_DELAY_S,
            retry_delay_multiplier=1.0,
        ),
        # The bed ports are passed explicitly: TAAC's topology only has links
        # it finds in Skynet circuits, which a new bed may not have yet.
        create_port_state_check(
            additional_interfaces=_interface_entries(endpoints or bed.endpoints),
            retry_count=_CHECK_RETRY_COUNT,
            retry_delay_seconds=_CHECK_RETRY_DELAY_S,
            retry_delay_multiplier=1.0,
        ),
    ]


def _snapshot_checks(
    bed: SpeedFlipBed, endpoints: dict[str, list[str]] | None = None
) -> list[taac_types.SnapshotHealthCheck]:
    return [
        create_port_speed_snapshot_check(
            json_params={"endpoints": endpoints or bed.endpoints},
            pre_snapshot_checkpoint_id="test_case_start",
            post_snapshot_checkpoint_id="test_case_end",
        ),
        create_core_dumps_snapshot_check(
            core_dumps_to_ignore=list(bed.ignored_core_processes) or None,
            core_dump_processes_to_ignore=list(bed.ignored_core_processes) or None,
        ),
    ]


def is_port_speed_validation(step: taac_types.Step) -> bool:
    """Whether ``step`` is a VALIDATION_STEP that runs a PORT_SPEED_CHECK."""
    if step.name != taac_types.StepName.VALIDATION_STEP or not step.input_json:
        return False
    validation = json_to_thrift(step.input_json, taac_types.ValidationInput)
    return any(
        check.name == hc_types.CheckName.PORT_SPEED_CHECK
        for check in validation.point_in_time_checks
    )


def _validate_speeds_on_both_switches(
    bed: SpeedFlipBed, stages: t.Iterable[Stage]
) -> list[Stage]:
    """Run every unscoped port-speed validation on the DUT AND the peer.

    A step with no ``device_regexes`` only runs on the playbook's device (the
    DUT), so the peer's speeds would never be checked mid-test.
    """
    return [
        stage(
            steps=[
                step(device_regexes=bed.device_regexes)
                if not step.device_regexes and is_port_speed_validation(step)
                else step
                for step in stage.steps
            ]
        )
        for stage in stages
    ]


def _repeat_cycles(bed: SpeedFlipBed, playbook: Playbook, cycles: int) -> Playbook:
    """Run ``cycles`` flip cycles inside one test case."""
    return Playbook(
        name=playbook.name,
        prechecks=playbook.prechecks,
        postchecks=playbook.postchecks,
        stages=_validate_speeds_on_both_switches(bed, playbook.stages) * cycles,
        iteration=1,
        snapshot_checks=playbook.snapshot_checks,
        cleanup_steps=playbook.cleanup_steps,
        enabled=playbook.enabled,
    )


def _stateful_playbook(
    bed: SpeedFlipBed,
    case: _StatefulCase,
    trigger_stages: TriggerStages | None = None,
) -> Playbook:
    """Initial state -> target state -> initial state -> bed default speed.

    When the target subsumes link 1, the cycle runs twice: with link 1
    admin-up, then admin-down; link 1 is expected oper-down or removed at the
    target, and back up after the reverse transition in both variants (the
    800G apply/remove rebuilds it from config, which drops the admin-down).
    """
    target_transitions = case.target_transition_speeds or (case.target_speeds,)
    target_patchers = [
        patcher
        for index, speeds in enumerate(target_transitions)
        for patcher in _state_patchers(
            bed, case.utp_id, index + 1, f"target_{index}", speeds
        )
    ]
    initial_params = _hc_params(bed, case.initial_speeds)
    target_params = _hc_params(bed, case.target_speeds)
    link1 = bed.link_endpoints([1]) if case.subsumes_link1 else None
    state_variants = (
        [
            SpeedFlipPortStateVariant("link1_up", initially_up_endpoints=link1),
            SpeedFlipPortStateVariant("link1_down", initially_down_endpoints=link1),
        ]
        if link1
        else None
    )
    return create_speed_flip_test_config_playbook(
        built_playbook=create_stateful_bidirectional_speed_flip_playbook(
            name=_playbook_name(bed, case.utp_id, case.name_suffix),
            initial_patchers=_state_patchers(
                bed, case.utp_id, 0, "initial", case.initial_speeds
            ),
            target_patchers=target_patchers,
            initial_health_check_params=initial_params,
            target_health_check_params=target_params,
            target_port_cage_count=1,
            restored_health_check_params=_uniform_hc_params(
                bed, bed.baseline_speed_gbps
            ),
            target_oper_down_endpoints=link1,
            target_oper_down_may_be_removed=True,
            # 800G apply/remove cold boots and re-creates link 1, so its
            # admin-down is lost: it is expected back up after the reverse.
            target_resets_admin_state=SUBSUMING_SPEED_GBPS in case.target_speeds,
            state_variants=state_variants,
            coldboot_target_patchers=SUBSUMING_SPEED_GBPS in case.target_speeds,
            target_trigger_stages=(
                trigger_stages(target_params) if trigger_stages else None
            ),
            initial_trigger_stages=(
                trigger_stages(initial_params) if trigger_stages else None
            ),
            prechecks=_health_checks(bed),
            postchecks=_health_checks(bed),
        ),
        snapshot_checks=_snapshot_checks(bed),
    )


def _home_flip_playbook(
    bed: SpeedFlipBed,
    utp_id: str,
    suffix: str,
    target_speed: int,
    trigger_stages: TriggerStages | None = None,
) -> Playbook:
    """2x200G -> target -> 2x200G on both links, with optional triggers.

    On a 200G-default bed no patcher is needed for the 200G state, so the
    patcher is only applied for the target speed. On any other bed, a 2x200G
    patcher is applied first and removed at the end, and the links are checked
    back at the bed's default speed.
    """
    if bed.baseline_speed_gbps != CASE_HOME_SPEED_GBPS:
        return _stateful_playbook(
            bed,
            _StatefulCase(
                utp_id,
                suffix,
                (CASE_HOME_SPEED_GBPS, CASE_HOME_SPEED_GBPS),
                (target_speed, target_speed),
            ),
            trigger_stages,
        )
    name = _playbook_name(bed, utp_id, suffix)
    target_params = _uniform_hc_params(bed, target_speed)
    home_params = _uniform_hc_params(bed, CASE_HOME_SPEED_GBPS)
    return create_speed_flip_test_config_playbook(
        built_playbook=create_bidirectional_speed_flip_playbook(
            name=name,
            endpoints=bed.endpoints,
            target_speed_in_gbps=target_speed,
            baseline_health_check_params=home_params,
            target_health_check_params=target_params,
            patcher_name=f"{bed.patcher_prefix}{target_speed}_{utp_id.lower()}",
            target_port_cage_count=1,
            target_trigger_stages=(
                trigger_stages(target_params) if trigger_stages else None
            ),
            baseline_trigger_stages=(
                trigger_stages(home_params) if trigger_stages else None
            ),
            prechecks=_health_checks(bed),
            postchecks=_health_checks(bed),
        ),
        snapshot_checks=_snapshot_checks(bed),
    )


def _churn_state_stage(
    bed: SpeedFlipBed, cage_speeds: tuple[int, int, int], f_down: bool
) -> Stage:
    """Check the SPDF_041 links: each cage at its speed, on both switches.

    A cage at 800G has its /1 up at 800G and its /5 subsumed: down or removed
    from the agent config. Otherwise F (cage 3 /5) is down while admin-down.
    Speeds are checked on the ports that are up.
    """
    up: dict[str, list[tuple[str, int]]] = {}
    subsumed: dict[str, list[str]] = {}
    admin_down: dict[str, list[str]] = {}
    for hostname, ports in bed.churn_endpoints.items():
        for cage, speed in enumerate(cage_speeds):
            primary, secondary = ports[2 * cage], ports[2 * cage + 1]
            up.setdefault(hostname, []).append((primary, speed))
            if speed == SUBSUMING_SPEED_GBPS:
                subsumed.setdefault(hostname, []).append(secondary)
            elif f_down and cage == 2:
                admin_down.setdefault(hostname, []).append(secondary)
            else:
                up[hostname].append((secondary, speed))
    steps = [
        create_verify_port_operational_state_step(
            interfaces=interfaces,
            operational_state=state,
            device_regexes=[f"^{re.escape(hostname)}$"],
            start_traffic=False,
            allow_removed=allow_removed,
        )
        for state, allow_removed, by_host in (
            (True, False, {h: [port for port, _ in e] for h, e in up.items()}),
            (False, False, admin_down),
            (False, True, subsumed),
        )
        for hostname, interfaces in by_host.items()
    ]
    steps.append(
        create_port_speed_validation_step(
            {
                hostname: {
                    "interfaces": [
                        {"interface_name": port, "expected_speed": speed}
                        for port, speed in entries
                    ]
                }
                for hostname, entries in up.items()
            }
        )
    )
    return create_steps_stage(steps=steps)


def _churn_playbook(bed: SpeedFlipBed) -> Playbook:
    """SPDF_041: two overlapping 800G patchers, applied and removed in turn.

    Patcher 1 covers cages 1-3 (A-F), patcher 2 cages 2-3 (C-F); each patches
    only the cage's /1, the /5 is subsumed. Every apply / remove cold boots the
    agents on both switches and is followed by a check of all six links. F
    (cage 3 /5) stays admin-down from before patcher 1 until the end: a cold
    boot that brings cage 3 back to 400G re-creates F admin-up from config, so
    F is disabled again before the check.
    """
    churn = bed.churn_endpoints

    def cages(*indexes: int) -> dict[str, list[str]]:
        return {
            hostname: [ports[2 * i] for i in indexes]
            for hostname, ports in churn.items()
        }

    def patcher(name: str, *indexes: int) -> SpeedFlipPatcherSpec:
        return SpeedFlipPatcherSpec(
            name=f"{bed.patcher_prefix}spd_041_{name}_800g",
            endpoints=cages(*indexes),
            speed_in_gbps=SUBSUMING_SPEED_GBPS,
        )

    patcher_1 = patcher("p1_cages_1_2_3", 0, 1, 2)
    patcher_2 = patcher("p2_cages_2_3", 1, 2)
    f_ports = {hostname: [ports[5]] for hostname, ports in churn.items()}
    applied: set[str] = set()

    def patcher_step(spec: SpeedFlipPatcherSpec, register: bool) -> taac_types.Step:
        return create_register_speed_flip_patcher_step(
            register_patcher=register,
            port_state_change=False,
            patcher_name=spec.name,
            endpoints=spec.endpoints,
            speed_in_gbps=spec.speed_in_gbps,
            target_port_cage_count=len(spec.endpoints[bed.dut]),
            coldboot=True,
        )

    def state(f_down: bool) -> Stage:
        home, target = CHURN_HOME_SPEED_GBPS, SUBSUMING_SPEED_GBPS
        cage_1 = target if patcher_1.name in applied else home
        cages_2_3 = target if applied else home
        return _churn_state_stage(bed, (cage_1, cages_2_3, cages_2_3), f_down)

    def flip(spec: SpeedFlipPatcherSpec, register: bool) -> list[Stage]:
        if register:
            applied.add(spec.name)
        else:
            applied.discard(spec.name)
        stages = [create_steps_stage(steps=[patcher_step(spec, register)])]
        if not applied:
            stages.append(create_steps_stage(steps=set_f(False)))
        return [*stages, state(f_down=True)]

    def set_f(enable: bool) -> list[taac_types.Step]:
        return [
            create_interface_flap_step(
                enable=enable,
                interfaces=ports,
                interface_flap_method=(
                    taac_types.InterfaceFlapMethod.THRIFT_PORT_STATE_CHANGE
                ),
                device_name=hostname,
                start_traffic=False,
            )
            for hostname, ports in f_ports.items()
        ]

    stages = [state(f_down=False), create_steps_stage(steps=set_f(False))]
    stages += [state(f_down=True), *flip(patcher_1, True), *flip(patcher_2, True)]
    for round_index in range(_UTP_CYCLES):
        if round_index:
            stages += flip(patcher_2, True)
        for spec, register in (
            (patcher_1, False),
            (patcher_2, False),
            (patcher_1, True),
            (patcher_2, True),
            (patcher_2, False),
        ):
            stages += flip(spec, register)
    stages += flip(patcher_1, False)
    stages += [create_steps_stage(steps=set_f(True)), state(f_down=False)]

    return create_speed_flip_test_config_playbook(
        built_playbook=Playbook(
            name=_playbook_name(bed, "SPD_041", "400G_TO_800G_SUBSUME_CHURN"),
            stages=_validate_speeds_on_both_switches(bed, stages),
            iteration=1,
            prechecks=_health_checks(bed, churn),
            postchecks=_health_checks(bed, churn),
            cleanup_steps=[
                patcher_step(patcher_2, False),
                patcher_step(patcher_1, False),
                *set_f(True),
            ],
        ),
        snapshot_checks=_snapshot_checks(bed, churn),
    )


class _CaseSpec(t.NamedTuple):
    """One test case: the speeds it needs and how to build it."""

    speeds: frozenset[int]
    build: t.Callable[[], Playbook]


def _case_specs(bed: SpeedFlipBed) -> list[_CaseSpec]:
    """Every case, in UTP order (filtered by speed support afterwards)."""
    home = CASE_HOME_SPEED_GBPS
    microserver_reboot = reboot_stages(
        taac_types.SystemRebootTrigger.BMC_MICROSERVER_ONLY_RESET,
        bed.undrain_after_reboot,
    )
    bmc_reboot = reboot_stages(
        taac_types.SystemRebootTrigger.BMC_POWER_RESET, bed.undrain_after_reboot
    )

    def home_flip(
        utp_id: str,
        suffix: str,
        target: int,
        cycles: int,
        triggers: TriggerStages | None = None,
    ) -> _CaseSpec:
        return _CaseSpec(
            frozenset({home, target}),
            lambda: _repeat_cycles(
                bed, _home_flip_playbook(bed, utp_id, suffix, target, triggers), cycles
            ),
        )

    def stateful(
        case: _StatefulCase, triggers: TriggerStages | None = None
    ) -> _CaseSpec:
        return _CaseSpec(
            frozenset(case.speeds() | {bed.baseline_speed_gbps}),
            lambda: _repeat_cycles(
                bed, _stateful_playbook(bed, case, triggers), _UTP_CYCLES
            ),
        )

    def full_100_400(utp_id: str, suffix: str) -> _StatefulCase:
        return _StatefulCase(utp_id, suffix, (100, 100), (400, 400))

    return [
        # SPDF_001-003: speed change + agent warmboot.
        home_flip("SPD_001", "100G_TO_200G_WARMBOOT", 100, _UTP_CYCLES),
        home_flip("SPD_002", "200G_TO_400G_WARMBOOT", 400, _UTP_CYCLES),
        stateful(full_100_400("SPD_003", "100G_TO_400G_WARMBOOT")),
        # SPDF_004-006: plus an agent crash after each speed change.
        home_flip(
            "SPD_004",
            "100G_TO_200G_AGENT_CRASH",
            100,
            _UTP_CYCLES,
            agent_crash_stages,
        ),
        home_flip(
            "SPD_005",
            "200G_TO_400G_AGENT_CRASH",
            400,
            _UTP_CYCLES,
            agent_crash_stages,
        ),
        stateful(
            full_100_400("SPD_006", "100G_TO_400G_AGENT_CRASH"), agent_crash_stages
        ),
        # SPDF_007-009: plus a Coop crash and agent warmboot after each change.
        home_flip(
            "SPD_007",
            "100G_TO_200G_COOP_CRASH_WARMBOOT",
            100,
            _UTP_CYCLES,
            coop_crash_warmboot_stages,
        ),
        home_flip(
            "SPD_008",
            "200G_TO_400G_COOP_CRASH_WARMBOOT",
            400,
            _UTP_CYCLES,
            coop_crash_warmboot_stages,
        ),
        stateful(
            full_100_400("SPD_009", "100G_TO_400G_COOP_CRASH_WARMBOOT"),
            coop_crash_warmboot_stages,
        ),
        # SPDF_010-016: explicit start state -> target state, agent warmboot.
        *(stateful(case) for case in _REDUCED_CASES),
        # SPDF_017-021: link 0 to 800G and back, link 1 up then down.
        *(stateful(case) for case in _SUBSUME_CASES),
        # SPDF_037/039/040: 200G -> 100G -> 200G with an agent cold boot,
        # microserver reboot or BMC power reset after each speed change.
        home_flip(
            "SPD_037",
            "100G_TO_200G_COLDBOOT",
            100,
            _COLDBOOT_CYCLES,
            agent_coldboot_stages,
        ),
        home_flip(
            "SPD_039",
            "100G_TO_200G_MICROSERVER_REBOOT",
            100,
            _REBOOT_CYCLES,
            microserver_reboot,
        ),
        home_flip(
            "SPD_040",
            "100G_TO_200G_BMC_REBOOT",
            100,
            _REBOOT_CYCLES,
            bmc_reboot,
        ),
        # SPDF_041: overlapping 800G patcher churn on three cages.
        *(
            [
                _CaseSpec(
                    frozenset({CHURN_HOME_SPEED_GBPS, SUBSUMING_SPEED_GBPS}),
                    lambda: _churn_playbook(bed),
                )
            ]
            if bed.churn_dut_ports
            else []
        ),
    ]


def build_generic_speed_flip_test_config(bed: SpeedFlipBed) -> TestConfig:
    """Build the no-IXIA speed-flip TestConfig for one two-switch bed.

    Cases that need a speed outside ``bed.supported_speeds_gbps`` are left out.
    """
    hostnames = [bed.dut, bed.peer]
    remove_leftover_speed_patchers = create_coop_unregister_patchers_task(
        hostnames=hostnames,
        config_names=["agent"],
        regex=f"^{bed.patcher_prefix}",
    )
    return TestConfig(
        name=f"{bed.name}_SPEED_FLIP_TEST_CONFIG",
        basset_pool=bed.basset_pool,
        # Testbed isolation disables every enabled port that is not in TAAC's
        # Skynet-derived topology. On a bed whose circuits are not in FBNet yet
        # that includes the links under test, so always opt out.
        tags=[TESTBED_ISOLATION_BYPASS_TAG],
        endpoints=[
            Endpoint(name=bed.dut, dut=True, ixia_needed=False),
            Endpoint(name=bed.peer, dut=False, ixia_needed=False),
        ],
        # Start from the bed's own config: drop speed patchers a previous
        # aborted run may have left, re-apply, and wait for the agents. Only
        # this bed's patchers (bed.patcher_prefix) are removed.
        setup_tasks=[
            remove_leftover_speed_patchers,
            create_coop_apply_patchers_task(hostnames=hostnames),
            create_wait_for_agent_convergence_task(hostnames=hostnames),
        ],
        teardown_tasks=[remove_leftover_speed_patchers],
        playbooks=[
            spec.build()
            for spec in _case_specs(bed)
            if spec.speeds <= bed.supported_speeds_gbps
        ],
    )
