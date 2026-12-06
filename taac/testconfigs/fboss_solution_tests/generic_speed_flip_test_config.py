# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

"""Platform-generic speed-flip TestConfig builder for two-switch beds.

Builds the 19 automated speed-flip cases (SPDF_001-016, 037, 039, 040) for any
bed made of a DUT and a peer joined by two links, on any platform pair. All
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
)
from taac.stages.stage_definitions import create_steps_stage
from taac.steps.step_definitions import (
    create_drain_undrain_step,
    create_longevity_step,
    create_port_speed_validation_step,
    create_service_convergence_step,
    create_service_interruption_step,
    create_system_reboot_step,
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

    @property
    def patcher_prefix(self) -> str:
        """Prefix of every speed patcher this bed's config registers."""
        return f"change_speed_test_{self.name.lower()}_"

    @property
    def endpoints(self) -> dict[str, list[str]]:
        return {self.dut: list(self.dut_ports), self.peer: list(self.peer_ports)}

    @property
    def device_regexes(self) -> list[str]:
        """Exact-match device regexes for both switches."""
        return [f"^{re.escape(self.dut)}$", f"^{re.escape(self.peer)}$"]

    @property
    def interface_entries(self) -> list[dict[str, str]]:
        """Every bed port as ``{switch_name, interface_name}``."""
        return [
            {"switch_name": hostname, "interface_name": port}
            for hostname, ports in self.endpoints.items()
            for port in ports
        ]

    def link_endpoints(self, links: t.Iterable[int]) -> dict[str, list[str]]:
        """Both ends of the given links, as ``{switch: [ports]}``."""
        selected = sorted(set(links))
        return {
            self.dut: [self.dut_ports[link] for link in selected],
            self.peer: [self.peer_ports[link] for link in selected],
        }


class _StatefulCase(t.NamedTuple):
    """A flip from one explicit per-link state to another and back."""

    utp_id: str
    name_suffix: str
    initial_speeds: tuple[int, int]
    target_speeds: tuple[int, int]
    # Intermediate target states, applied in order, when one patcher per
    # state cannot reach the target directly (e.g. 2x100G -> 200G+400G goes
    # through 2x200G). Each entry is (link 0 speed, link 1 speed); None leaves
    # that link unchanged.
    target_transition_speeds: tuple[tuple[int | None, int | None], ...] | None = None

    def speeds(self) -> set[int]:
        used = set(self.initial_speeds) | set(self.target_speeds)
        for state in self.target_transition_speeds or ():
            used.update(speed for speed in state if speed is not None)
        return used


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


def _hc_params(bed: SpeedFlipBed, speeds: tuple[int, int]) -> dict[str, t.Any]:
    """Expect link i at speeds[i], on both switches."""
    return {
        hostname: {
            "interfaces": [
                {"interface_name": port, "expected_speed": speed}
                for port, speed in zip(ports, speeds)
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


def _health_checks(bed: SpeedFlipBed) -> list[taac_types.PointInTimeHealthCheck]:
    """Prechecks and postchecks (the same list, with retries).

    The prechecks retry too: each case's cleanup warmboots the agents, so the
    next case starts while the peer is still restarting its services.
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
            additional_interfaces=bed.interface_entries,
            retry_count=_CHECK_RETRY_COUNT,
            retry_delay_seconds=_CHECK_RETRY_DELAY_S,
            retry_delay_multiplier=1.0,
        ),
    ]


def _snapshot_checks(bed: SpeedFlipBed) -> list[taac_types.SnapshotHealthCheck]:
    return [
        create_port_speed_snapshot_check(
            json_params={"endpoints": bed.endpoints},
            pre_snapshot_checkpoint_id="test_case_start",
            post_snapshot_checkpoint_id="test_case_end",
        ),
        create_core_dumps_snapshot_check(),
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
    """Initial state -> target state -> initial state -> bed default speed."""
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


class _CaseSpec(t.NamedTuple):
    """One test case: the speeds it needs and how to build it."""

    speeds: frozenset[int]
    build: t.Callable[[], Playbook]


def _case_specs(bed: SpeedFlipBed) -> list[_CaseSpec]:
    """The 19 cases, in UTP order."""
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
