# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe
"""TestConfig + stage builders for port-speed-flip qualification.

Provides ``service_event_stages`` and the speed-flip TestConfig generators used to
qualify port-speed transitions (e.g., 100G <-> 400G) under service interruption /
convergence on multi-DUT topologies.
"""

import json
import typing as t
from dataclasses import dataclass

from ixia.ixia import types as ixia_types
from taac.health_checks.healthcheck_definitions import (
    create_bgp_session_establish_check,
    create_core_dumps_snapshot_check,
    create_drain_state_check,
    create_ixia_packet_loss_check,
    create_ixia_port_stats_check,
    create_lldp_check,
    create_port_speed_snapshot_check,
    create_port_state_check,
    create_systemctl_active_state_check,
)
from taac.playbooks.playbook_definitions import (
    create_bidirectional_speed_flip_playbook,
    create_speed_flip_playbook,
    create_speed_flip_test_config_playbook,
    create_stateful_bidirectional_speed_flip_playbook,
    SpeedFlipPatcherSpec,
    SpeedFlipPortStateVariant,
)
from taac.stages.stage_definitions import create_steps_stage
from taac.steps.step_definitions import (
    create_drain_undrain_step,
    create_fpf_set_interface_admin_step,
    create_longevity_step,
    create_port_speed_validation_step as get_validation_step,
    create_register_speed_flip_patcher_step,
    create_run_task_step,
    create_service_convergence_step,
    create_service_interruption_step,
    create_system_reboot_step,
)
from taac.utils.oss_taac_constants import TAAC_OSS
from taac.task_definitions import (
    create_configure_parallel_bgp_peers_task,
    create_coop_apply_patchers_task,
    create_coop_unregister_patchers_task,
    create_wait_for_agent_convergence_task,
    create_wait_for_bgp_convergence_task,
)
from taac.health_check.health_check import types as hc_types
from taac.test_as_a_config import types as taac_types
from taac.test_as_a_config.types import Endpoint, Playbook, Stage, TestConfig


# Function to create a list of stages for a service event test.
def service_event_stages(health_check_params: t.Dict[str, t.Any]) -> t.List[Stage]:
    """Returns a list of stages for a service event test."""

    return [
        # Agent Warmboot Stage
        create_steps_stage(
            steps=[
                create_service_interruption_step(
                    service=taac_types.Service.AGENT,
                    trigger=taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
                ),
                create_service_convergence_step(
                    services=[taac_types.Service.AGENT],
                ),
                # Validation Step
                get_validation_step(health_check_params),
            ]
        ),
        # Agent Coldboot Stage
        create_steps_stage(
            steps=[
                create_service_interruption_step(
                    service=taac_types.Service.AGENT,
                    trigger=taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
                    create_cold_boot_file=True,
                ),
                create_service_convergence_step(
                    services=[taac_types.Service.AGENT],
                ),
                create_longevity_step(duration=180),
                get_validation_step(health_check_params),
            ]
        ),
        # Agent Crash Stage
        create_steps_stage(
            steps=[
                create_service_interruption_step(
                    service=taac_types.Service.AGENT,
                    trigger=taac_types.ServiceInterruptionTrigger.CRASH,
                ),
                create_service_convergence_step(
                    services=[taac_types.Service.AGENT],
                ),
                create_longevity_step(duration=180),
                get_validation_step(health_check_params),
            ]
        ),
        # Coop Crash + Warmboot Stage
        create_steps_stage(
            steps=[
                create_service_interruption_step(
                    service=taac_types.Service.COOP,
                    trigger=taac_types.ServiceInterruptionTrigger.CRASH,
                ),
                create_service_convergence_step(
                    services=[taac_types.Service.AGENT],
                ),
                create_longevity_step(duration=180),
                create_service_interruption_step(
                    service=taac_types.Service.AGENT,
                    trigger=taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
                ),
                create_service_convergence_step(
                    services=[taac_types.Service.AGENT],
                ),
                get_validation_step(health_check_params),
            ]
        ),
    ]


def agent_crash_stages(
    health_check_params: t.Dict[str, t.Any],
) -> t.List[Stage]:
    """Build the agent-crash trigger and target-speed validation stage."""
    return [
        create_steps_stage(
            steps=[
                create_service_interruption_step(
                    service=taac_types.Service.AGENT,
                    trigger=taac_types.ServiceInterruptionTrigger.CRASH,
                ),
                create_service_convergence_step(
                    services=[taac_types.Service.AGENT],
                ),
                create_longevity_step(duration=180),
                get_validation_step(health_check_params),
            ]
        )
    ]


def coop_crash_warmboot_stages(
    health_check_params: t.Dict[str, t.Any],
) -> t.List[Stage]:
    """Build the Coop-crash, agent-warmboot, and speed-validation stage."""
    return [
        create_steps_stage(
            steps=[
                create_service_interruption_step(
                    service=taac_types.Service.COOP,
                    trigger=taac_types.ServiceInterruptionTrigger.CRASH,
                ),
                create_service_convergence_step(
                    services=[taac_types.Service.AGENT],
                ),
                create_longevity_step(duration=180),
                create_service_interruption_step(
                    service=taac_types.Service.AGENT,
                    trigger=taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
                ),
                create_service_convergence_step(
                    services=[taac_types.Service.AGENT],
                ),
                get_validation_step(health_check_params),
            ]
        )
    ]


def agent_coldboot_stages(
    health_check_params: t.Dict[str, t.Any],
) -> t.List[Stage]:
    """Build the agent cold boot trigger and speed-validation stage.

    Restarts the agent with the cold-boot marker (the hardware is
    reprogrammed from scratch), waits for it to converge, settles and
    validates the ports are still at the expected speed.
    """
    return [
        create_steps_stage(
            steps=[
                create_service_interruption_step(
                    service=taac_types.Service.AGENT,
                    trigger=taac_types.ServiceInterruptionTrigger.SYSTEMCTL_RESTART,
                    create_cold_boot_file=True,
                ),
                create_service_convergence_step(
                    services=[taac_types.Service.AGENT],
                ),
                create_longevity_step(duration=180),
                get_validation_step(health_check_params),
            ]
        )
    ]


_SPEED_FLIP_REBOOT_AGENT_CONVERGENCE_TIMEOUT_S = 900


def _reboot_undrain_stages(
    health_check_params: t.Dict[str, t.Any],
    trigger: taac_types.SystemRebootTrigger,
) -> t.List[Stage]:
    """Trigger stages that validate a speed flip across a system reboot.

    Reboots the device (microserver-only or full BMC power reset), waits for
    agent convergence, undrains it (a reboot leaves the device drained),
    settles, and validates the flipped ports are at the target speed. Used as
    a ``trigger_stage_builder`` override on SpeedFlipPlaybook in place of the
    default agent-restart-based ``service_event_stages``.
    """
    return [
        create_steps_stage(
            steps=[
                create_system_reboot_step(trigger=trigger),
                # The local drainer needs the FBOSS services up (it writes
                # /dev/shm/fboss), so wait for the agent before undraining.
                create_service_convergence_step(
                    services=[taac_types.Service.AGENT],
                    timeout=_SPEED_FLIP_REBOOT_AGENT_CONVERGENCE_TIMEOUT_S,
                ),
                # A reboot leaves the device drained; undrain before validating.
                # Undrain on-box: the default NDS path sends force_undrain
                # without a mode, which the drainer service now rejects.
                create_drain_undrain_step(
                    drain=False,
                    drain_handler=taac_types.DrainHandler.LOCAL_DRAINER,
                ),
                # Settle: convergence can complete before traffic fully restores.
                create_longevity_step(duration=300),
                get_validation_step(health_check_params),
            ]
        ),
    ]


def microserver_reboot_undrain_stages(
    health_check_params: t.Dict[str, t.Any],
) -> t.List[Stage]:
    """Microserver-only reboot (wedge_power.sh reset -s) + undrain + validate."""
    return _reboot_undrain_stages(
        health_check_params,
        taac_types.SystemRebootTrigger.BMC_MICROSERVER_ONLY_RESET,
    )


def bmc_reboot_undrain_stages(
    health_check_params: t.Dict[str, t.Any],
) -> t.List[Stage]:
    """Full BMC power reset (wedge_power.sh reset) + undrain + validate."""
    return _reboot_undrain_stages(
        health_check_params,
        taac_types.SystemRebootTrigger.BMC_POWER_RESET,
    )


@dataclass
class Circuit:
    """One physical link (subport) exercised by a speed-flip test.

    ``a_end`` is the DUT side (where patchers, reboots and admin-down run);
    ``z_end`` is the peer side of the same link. Both ends flip together, since a
    link's two ends must run at the same speed. A "cage" is the interface minus
    its trailing subport (``eth1/17/1`` and ``eth1/17/5`` -> cage ``eth1/17``);
    subport ``/1`` is the primary (goes to the target speed, subsuming its mate)
    and ``/5`` is the subsumable subport.
    """

    a_end_device_name: str
    a_end_interface_name: str
    z_end_device_name: str
    z_end_interface_name: str


def _cage_base(interface_name: str) -> str:
    """Cage base = interface minus trailing subport (eth1/17/1 -> eth1/17)."""
    return interface_name.rsplit("/", 1)[0]


def _subport(interface_name: str) -> str:
    """Trailing subport id (eth1/17/1 -> '1')."""
    return interface_name.rsplit("/", 1)[1]


def _speed_flip_hc_params(
    ports_by_device: t.Dict[str, t.List[str]], expected_speed_gbps: int
) -> t.Dict[str, t.Any]:
    """Build health_check_params validating each given port at a speed."""
    return {
        device: {
            "interfaces": [
                {"interface_name": port, "expected_speed": expected_speed_gbps}
                for port in ports
            ]
        }
        for device, ports in ports_by_device.items()
    }


def _circuit_endpoints(circuits: t.List[Circuit]) -> t.Dict[str, t.List[str]]:
    """Collapse circuits into an {device: [interfaces]} map covering BOTH ends."""
    endpoints: t.Dict[str, t.List[str]] = {}
    for circuit in circuits:
        endpoints.setdefault(circuit.a_end_device_name, []).append(
            circuit.a_end_interface_name
        )
        endpoints.setdefault(circuit.z_end_device_name, []).append(
            circuit.z_end_interface_name
        )
    return endpoints


def build_speed_flip_subsume_churn_playbook(
    playbook_name: str,
    circuit_info: t.List[Circuit],
    baseline_speed_gbps: int = 400,
    target_speed_gbps: int = 800,
    churn_iterations: int = 1,
) -> Playbook:
    """SPD_041: multi-patcher 400G<->800G subsume churn on 51T.

    ``circuit_info`` must contain exactly 6 circuits = 3 dual cages x 2 subports.
    Per cage, subport ``/1`` is the primary (-> target_speed_gbps, subsumes its
    mate) and ``/5`` is the subsumable subport. Cages are ordered by a_end cage
    base -> the spec's A-F: A=cage_1 /1, B=cage_1 /5, C=cage_2 /1, D=cage_2 /5,
    E=cage_3 /1, F=cage_3 /5. Both a_end (DUT) and z_end (peer) ends flip.

    Two named patchers overlap on C,D,E,F:
    - churn_patcher_1 = all 3 cages (A-F)
    - churn_patcher_2 = cages 2 & 3 (C,D,E,F)

    Sequence (each register/unregister step warmboots the agent):
      0. Precheck: assert all 6 circuits (both ends) at baseline_speed_gbps (400G).
      1. Register churn_patcher_1 (A-F -> 800G). B,D up initially, subsumed by the
         flip. Validate primaries at 800G.
      2. Force F (cage_3 /5) admin-down on the DUT, then register churn_patcher_2
         (C,D,E,F -> 800G). Validate primaries at 800G.
      3. Churn x churn_iterations: remove p1, remove p2, reapply p1, reapply p2,
         remove p2 (each +warmboot, each followed by a primary-speed validation).
         A primary expects target_speed_gbps only while a patcher covers its cage.

    Asserts: exactly 6 circuits; exactly 3 distinct a_end cages; exactly 3
    distinct z_end cages. The all-at-400G check is enforced at runtime (step 0).

    NOTE (review): create_fpf_set_interface_admin_step downs F on the DUT (a_end)
    only; the z_end side of F is not admin-downed by this builder.
    """
    if churn_iterations < 1:
        # With 0 cycles, churn_patcher_2 stays registered at the end.
        raise ValueError(
            f"SPD_041 subsume churn requires churn_iterations >= 1; "
            f"got {churn_iterations}."
        )
    if len(circuit_info) != 6:
        raise ValueError(
            f"SPD_041 subsume churn requires exactly 6 circuits "
            f"(3 dual cages x 2 subports); got {len(circuit_info)}."
        )
    a_cages = {_cage_base(c.a_end_interface_name) for c in circuit_info}
    z_cages = {_cage_base(c.z_end_interface_name) for c in circuit_info}
    if len(a_cages) != 3:
        raise ValueError(
            f"SPD_041 requires exactly 3 a_end cages; got {len(a_cages)}: "
            f"{sorted(a_cages)}."
        )
    if len(z_cages) != 3:
        raise ValueError(
            f"SPD_041 requires exactly 3 z_end cages; got {len(z_cages)}: "
            f"{sorted(z_cages)}."
        )

    patcher1_name = "churn_patcher_1"
    patcher2_name = "churn_patcher_2"

    # Order cages deterministically by a_end cage base -> cage_1, cage_2, cage_3.
    cages_by_base: t.Dict[str, t.List[Circuit]] = {}
    for circuit in circuit_info:
        cages_by_base.setdefault(_cage_base(circuit.a_end_interface_name), []).append(
            circuit
        )
    ordered_cages = [cages_by_base[base] for base in sorted(cages_by_base)]

    patcher1_circuits = circuit_info  # A-F
    patcher2_circuits = ordered_cages[1] + ordered_cages[2]  # cages 2 & 3
    primary_circuits = [
        c for c in circuit_info if _subport(c.a_end_interface_name) == "1"
    ]
    # F = subsumable (/5) subport of cage_3, DUT (a_end) side.
    f_circuit = next(
        c for c in ordered_cages[2] if _subport(c.a_end_interface_name) == "5"
    )

    covered_cages = {
        patcher1_name: {_cage_base(c.a_end_interface_name) for c in patcher1_circuits},
        patcher2_name: {_cage_base(c.a_end_interface_name) for c in patcher2_circuits},
    }

    def _primary_hc(registered: t.FrozenSet[str]) -> t.Dict[str, t.Any]:
        flipped = set().union(*(covered_cages[name] for name in registered))
        params: t.Dict[str, t.Any] = {}
        for c in primary_circuits:
            speed = (
                target_speed_gbps
                if _cage_base(c.a_end_interface_name) in flipped
                else baseline_speed_gbps
            )
            for device, port in (
                (c.a_end_device_name, c.a_end_interface_name),
                (c.z_end_device_name, c.z_end_interface_name),
            ):
                params.setdefault(device, {"interfaces": []})["interfaces"].append(
                    {"interface_name": port, "expected_speed": speed}
                )
        return params

    def _patcher_step(
        patcher_name: str,
        circuits: t.List[Circuit],
        register: bool,
        registered: t.FrozenSet[str],
    ) -> Stage:
        # target_port_cage_count = number of a_end cages this patcher covers, so
        # the runtime cage gate passes for this intentionally-3/2-cage test.
        cage_count = len({_cage_base(c.a_end_interface_name) for c in circuits})
        return create_steps_stage(
            steps=[
                create_register_speed_flip_patcher_step(
                    register_patcher=register,
                    port_state_change=False,  # B,D up initially; F handled below
                    patcher_name=patcher_name,
                    endpoints=_circuit_endpoints(circuits),
                    speed_in_gbps=target_speed_gbps,
                    target_port_cage_count=cage_count,
                ),
                get_validation_step(_primary_hc(registered)),
            ]
        )

    stages: t.List[Stage] = []

    # 0. Precheck: all 6 circuits (both ends) at baseline (400G).
    stages.append(
        create_steps_stage(
            steps=[
                get_validation_step(
                    _speed_flip_hc_params(
                        _circuit_endpoints(circuit_info), baseline_speed_gbps
                    )
                )
            ]
        )
    )

    patcher_circuits = {
        patcher1_name: patcher1_circuits,
        patcher2_name: patcher2_circuits,
    }
    churn = [
        (patcher1_name, False),
        (patcher2_name, False),
        (patcher1_name, True),
        (patcher2_name, True),
        (patcher2_name, False),
    ]
    run_order = [(patcher1_name, True), (patcher2_name, True)]
    run_order += churn * churn_iterations
    registered: t.FrozenSet[str] = frozenset()
    for index, (patcher_name, register) in enumerate(run_order):
        if index == 1:
            # 2. Force F down (DUT a_end), then churn_patcher_2 (C,D,E,F) -> 800G.
            stages.append(
                create_steps_stage(
                    steps=[
                        create_fpf_set_interface_admin_step(
                            interfaces=[f_circuit.a_end_interface_name],
                            enable=False,
                            skip_missing=TAAC_OSS,
                        ),
                    ]
                )
            )
        if register:
            registered = registered | {patcher_name}
        else:
            registered = registered - {patcher_name}
        stages.append(
            _patcher_step(
                patcher_name, patcher_circuits[patcher_name], register, registered
            )
        )

    # Restore: remove p1 and bring F up, so the start-versus-end speed check passes.
    stages.append(
        create_steps_stage(
            steps=[
                create_register_speed_flip_patcher_step(
                    register_patcher=False,
                    port_state_change=False,
                    patcher_name=patcher1_name,
                    endpoints=_circuit_endpoints(patcher1_circuits),
                    speed_in_gbps=target_speed_gbps,
                    target_port_cage_count=len(ordered_cages),
                ),
                create_fpf_set_interface_admin_step(
                    interfaces=[f_circuit.a_end_interface_name],
                    enable=True,
                    skip_missing=TAAC_OSS,
                ),
                get_validation_step(
                    _speed_flip_hc_params(
                        _circuit_endpoints(circuit_info), baseline_speed_gbps
                    )
                ),
            ]
        )
    )

    return create_speed_flip_playbook(
        name=playbook_name,
        stages=stages,
        iteration=1,
    )


def build_subsume_churn_test_config(
    test_config_name: str,
    playbook_name: str,
    circuit_info: t.List[Circuit],
    churn_iterations: int = 1,
) -> TestConfig:
    """Wrap the SPD_041 subsume-churn playbook into a runnable TestConfig."""
    churn_playbook = build_speed_flip_subsume_churn_playbook(
        playbook_name=playbook_name,
        circuit_info=circuit_info,
        churn_iterations=churn_iterations,
    )
    endpoints = _circuit_endpoints(circuit_info)
    dut_device = circuit_info[0].a_end_device_name
    snapshot_checks = [
        create_port_speed_snapshot_check(
            json_params={"endpoints": endpoints},
            pre_snapshot_checkpoint_id="test_case_start",
            post_snapshot_checkpoint_id="test_case_end",
        ),
    ]
    wrapped = create_speed_flip_test_config_playbook(
        built_playbook=churn_playbook,
        snapshot_checks=snapshot_checks,
    )
    return TestConfig(
        name=test_config_name,
        basset_pool="dne.test",
        endpoints=[
            Endpoint(name=device, dut=(device == dut_device)) for device in endpoints
        ],
        playbooks=[wrapped],
    )


@dataclass
class SpeedTransitionStage:
    """
    Represents a single stage in a speed flip scenario.

    Each stage defines:
    - endpoints (hostname -> ports mapping) to change
    - speed to change them to
    - patcher name
    - boolean for change port state to DOWN
    - target_port_cage_count: minimum dual-cage ports required per device
    """

    endpoints: t.Dict[str, t.List[str]]
    speed_in_gbps: int
    patcher_name: str
    port_state_change: bool = False
    # Minimum number of distinct dual-cage ports each device in `endpoints` must
    # supply. Enforced at test runtime by RegisterSpeedFlipPatcherStep — the onus
    # is on the POC configuring/running the test to provide at least this many
    # cages per device (spec calls for 4). NOTE: the existing configs below still
    # supply 1 cage and will fail this runtime gate until expanded to 4.
    target_port_cage_count: int = 4

    def __post_init__(self):
        """Validate that inputs are correct"""
        if not self.endpoints:
            raise ValueError("endpoints cannot be empty")
        if self.speed_in_gbps <= 0:
            raise ValueError("speed_in_gbps must be positive")


@dataclass
class SpeedFlipPlaybook:
    """
    Complete configuration for a speed flip test playbook

    Each playbook defines:
    - stages: List of SpeedTransitionStages
    - Device HealthCheck Parameters
    - Playbook Name
    - Number of iteration

    Significance of stages:
    For a scenario 200G -> 400G:

    Stage 1:
        Apply patcher 100G to 200G

    Stage 2:
        Apply patcher 200G to 400G

    List of SpeedTransitionStages are required because each stage might require change in endpoint and ports due to platform rule

    CRITICAL ORDERING GUARANTEES:
    1. Patcher Registration Stges: Execute in the order
    """

    stages: t.List[SpeedTransitionStage]
    health_check_params: t.Dict[str, t.Any]
    playbook_name: str
    number_of_iterations: int = 1
    # Optional override for the playbook's "trigger" phase (Phase 2). When None,
    # the default agent-restart-based `service_event_stages` (warmboot + coldboot
    # + agent-crash + coop-crash) is used. Set to e.g.
    # `microserver_reboot_undrain_stages` / `bmc_reboot_undrain_stages` to instead
    # validate the flip across a system reboot (reboot + undrain + validate).
    trigger_stage_builder: t.Optional[
        t.Callable[[t.Dict[str, t.Any]], t.List[Stage]]
    ] = None

    def __post_init__(self) -> None:
        """"""
        if not self.stages:
            raise ValueError("At least one stage is required")

        if not self.health_check_params:
            raise ValueError("Health Check parameters cannot be empty")

    def build_playbook(self) -> Playbook:
        """
        Build a TAAC Playbook from this configuration

        Playbook Structure (GUARANTEED ORDER):
        1. Patcher Registration Stages (in order: A, B, C)
        2. Service Event Stages
        3. Patcher Unregistration Stages (in REVERSE order: C, B, A)

        Returns:
            A TAAC Playbook ready to execute
        """

        taac_stages = []

        """
        PHASE 1: PATHCER REGISTRATION STAGES
        Execute in forward order
        """
        for transition_stage in self.stages:
            step = create_register_speed_flip_patcher_step(
                register_patcher=True,
                port_state_change=transition_stage.port_state_change,
                patcher_name=transition_stage.patcher_name,
                endpoints=transition_stage.endpoints,
                speed_in_gbps=transition_stage.speed_in_gbps,
                target_port_cage_count=transition_stage.target_port_cage_count,
            )

            taac_stage = create_steps_stage(steps=[step])
            taac_stages.append(taac_stage)

        """
        PHASE 2: SERVICE EVENT STAGES
        """
        trigger_builder = self.trigger_stage_builder or service_event_stages
        taac_stages.extend(trigger_builder(self.health_check_params))

        """
        PHASE 3: PATHCER UNREGISTRATION STAGES
        Execute in REVERSE order
        This ensures LIFO: Last registered patcher is unregistered first
        """

        for transition_stage in reversed(self.stages):
            step = create_register_speed_flip_patcher_step(
                register_patcher=False,
                port_state_change=transition_stage.port_state_change,
                patcher_name=transition_stage.patcher_name,
                endpoints=transition_stage.endpoints,
                speed_in_gbps=transition_stage.speed_in_gbps,
                target_port_cage_count=transition_stage.target_port_cage_count,
            )

            taac_stage = create_steps_stage(steps=[step])
            taac_stages.append(taac_stage)

        # Create the Playbook with all stages in order
        return create_speed_flip_playbook(
            name=self.playbook_name,
            stages=taac_stages,
            iteration=self.number_of_iterations,
        )


@dataclass
class SpeedFlipTestConfig:
    """
    Create a TestConfig with multiple Speed Flip Playbooks

    Each Test Config defines:
    - playbook: List of SpeedFlipPlaybook
    - Snapshot Health Check params
    - Test Config Name
    - Endpoints: All endpoint devices for this test with first one being DUT device
    """

    playbooks: t.List[SpeedFlipPlaybook]
    snapshot_health_check_params: t.Dict[str, t.Any]
    test_config_name: str
    endpoints: t.List[str]

    def __post_init__(self) -> None:
        """Validate configuration"""
        if not self.playbooks:
            raise ValueError("At least one SpeedFlipPlaybook is required")
        if not self.endpoints:
            raise ValueError("At least one endpoint is required")
        if not self.snapshot_health_check_params:
            raise ValueError("snapshot_health_check_params cannot be empty")
        if not self.test_config_name:
            raise ValueError("test_config_name cannot be empty")

    def build_test_config(self):
        """
        Build a TAAC TestConfig

        Returns:
            A TAAC TestConfig to execute
        """
        # Get the first hostname as the DUT device
        dut_device = next(iter(self.endpoints))

        test_endpoints = [
            Endpoint(name=hostname, dut=(hostname == dut_device))
            for hostname in self.endpoints
        ]

        # Explicit checkpoint IDs prevent stage-level checkpointing
        snapshot_checks = [
            create_port_speed_snapshot_check(
                json_params={"endpoints": self.snapshot_health_check_params},
                pre_snapshot_checkpoint_id="test_case_start",
                post_snapshot_checkpoint_id="test_case_end",
            ),
        ]

        taac_playbooks = []

        for playbook in self.playbooks:
            built_playbook = playbook.build_playbook()
            built_playbook = create_speed_flip_test_config_playbook(
                built_playbook=built_playbook,
                snapshot_checks=snapshot_checks,
            )
            taac_playbooks.append(built_playbook)

        test_config = TestConfig(
            name=self.test_config_name,
            basset_pool="dne.test",
            endpoints=test_endpoints,
            # Deprecated - define at playbook level
            playbooks=taac_playbooks,
        )

        return test_config


# Host-agnostic transition specs shared by the two 51T configs above, keyed by
# subport: (name_suffix, stages [(gbps, subports)], expected {subport: gbps},
# trigger_stage_builder, down_only). Extracted 1:1 from the literals -- including
# 100G_TO_400G, whose upstream body stages only 100G and expects 100G.
SPEED_FLIP_51T_TRANSITIONS = [
    (
        "100G_TO_200G",
        [(100, ("1", "5")), (200, ("1", "5"))],
        {"1": 200, "5": 200},
        None,
        False,
    ),
    (
        "100G_TO_200G_MICROSERVER_REBOOT",
        [(100, ("1", "5")), (200, ("1", "5"))],
        {"1": 200, "5": 200},
        microserver_reboot_undrain_stages,
        True,
    ),
    (
        "100G_TO_200G_BMC_REBOOT",
        [(100, ("1", "5")), (200, ("1", "5"))],
        {"1": 200, "5": 200},
        bmc_reboot_undrain_stages,
        True,
    ),
    ("100G_TO_400G", [(100, ("1", "5"))], {"1": 100, "5": 100}, None, False),
    (
        "100G_TO_200G/400G",
        [(100, ("1", "5")), (200, ("1", "5")), (400, ("5",))],
        {"1": 200, "5": 400},
        None,
        False,
    ),
    (
        "100G_TO_400G/200G",
        [(100, ("1", "5")), (200, ("1", "5")), (400, ("1",))],
        {"1": 400, "5": 200},
        None,
        False,
    ),
    ("100G_TO_800G", [(100, ("1", "5")), (800, ("1",))], {"1": 800}, None, False),
    ("200G_TO_400G", [(200, ("1", "5"))], {"1": 200, "5": 200}, None, False),
    ("200G_TO_200G/400G", [(200, ("1",))], {"1": 200, "5": 400}, None, False),
    ("200G_TO_400G/200G", [(200, ("5",))], {"1": 400, "5": 200}, None, False),
    ("200G_TO_800G", [(200, ("1", "5")), (800, ("1",))], {"1": 800}, None, False),
    ("200G/400G_TO_800G", [(200, ("1",)), (800, ("1",))], {"1": 800}, None, False),
    ("400G/200G_TO_800G", [(200, ("5",)), (800, ("1",))], {"1": 800}, None, False),
    ("400G_TO_800G", [(800, ("1",))], {"1": 800}, None, False),
]


def build_two_device_speed_flip_test_config(
    test_config_name: str,
    dut_device_name: str,
    peer_device_name: str,
    cage_pairs: t.List[t.Tuple[str, str]],
    port_state_change: bool,
    transitions=None,
    number_of_iterations: int = 10,
) -> TestConfig:
    """The 51T speed-flip suite for a DUT/peer pair, derived from cage pairs.

    Same playbooks as the hand-written SPEED_FLIP_51T_TEST_PORTS_{DOWN,UP}
    configs, with hosts and cages parameterized and every stage spanning all
    ``cage_pairs`` (the hand-written ones drive one cage and fail the
    target_port_cage_count=4 runtime gate). ``port_state_change`` selects the
    DOWN (True) or UP variant, which also drops the down-only reboot rows.
    """
    if transitions is None:
        transitions = SPEED_FLIP_51T_TRANSITIONS
    direction = "DOWN" if port_state_change else "UP"
    cages = {
        dut_device_name: [d for d, _ in cage_pairs],
        peer_device_name: [p for _, p in cage_pairs],
    }

    def _ports(subports):
        return {
            host: [f"{c}/{sp}" for c in host_cages for sp in subports]
            for host, host_cages in cages.items()
        }

    playbooks = []
    for suffix, stages, expected, trigger, down_only in transitions:
        if down_only and not port_state_change:
            continue
        playbooks.append(
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints=_ports(subports),
                        speed_in_gbps=speed,
                        patcher_name=f"change_speed_test_{speed}",
                        port_state_change=port_state_change,
                    )
                    for speed, subports in stages
                ],
                health_check_params={
                    host: {
                        "interfaces": [
                            {"interface_name": f"{c}/{sp}", "expected_speed": speed}
                            for c in host_cages
                            for sp, speed in sorted(expected.items())
                        ]
                    }
                    for host, host_cages in cages.items()
                },
                playbook_name=(
                    f"SPEED_FLIP_51T_TEST_PORTS_{direction}_{suffix}_PLAYBOOK"
                ),
                number_of_iterations=number_of_iterations,
                trigger_stage_builder=trigger,
            )
        )
    return SpeedFlipTestConfig(
        endpoints=[dut_device_name, peer_device_name],
        test_config_name=test_config_name,
        snapshot_health_check_params={
            host: [f"{c}/{sp}" for c in host_cages for sp in ("1", "5")]
            for host, host_cages in cages.items()
        },
        playbooks=playbooks,
    ).build_test_config()


_SPEED_FLIP_51T_DUT: str = "ssw003.s001.m001.qzr1"
_SPEED_FLIP_51T_PEER: str = "fsw003.p002.m001.qzr1"
_SPEED_FLIP_51T_DUT_IXIA_PORT: str = "eth1/62/1"
_SPEED_FLIP_51T_PEER_IXIA_PORT: str = "eth1/63/1"
_SPEED_FLIP_51T_TRAFFIC_ITEM: str = "SPEED_FLIP_51T_IPV6_TRAFFIC"
_SPEED_FLIP_51T_SINGLE_CAGE_ENDPOINTS: t.Dict[str, t.List[str]] = {
    _SPEED_FLIP_51T_DUT: ["eth1/10/1", "eth1/10/5"],
    _SPEED_FLIP_51T_PEER: ["eth1/3/1", "eth1/3/5"],
}
_SPEED_FLIP_51T_IXIA_BGP_PEERS: t.List[str] = [
    "2401:db00:e50d:11:9::11",
    "2401:db00:e50d:11:8::11",
]


def _create_speed_flip_ixia_port_config(
    hostname: str,
    interface: str,
    interconnect_parent: str,
    remote_as: int,
    is_confed: bool,
    route_prefix: str,
    communities: t.List[str],
) -> taac_types.BasicPortConfig:
    return taac_types.BasicPortConfig(
        endpoint=f"{hostname}:{interface}",
        device_group_configs=[
            taac_types.DeviceGroupConfig(
                device_group_index=0,
                multiplier=1,
                v6_addresses_config=taac_types.IpAddressesConfig(
                    starting_ip=f"{interconnect_parent}::11",
                    increment_ip="0:0:0:0::2",
                    gateway_starting_ip=f"{interconnect_parent}::10",
                    gateway_increment_ip="0:0:0:0::2",
                    mask=127,
                ),
                v6_bgp_config=taac_types.BgpConfig(
                    local_as_4_bytes=remote_as,
                    enable_4_byte_local_as=True,
                    is_confed=is_confed,
                    bgp_capabilities=[ixia_types.BgpCapability.IpV6Unicast],
                    hold_timer=30,
                    keepalive_timer=10,
                    route_scales=[
                        taac_types.RouteScaleSpec(
                            network_group_index=0,
                            v6_route_scale=taac_types.RouteScale(
                                multiplier=1,
                                prefix_count=100,
                                prefix_length=64,
                                starting_prefixes=route_prefix,
                                prefix_step="0:0:0:1::",
                                bgp_communities=communities,
                                ip_address_family=ixia_types.IpAddressFamily.IPV6,
                            ),
                        )
                    ],
                ),
            )
        ],
    )


def _create_speed_flip_bgp_peer_setup_task(
    hostname: str,
    interface: str,
    interconnect_parent: str,
    peer_group_name: str,
    remote_as: int,
    patcher_suffix: str,
) -> taac_types.Task:
    return create_configure_parallel_bgp_peers_task(
        hostname=hostname,
        configure_vlans_patcher_name=(
            f"speed_flip_51t_configure_vlan_{patcher_suffix}"
        ),
        add_bgp_peers_patcher_name=(f"speed_flip_51t_add_bgp_peer_{patcher_suffix}"),
        config_json=json.dumps(
            {
                interface: [
                    {
                        "starting_ip": f"{interconnect_parent}::10",
                        "increment_ip": "0:0:0:0::2",
                        "prefix_length": 127,
                        "description": "51T speed-flip IXIA IPv6 peer",
                        "peer_group_name": peer_group_name,
                        "num_sessions": 1,
                        "remote_as_4_byte": remote_as,
                        "remote_as_4_byte_step": 0,
                        "gateway_starting_ip": f"{interconnect_parent}::11",
                        "gateway_increment_ip": "0:0:0:0::2",
                    }
                ]
            }
        ),
    )


# The cage-link BGP sessions as seen from each end: ssw003 peers with fsw003's
# ::d/::2d and fsw003 peers with ssw003's ::c/::2c.
_SPEED_FLIP_51T_CAGE_BGP_PEERS: t.List[str] = [
    "2401:db00:e719:2:1000::d",
    "2401:db00:e719:2:1000::2d",
    "2401:db00:e719:2:1000::c",
    "2401:db00:e719:2:1000::2c",
]


def _speed_flip_bgp_converged_check() -> taac_types.PointInTimeHealthCheck:
    # Each speed change warmboots the agent on both ends, which restarts bgpd
    # and drops the cage sessions, and how long they take to return varies from
    # run to run. Recheck every 5 s for ~180 s (each check takes ~4 s) until the
    # IXIA session and both cage sessions are up on each device, so traffic is
    # never measured on a half-converged network.
    return create_bgp_session_establish_check(
        ignore_all_prefixes_except=(
            _SPEED_FLIP_51T_IXIA_BGP_PEERS + _SPEED_FLIP_51T_CAGE_BGP_PEERS
        ),
        expected_established_sessions=3,
        retry_count=20,
        retry_delay_seconds=5,
        retry_delay_multiplier=1.0,
    )


def _speed_flip_prechecks() -> t.List[taac_types.PointInTimeHealthCheck]:
    return [
        create_drain_state_check(),
        create_systemctl_active_state_check(),
        _speed_flip_bgp_converged_check(),
        create_lldp_check(),
        create_port_state_check(),
        create_ixia_packet_loss_check(
            thresholds=[hc_types.PacketLossThreshold(str_value="0.1")],
        ),
        create_ixia_port_stats_check(snapshot_baseline=True),
    ]


def _speed_flip_utp_prechecks() -> t.List[taac_types.PointInTimeHealthCheck]:
    # Same as _speed_flip_prechecks() minus IXIA packet loss: for the UTP
    # multi-cycle runs traffic is only started up front and loss is judged
    # once, by the postchecks after the last speed flip.
    return [
        check
        for check in _speed_flip_prechecks()
        if check.name != hc_types.CheckName.IXIA_PACKET_LOSS_CHECK
    ]


def _speed_flip_postchecks() -> t.List[taac_types.PointInTimeHealthCheck]:
    return [
        _speed_flip_bgp_converged_check(),
        create_lldp_check(),
        create_port_state_check(),
        create_ixia_packet_loss_check(
            thresholds=[hc_types.PacketLossThreshold(str_value="2")],
            clear_traffic_stats=True,
            sleep_time=30,
        ),
        create_ixia_port_stats_check(),
    ]


def _speed_flip_disruptive_postchecks() -> t.List[taac_types.PointInTimeHealthCheck]:
    # Same as _speed_flip_postchecks() minus IXIA port stats: an agent crash,
    # cold boot or reboot takes the IXIA-facing port down too, so IXIA always
    # records local/remote faults. The packet loss check still validates
    # traffic.
    return [
        check
        for check in _speed_flip_postchecks()
        if check.name != hc_types.CheckName.IXIA_PORT_STATS_CHECK
    ]


def _single_cage_health_check_params(speed_in_gbps: int) -> t.Dict[str, t.Any]:
    return {
        hostname: {
            "interfaces": [
                {
                    "interface_name": interface,
                    "expected_speed": speed_in_gbps,
                }
                for interface in interfaces
            ]
        }
        for hostname, interfaces in _SPEED_FLIP_51T_SINGLE_CAGE_ENDPOINTS.items()
    }


class _ReducedSpeedFlipCase(t.NamedTuple):
    utp_id: str
    playbook_name: str
    initial_speeds: t.Tuple[int, int]
    target_speeds: t.Tuple[int, t.Optional[int]]
    exercise_subsumable_states: bool = False
    target_transition_speeds: t.Optional[
        t.Tuple[t.Tuple[t.Optional[int], t.Optional[int]], ...]
    ] = None


_REDUCED_SPEED_FLIP_CASES = [
    _ReducedSpeedFlipCase(
        "SPD_010",
        "SPEED_FLIP_51T_SPD_010_2X100G_TO_2X200G_REDUCED",
        (100, 100),
        (200, 200),
    ),
    _ReducedSpeedFlipCase(
        "SPD_011",
        "SPEED_FLIP_51T_SPD_011_2X100G_TO_2X400G_REDUCED",
        (100, 100),
        (400, 400),
    ),
    _ReducedSpeedFlipCase(
        "SPD_012",
        "SPEED_FLIP_51T_SPD_012_2X200G_TO_2X400G_REDUCED",
        (200, 200),
        (400, 400),
    ),
    _ReducedSpeedFlipCase(
        "SPD_013",
        "SPEED_FLIP_51T_SPD_013_2X100G_TO_200G_400G_REDUCED",
        (100, 100),
        (200, 400),
        target_transition_speeds=((200, 200), (None, 400)),
    ),
    _ReducedSpeedFlipCase(
        "SPD_014",
        "SPEED_FLIP_51T_SPD_014_2X100G_TO_400G_200G_REDUCED",
        (100, 100),
        (400, 200),
        target_transition_speeds=((200, 200), (400, None)),
    ),
    _ReducedSpeedFlipCase(
        "SPD_015",
        "SPEED_FLIP_51T_SPD_015_2X200G_TO_200G_400G_REDUCED",
        (200, 200),
        (200, 400),
    ),
    _ReducedSpeedFlipCase(
        "SPD_016",
        "SPEED_FLIP_51T_SPD_016_2X200G_TO_400G_200G_REDUCED",
        (200, 200),
        (400, 200),
    ),
    _ReducedSpeedFlipCase(
        "SPD_017",
        "SPEED_FLIP_51T_SPD_017_2X400G_TO_800G_REDUCED",
        (400, 400),
        (800, None),
        True,
    ),
    _ReducedSpeedFlipCase(
        "SPD_018",
        "SPEED_FLIP_51T_SPD_018_2X200G_TO_800G_REDUCED",
        (200, 200),
        (800, None),
        True,
    ),
    _ReducedSpeedFlipCase(
        "SPD_019",
        "SPEED_FLIP_51T_SPD_019_2X100G_TO_800G_REDUCED",
        (100, 100),
        (800, None),
        True,
    ),
    _ReducedSpeedFlipCase(
        "SPD_020",
        "SPEED_FLIP_51T_SPD_020_200G_400G_TO_800G_REDUCED",
        (200, 400),
        (800, None),
        True,
    ),
    _ReducedSpeedFlipCase(
        "SPD_021",
        "SPEED_FLIP_51T_SPD_021_400G_200G_TO_800G_REDUCED",
        (400, 200),
        (800, None),
        True,
    ),
]


def _single_cage_subport_endpoints(
    subports: t.Iterable[str],
) -> t.Dict[str, t.List[str]]:
    requested = set(subports)
    return {
        hostname: [
            interface for interface in interfaces if _subport(interface) in requested
        ]
        for hostname, interfaces in _SPEED_FLIP_51T_SINGLE_CAGE_ENDPOINTS.items()
    }


def _single_cage_state_health_check_params(
    speeds: t.Tuple[int, t.Optional[int]],
) -> t.Dict[str, t.Any]:
    return {
        hostname: {
            "interfaces": [
                {"interface_name": interface, "expected_speed": speed}
                for interface in interfaces
                for speed in [speeds[int(_subport(interface) == "5")]]
                if speed is not None
            ]
        }
        for hostname, interfaces in _SPEED_FLIP_51T_SINGLE_CAGE_ENDPOINTS.items()
    }


def _single_cage_state_patchers(
    case: _ReducedSpeedFlipCase,
    state_name: str,
    speeds: t.Tuple[t.Optional[int], t.Optional[int]],
) -> t.List[SpeedFlipPatcherSpec]:
    subports_by_speed: t.Dict[int, t.List[str]] = {}
    for subport, speed in zip(("1", "5"), speeds):
        if speed is not None:
            subports_by_speed.setdefault(speed, []).append(subport)
    return [
        SpeedFlipPatcherSpec(
            name=(
                f"change_speed_test_{speed}_{case.utp_id.lower()}_"
                f"{state_name}_{'_'.join(subports)}"
            ),
            endpoints=_single_cage_subport_endpoints(subports),
            speed_in_gbps=speed,
        )
        for speed, subports in subports_by_speed.items()
    ]


def _build_reduced_transition_playbook(
    case: _ReducedSpeedFlipCase,
    snapshot_checks: t.List[taac_types.SnapshotHealthCheck],
    target_trigger_stages: t.Optional[t.List[Stage]] = None,
    initial_trigger_stages: t.Optional[t.List[Stage]] = None,
    postchecks: t.Optional[t.List[taac_types.PointInTimeHealthCheck]] = None,
) -> Playbook:
    state_variants = None
    target_down_endpoints = None
    if case.exercise_subsumable_states:
        subsumable_endpoints = _single_cage_subport_endpoints(["5"])
        state_variants = [
            SpeedFlipPortStateVariant(
                name="subsumable_up",
                initially_up_endpoints=subsumable_endpoints,
            ),
            SpeedFlipPortStateVariant(
                name="subsumable_down",
                initially_down_endpoints=subsumable_endpoints,
            ),
        ]
        target_down_endpoints = subsumable_endpoints

    target_transition_speeds = case.target_transition_speeds or (case.target_speeds,)
    target_patchers = [
        patcher
        for index, speeds in enumerate(target_transition_speeds)
        for patcher in _single_cage_state_patchers(
            case,
            f"target_{index}",
            speeds,
        )
    ]

    return create_speed_flip_test_config_playbook(
        built_playbook=create_stateful_bidirectional_speed_flip_playbook(
            name=case.playbook_name,
            initial_patchers=_single_cage_state_patchers(
                case, "initial", case.initial_speeds
            ),
            target_patchers=target_patchers,
            initial_health_check_params=_single_cage_state_health_check_params(
                case.initial_speeds
            ),
            target_health_check_params=_single_cage_state_health_check_params(
                case.target_speeds
            ),
            target_port_cage_count=1,
            restored_health_check_params=_single_cage_health_check_params(200),
            target_oper_down_endpoints=target_down_endpoints,
            state_variants=state_variants,
            target_trigger_stages=target_trigger_stages,
            initial_trigger_stages=initial_trigger_stages,
            prechecks=_speed_flip_prechecks(),
            postchecks=_speed_flip_postchecks() if postchecks is None else postchecks,
            traffic_items_to_start=[_SPEED_FLIP_51T_TRAFFIC_ITEM],
        ),
        snapshot_checks=snapshot_checks,
    )


# UTP flip-cycle count for SPDF_001-006. One cycle = speed change +
# warmboot + revert, each followed by a port up + speed check; after each
# flip SPDF_004-006 also crash the agent and SPDF_007-009 crash Coop and then
# warmboot the agent.
_SPEED_FLIP_51T_UTP_ITERATIONS = 3

# SPDF_004/005 (case_specs) skip the IXIA port stats postcheck; SPDF_006 does
# the same via _build_reduced_transition_playbook(postchecks=...).
_SPEED_FLIP_51T_AGENT_CRASH_CASE_NAMES = {
    "SPEED_FLIP_51T_SPD_004_100G_TO_200G_AGENT_CRASH",
    "SPEED_FLIP_51T_SPD_005_200G_TO_400G_AGENT_CRASH",
}

# Reduced cases (SPDF_010-016) that run as flip cycles followed by ONE wait for
# BGP convergence after the last cycle, before the IXIA postcheck. Every speed
# change warmboots the agent and restarts bgpd on both devices; the wait makes
# sure traffic is never judged while bgpd is still re-exchanging routes (same
# guard as SPDF_003/006/009). It returns immediately if bgpd has converged.
_REDUCED_CASES_WITH_BGP_WAIT = {
    "SPD_010",
    "SPD_011",
    "SPD_012",
    "SPD_013",
    "SPD_014",
    "SPD_015",
    "SPD_016",
}

# Flip cycles for the reduced cases in _REDUCED_CASES_WITH_BGP_WAIT.
_SPEED_FLIP_51T_REDUCED_CYCLES = 3

# Flip cycles for SPDF_037 (speed flip + agent cold boot). The UTP asks for 5.
_SPEED_FLIP_51T_COLDBOOT_CYCLES = 3

# Flip cycles for SPDF_039/040 (speed flip + microserver / BMC reboot).
_SPEED_FLIP_51T_REBOOT_CYCLES = 1


def _wait_for_bgp_convergence_stage() -> Stage:
    """Wait until bgpd on both devices reports initialization converged.

    Every speed-flip warmboot also restarts bgpd on both devices. Sessions come
    back ESTABLISHED before the peers have re-sent their routes, so the IXIA
    postcheck must not run until bgpd has finished its initial route exchange.
    """
    return create_steps_stage(
        steps=[
            create_run_task_step(
                task_name="wait_for_bgp_convergence",
                params_dict={
                    "hostnames": [_SPEED_FLIP_51T_DUT, _SPEED_FLIP_51T_PEER],
                    "timeout": 600,
                    "interval": 10,
                },
                description="Wait for BGP convergence on both devices",
            )
        ]
    )


def _repeat_flip_cycles(
    playbook: Playbook,
    cycles: int,
    final_stages: t.Optional[t.List[Stage]] = None,
) -> Playbook:
    """Run ``cycles`` flip cycles inside ONE test case (UTP SPDF_001-006).

    Traffic is started once (prechecks have no IXIA loss check). Every flip is
    judged only on ports up at the new speed. IXIA loss is checked once, after
    the last cycle: the postchecks clear the counters, run traffic briefly and
    apply the allowed-loss threshold, so loss caused by the flips themselves
    does not fail the test. ``final_stages`` run once after the last cycle,
    before the postchecks. ``cycles == 1`` still gets this treatment (one
    cycle, loss judged once, ``final_stages`` kept).
    """
    return Playbook(
        name=playbook.name,
        prechecks=_speed_flip_utp_prechecks(),
        postchecks=playbook.postchecks,
        stages=list(playbook.stages) * cycles + list(final_stages or []),
        iteration=1,
        traffic_items_to_start=playbook.traffic_items_to_start,
        snapshot_checks=playbook.snapshot_checks,
        cleanup_steps=playbook.cleanup_steps,
        enabled=playbook.enabled,
    )


def _build_51t_single_cage_two_port_test_config() -> TestConfig:
    target_health_check_params = _single_cage_health_check_params(100)
    baseline_health_check_params = _single_cage_health_check_params(200)
    snapshot_checks = [
        create_port_speed_snapshot_check(
            json_params={"endpoints": _SPEED_FLIP_51T_SINGLE_CAGE_ENDPOINTS},
            pre_snapshot_checkpoint_id="test_case_start",
            post_snapshot_checkpoint_id="test_case_end",
        ),
        create_core_dumps_snapshot_check(),
    ]
    case_specs = [
        (
            "SPEED_FLIP_51T_SPD_001_100G_TO_200G_WARMBOOT",
            100,
            [],
            [],
            _SPEED_FLIP_51T_UTP_ITERATIONS,
        ),
        (
            "SPEED_FLIP_51T_SPD_002_200G_TO_400G_WARMBOOT",
            400,
            [],
            [],
            _SPEED_FLIP_51T_UTP_ITERATIONS,
        ),
        (
            "SPEED_FLIP_51T_SPD_004_100G_TO_200G_AGENT_CRASH",
            100,
            agent_crash_stages(target_health_check_params),
            agent_crash_stages(baseline_health_check_params),
            _SPEED_FLIP_51T_UTP_ITERATIONS,
        ),
        (
            "SPEED_FLIP_51T_SPD_005_200G_TO_400G_AGENT_CRASH",
            400,
            agent_crash_stages(_single_cage_health_check_params(400)),
            agent_crash_stages(baseline_health_check_params),
            _SPEED_FLIP_51T_UTP_ITERATIONS,
        ),
        (
            "SPEED_FLIP_51T_SPD_007_100G_TO_200G_COOP_CRASH_WARMBOOT",
            100,
            coop_crash_warmboot_stages(target_health_check_params),
            coop_crash_warmboot_stages(baseline_health_check_params),
            _SPEED_FLIP_51T_UTP_ITERATIONS,
        ),
        (
            "SPEED_FLIP_51T_SPD_008_200G_TO_400G_COOP_CRASH_WARMBOOT",
            400,
            coop_crash_warmboot_stages(_single_cage_health_check_params(400)),
            coop_crash_warmboot_stages(baseline_health_check_params),
            _SPEED_FLIP_51T_UTP_ITERATIONS,
        ),
    ]
    playbooks = [
        _repeat_flip_cycles(
            create_speed_flip_test_config_playbook(
                built_playbook=create_bidirectional_speed_flip_playbook(
                    name=name,
                    endpoints=_SPEED_FLIP_51T_SINGLE_CAGE_ENDPOINTS,
                    target_speed_in_gbps=target_speed,
                    baseline_health_check_params=baseline_health_check_params,
                    target_health_check_params=_single_cage_health_check_params(
                        target_speed
                    ),
                    patcher_name=f"change_speed_test_{target_speed}_{name.lower()}",
                    target_port_cage_count=1,
                    target_trigger_stages=target_trigger_stages,
                    baseline_trigger_stages=baseline_trigger_stages,
                    prechecks=_speed_flip_prechecks(),
                    postchecks=(
                        _speed_flip_disruptive_postchecks()
                        if name in _SPEED_FLIP_51T_AGENT_CRASH_CASE_NAMES
                        else _speed_flip_postchecks()
                    ),
                    traffic_items_to_start=[_SPEED_FLIP_51T_TRAFFIC_ITEM],
                ),
                snapshot_checks=snapshot_checks,
            ),
            cycles,
        )
        for (
            name,
            target_speed,
            target_trigger_stages,
            baseline_trigger_stages,
            cycles,
        ) in case_specs
    ]
    # SPDF_003: 100G <-> 400G on both ports, agent warmboot after each change.
    # After the last cycle, wait for BGP to finish re-exchanging routes before
    # the IXIA postcheck.
    playbooks.append(
        _repeat_flip_cycles(
            _build_reduced_transition_playbook(
                _ReducedSpeedFlipCase(
                    "SPD_003",
                    "SPEED_FLIP_51T_SPD_003_100G_TO_400G_WARMBOOT",
                    (100, 100),
                    (400, 400),
                ),
                snapshot_checks,
            ),
            _SPEED_FLIP_51T_UTP_ITERATIONS,
            final_stages=[_wait_for_bgp_convergence_stage()],
        )
    )
    # SPDF_006: same path as SPDF_003 (200 -> 100 -> 400 -> 100 -> 200), plus
    # an agent crash at 400G and again after returning to 100G. Like SPDF_003,
    # waits for BGP convergence after the last cycle.
    playbooks.append(
        _repeat_flip_cycles(
            _build_reduced_transition_playbook(
                _ReducedSpeedFlipCase(
                    "SPD_006",
                    "SPEED_FLIP_51T_SPD_006_100G_TO_400G_AGENT_CRASH",
                    (100, 100),
                    (400, 400),
                ),
                snapshot_checks,
                target_trigger_stages=agent_crash_stages(
                    _single_cage_state_health_check_params((400, 400))
                ),
                initial_trigger_stages=agent_crash_stages(
                    _single_cage_state_health_check_params((100, 100))
                ),
                postchecks=_speed_flip_disruptive_postchecks(),
            ),
            _SPEED_FLIP_51T_UTP_ITERATIONS,
            final_stages=[_wait_for_bgp_convergence_stage()],
        )
    )
    # SPDF_009: same path as SPDF_003, plus a Coop crash + agent warmboot at
    # 400G and again after returning to 100G. Like SPDF_003, waits for BGP
    # convergence after the last cycle.
    playbooks.append(
        _repeat_flip_cycles(
            _build_reduced_transition_playbook(
                _ReducedSpeedFlipCase(
                    "SPD_009",
                    "SPEED_FLIP_51T_SPD_009_100G_TO_400G_COOP_CRASH_WARMBOOT",
                    (100, 100),
                    (400, 400),
                ),
                snapshot_checks,
                target_trigger_stages=coop_crash_warmboot_stages(
                    _single_cage_state_health_check_params((400, 400))
                ),
                initial_trigger_stages=coop_crash_warmboot_stages(
                    _single_cage_state_health_check_params((100, 100))
                ),
            ),
            _SPEED_FLIP_51T_UTP_ITERATIONS,
            final_stages=[_wait_for_bgp_convergence_stage()],
        )
    )
    playbooks.extend(
        (
            _repeat_flip_cycles(
                _build_reduced_transition_playbook(case, snapshot_checks),
                _SPEED_FLIP_51T_REDUCED_CYCLES,
                final_stages=[_wait_for_bgp_convergence_stage()],
            )
            if case.utp_id in _REDUCED_CASES_WITH_BGP_WAIT
            else _build_reduced_transition_playbook(case, snapshot_checks)
        )
        for case in _REDUCED_SPEED_FLIP_CASES
    )
    # SPDF_037/039/040: the SPDF_001 flip (200G -> 100G -> 200G on both
    # ports), with a disruptive event after each speed change and after the
    # revert: SPDF_037 agent cold boot, SPDF_039 microserver reboot, SPDF_040
    # BMC power reset. The reboots undrain the device afterwards. Speed
    # patchers are registered persistent, so the flipped speed must survive
    # the event. BGP convergence is awaited once, after the last cycle.
    for name, trigger_stages, cycles in [
        (
            "SPEED_FLIP_51T_SPD_037_100G_TO_200G_COLDBOOT",
            agent_coldboot_stages,
            _SPEED_FLIP_51T_COLDBOOT_CYCLES,
        ),
        (
            "SPEED_FLIP_51T_SPD_039_100G_TO_200G_MICROSERVER_REBOOT",
            microserver_reboot_undrain_stages,
            _SPEED_FLIP_51T_REBOOT_CYCLES,
        ),
        (
            "SPEED_FLIP_51T_SPD_040_100G_TO_200G_BMC_REBOOT",
            bmc_reboot_undrain_stages,
            _SPEED_FLIP_51T_REBOOT_CYCLES,
        ),
    ]:
        playbooks.append(
            _repeat_flip_cycles(
                create_speed_flip_test_config_playbook(
                    built_playbook=create_bidirectional_speed_flip_playbook(
                        name=name,
                        endpoints=_SPEED_FLIP_51T_SINGLE_CAGE_ENDPOINTS,
                        target_speed_in_gbps=100,
                        baseline_health_check_params=baseline_health_check_params,
                        target_health_check_params=target_health_check_params,
                        patcher_name=f"change_speed_test_100_{name.lower()}",
                        target_port_cage_count=1,
                        target_trigger_stages=trigger_stages(
                            target_health_check_params
                        ),
                        baseline_trigger_stages=trigger_stages(
                            baseline_health_check_params
                        ),
                        prechecks=_speed_flip_prechecks(),
                        postchecks=_speed_flip_disruptive_postchecks(),
                        traffic_items_to_start=[_SPEED_FLIP_51T_TRAFFIC_ITEM],
                    ),
                    snapshot_checks=snapshot_checks,
                ),
                cycles,
                final_stages=[_wait_for_bgp_convergence_stage()],
            )
        )
    return TestConfig(
        name="SPEED_FLIP_51T_SINGLE_CAGE_TWO_PORT_TEST_CONFIG",
        basset_pool="dne.test",
        endpoints=[
            Endpoint(
                name=hostname,
                dut=(index == 0),
                ixia_ports=[
                    (
                        _SPEED_FLIP_51T_DUT_IXIA_PORT
                        if hostname == _SPEED_FLIP_51T_DUT
                        else _SPEED_FLIP_51T_PEER_IXIA_PORT
                    )
                ],
            )
            for index, hostname in enumerate(_SPEED_FLIP_51T_SINGLE_CAGE_ENDPOINTS)
        ],
        setup_tasks=[
            _create_speed_flip_bgp_peer_setup_task(
                hostname=_SPEED_FLIP_51T_DUT,
                interface=_SPEED_FLIP_51T_DUT_IXIA_PORT,
                interconnect_parent="2401:db00:e50d:11:9",
                peer_group_name="PEERGROUP_SSW_FSW_V6",
                remote_as=7001,
                patcher_suffix="ssw_downlink",
            ),
            _create_speed_flip_bgp_peer_setup_task(
                hostname=_SPEED_FLIP_51T_PEER,
                interface=_SPEED_FLIP_51T_PEER_IXIA_PORT,
                interconnect_parent="2401:db00:e50d:11:8",
                peer_group_name="PEERGROUP_FSW_RSW_V6",
                remote_as=7001,
                patcher_suffix="fsw_downlink",
            ),
            create_coop_apply_patchers_task(
                hostnames=[_SPEED_FLIP_51T_DUT, _SPEED_FLIP_51T_PEER],
            ),
            create_wait_for_agent_convergence_task(
                hostnames=[_SPEED_FLIP_51T_DUT, _SPEED_FLIP_51T_PEER],
            ),
            create_wait_for_bgp_convergence_task(
                hostnames=[_SPEED_FLIP_51T_DUT, _SPEED_FLIP_51T_PEER],
            ),
        ],
        teardown_tasks=[
            create_coop_unregister_patchers_task(
                hostnames=[_SPEED_FLIP_51T_DUT, _SPEED_FLIP_51T_PEER],
                config_names=["agent", "bgpcpp", "bgpcpp_softdrain"],
                regex="^speed_flip_51t_",
            )
        ],
        basic_port_configs=[
            _create_speed_flip_ixia_port_config(
                hostname=_SPEED_FLIP_51T_DUT,
                interface=_SPEED_FLIP_51T_DUT_IXIA_PORT,
                interconnect_parent="2401:db00:e50d:11:9",
                remote_as=7001,
                is_confed=True,
                route_prefix="8000:51::",
                communities=["65441:195"],
            ),
            _create_speed_flip_ixia_port_config(
                hostname=_SPEED_FLIP_51T_PEER,
                interface=_SPEED_FLIP_51T_PEER_IXIA_PORT,
                interconnect_parent="2401:db00:e50d:11:8",
                remote_as=7001,
                is_confed=True,
                route_prefix="9000:51::",
                communities=[
                    "65441:194",
                    "65441:9001",
                    "65441:9002",
                    "65441:9003",
                    "65441:9004",
                    "65441:9005",
                ],
            ),
        ],
        basic_traffic_item_configs=[
            taac_types.BasicTrafficItemConfig(
                name=_SPEED_FLIP_51T_TRAFFIC_ITEM,
                bidirectional=True,
                merge_destinations=True,
                line_rate_type=ixia_types.RateType.PERCENT_LINE_RATE,
                line_rate=50,
                src_dest_mesh=ixia_types.SrcDestMeshType.ONE_TO_ONE,
                src_endpoints=[
                    taac_types.TrafficEndpoint(
                        name=(f"{_SPEED_FLIP_51T_DUT}:{_SPEED_FLIP_51T_DUT_IXIA_PORT}"),
                        network_group_index=0,
                        device_group_index=0,
                    )
                ],
                dest_endpoints=[
                    taac_types.TrafficEndpoint(
                        name=(
                            f"{_SPEED_FLIP_51T_PEER}:{_SPEED_FLIP_51T_PEER_IXIA_PORT}"
                        ),
                        network_group_index=0,
                        device_group_index=0,
                    )
                ],
                traffic_type=ixia_types.TrafficType.IPV6,
                frame_size_settings=ixia_types.FrameSize(
                    type=ixia_types.FrameSizeType.CUSTOM_IMIX,
                ),
                tracking_types=[ixia_types.TrafficStatsTrackingType.TRAFFIC_ITEM],
            )
        ],
        playbooks=playbooks,
    )


SPEED_FLIP_51T_SINGLE_CAGE_TWO_PORT_TEST_CONFIG = (
    _build_51t_single_cage_two_port_test_config()
)


SPEED_FLIP_TEST_CONFIGS = [
    # Speed Flip Test Configs for 12.8T Platform
    # Only 100G to 200G Speed Flips Valid on 12.8T Platform
    # 1. With Port State's changed to DOWN before patcher
    SpeedFlipTestConfig(
        endpoints=["fsw004.p001.f01.qzd1", "ssw004.s004.f01.qzd1"],
        test_config_name="SPEED_FLIP_12T_TEST_PORTS_DOWN",
        snapshot_health_check_params={
            "fsw004.p001.f01.qzd1": ["eth3/7/1", "eth3/15/1"],
            "ssw004.s004.f01.qzd1": ["eth3/3/1", "eth3/4/1"],
        },
        playbooks=[
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw004.p001.f01.qzd1": ["eth3/7/1", "eth3/15/1"],
                            "ssw004.s004.f01.qzd1": ["eth3/3/1", "eth3/4/1"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "fsw004.p001.f01.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth3/7/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth3/15/1",
                                "expected_speed": 200,
                            },
                        ],
                    },
                    "ssw004.s004.f01.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth3/3/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth3/4/1",
                                "expected_speed": 200,
                            },
                        ],
                    },
                },
                playbook_name="SPEED_FLIP_12T_TEST_PORTS_DOWN_PLAYBOOK",
                number_of_iterations=10,
            )
        ],
    ).build_test_config(),
    # 2. With Port State's unchanged before patcher
    SpeedFlipTestConfig(
        endpoints=["fsw004.p001.f01.qzd1", "ssw004.s004.f01.qzd1"],
        test_config_name="SPEED_FLIP_12T_TEST_PORTS_UP",
        snapshot_health_check_params={
            "fsw004.p001.f01.qzd1": ["eth3/7/1", "eth3/15/1"],
            "ssw004.s004.f01.qzd1": ["eth3/3/1", "eth3/4/1"],
        },
        playbooks=[
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw004.p001.f01.qzd1": ["eth3/7/1", "eth3/15/1"],
                            "ssw004.s004.f01.qzd1": ["eth3/3/1", "eth3/4/1"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "fsw004.p001.f01.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth3/7/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth3/15/1",
                                "expected_speed": 200,
                            },
                        ],
                    },
                    "ssw004.s004.f01.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth3/3/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth3/4/1",
                                "expected_speed": 200,
                            },
                        ],
                    },
                },
                playbook_name="SPEED_FLIP_12T_TEST_PORTS_UP_PLAYBOOK",
                number_of_iterations=10,
            )
        ],
    ).build_test_config(),
    # Speed Flip Test Configs for 25.6T Platform
    # Multiple Playbook Scenarios
    # a. 100G to 200G
    # b. 100G to 400G
    # c. 200G to 400G
    # 1.  With Port State's changed to DOWN before patcher
    SpeedFlipTestConfig(
        endpoints=["ssw004.s004.f01.qzd1", "fa001-du004.qzd1"],
        test_config_name="SPEED_FLIP_25T_TEST_PORTS_DOWN",
        snapshot_health_check_params={
            "ssw004.s004.f01.qzd1": ["eth2/13/1", "eth2/14/1"],
            "fa001-du004.qzd1": ["eth8/9/1", "eth8/10/1", "eth8/11/1", "eth8/12/1"],
        },
        playbooks=[
            # 100G to 200G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "ssw004.s004.f01.qzd1": ["eth2/13/1", "eth2/14/1"],
                            "fa001-du004.qzd1": [
                                "eth8/9/1",
                                "eth8/10/1",
                                "eth8/11/1",
                                "eth8/12/1",
                            ],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "ssw004.s004.f01.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth2/13/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth2/14/1",
                                "expected_speed": 200,
                            },
                        ]
                    },
                    "fa001-du004.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth8/9/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth8/10/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth8/11/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth8/12/1",
                                "expected_speed": 200,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_25T_TEST_PORTS_DOWN_100G_TO_200G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 100G to 400G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "ssw004.s004.f01.qzd1": ["eth2/13/1"],
                            "fa001-du004.qzd1": ["eth8/9/1"],
                        },
                        speed_in_gbps=400,
                        patcher_name="change_speed_test_400",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "ssw004.s004.f01.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth2/13/1",
                                "expected_speed": 400,
                            },
                        ]
                    },
                    "fa001-du004.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth8/9/1",
                                "expected_speed": 400,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_25T_TEST_PORTS_DOWN_100G_TO_400G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 200G to 400G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "ssw004.s004.f01.qzd1": ["eth2/13/1", "eth2/14/1"],
                            "fa001-du004.qzd1": [
                                "eth8/9/1",
                                "eth8/10/1",
                                "eth8/11/1",
                                "eth8/12/1",
                            ],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=True,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "ssw004.s004.f01.qzd1": ["eth2/13/1"],
                            "fa001-du004.qzd1": ["eth8/9/1"],
                        },
                        speed_in_gbps=400,
                        patcher_name="change_speed_test_400",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "ssw004.s004.f01.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth2/13/1",
                                "expected_speed": 400,
                            },
                        ]
                    },
                    "fa001-du004.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth8/9/1",
                                "expected_speed": 400,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_25T_TEST_PORTS_DOWN_200G_TO_400G_PLAYBOOK",
                number_of_iterations=10,
            ),
        ],
    ).build_test_config(),
    # 2. With Port State's unchanged before patcher
    SpeedFlipTestConfig(
        endpoints=["ssw004.s004.f01.qzd1", "fa001-du004.qzd1"],
        test_config_name="SPEED_FLIP_25T_TEST_PORTS_UP",
        snapshot_health_check_params={
            "ssw004.s004.f01.qzd1": ["eth2/13/1", "eth2/14/1"],
            "fa001-du004.qzd1": ["eth8/9/1", "eth8/10/1", "eth8/11/1", "eth8/12/1"],
        },
        playbooks=[
            # 100G to 200G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "ssw004.s004.f01.qzd1": ["eth2/13/1", "eth2/14/1"],
                            "fa001-du004.qzd1": [
                                "eth8/9/1",
                                "eth8/10/1",
                                "eth8/11/1",
                                "eth8/12/1",
                            ],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "ssw004.s004.f01.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth2/13/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth2/14/1",
                                "expected_speed": 200,
                            },
                        ]
                    },
                    "fa001-du004.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth8/9/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth8/10/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth8/11/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth8/12/1",
                                "expected_speed": 200,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_25T_TEST_PORTS_UP_100G_TO_200G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 100G to 400G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "ssw004.s004.f01.qzd1": ["eth2/13/1"],
                            "fa001-du004.qzd1": ["eth8/9/1"],
                        },
                        speed_in_gbps=400,
                        patcher_name="change_speed_test_400",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "ssw004.s004.f01.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth2/13/1",
                                "expected_speed": 400,
                            },
                        ]
                    },
                    "fa001-du004.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth8/9/1",
                                "expected_speed": 400,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_25T_TEST_PORTS_UP_100G_TO_400G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 200G to 400G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "ssw004.s004.f01.qzd1": ["eth2/13/1", "eth2/14/1"],
                            "fa001-du004.qzd1": [
                                "eth8/9/1",
                                "eth8/10/1",
                                "eth8/11/1",
                                "eth8/12/1",
                            ],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=False,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "ssw004.s004.f01.qzd1": ["eth2/13/1"],
                            "fa001-du004.qzd1": ["eth8/9/1"],
                        },
                        speed_in_gbps=400,
                        patcher_name="change_speed_test_400",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "ssw004.s004.f01.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth2/13/1",
                                "expected_speed": 400,
                            },
                        ]
                    },
                    "fa001-du004.qzd1": {
                        "interfaces": [
                            {
                                "interface_name": "eth8/9/1",
                                "expected_speed": 400,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_25T_TEST_PORTS_UP_200G_TO_400G_PLAYBOOK",
                number_of_iterations=10,
            ),
        ],
    ).build_test_config(),
    # Speed Flip Test Configs for 51T Platform
    # Multiple Playbook Scenarios
    # a. 2x100G to 2x200G
    # b. 2x100G to 2x400G
    # c. 2x100G to 200G/400G
    # d. 2x100G to 400G/200G
    # e. 100G to 800G
    # f. 2x200G to 400G
    # g. 2x200G to 200G/400G
    # f. 2x200G to 400G/200G
    # h. 200G to 800G
    # i. 200G/400G to 800G
    # j. 400G/200G to 800G
    # k. 400G to 800G
    # 1.  With Port State's changed to DOWN before patcher
    SpeedFlipTestConfig(
        endpoints=["fsw003.p001.m001.qzr1", "rsw001.p001.m001.qzr1"],
        test_config_name="SPEED_FLIP_51T_TEST_PORTS_DOWN",
        snapshot_health_check_params={
            "fsw003.p001.m001.qzr1": [
                "eth1/17/1",
                "eth1/17/5",
                "eth1/23/1",
                "eth1/23/5",
            ],
            "rsw001.p001.m001.qzr1": [
                "eth1/33/1",
                "eth1/33/5",
                "eth1/29/1",
                "eth1/29/5",
            ],
        },
        # All ports are normally at 400G
        # Needs to first revert the ports to 100G
        playbooks=[
            # 100G to 200G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=100,
                        patcher_name="change_speed_test_100",
                        port_state_change=True,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/17/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/33/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_DOWN_100G_TO_200G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 100G to 200G, validated across a microserver reboot (+ undrain)
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=100,
                        patcher_name="change_speed_test_100",
                        port_state_change=True,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {"interface_name": "eth1/17/1", "expected_speed": 200},
                            {"interface_name": "eth1/17/5", "expected_speed": 200},
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {"interface_name": "eth1/33/1", "expected_speed": 200},
                            {"interface_name": "eth1/33/5", "expected_speed": 200},
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_DOWN_100G_TO_200G_MICROSERVER_REBOOT_PLAYBOOK",
                number_of_iterations=10,
                trigger_stage_builder=microserver_reboot_undrain_stages,
            ),
            # 100G to 200G, validated across a full BMC power reset (+ undrain)
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=100,
                        patcher_name="change_speed_test_100",
                        port_state_change=True,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {"interface_name": "eth1/17/1", "expected_speed": 200},
                            {"interface_name": "eth1/17/5", "expected_speed": 200},
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {"interface_name": "eth1/33/1", "expected_speed": 200},
                            {"interface_name": "eth1/33/5", "expected_speed": 200},
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_DOWN_100G_TO_200G_BMC_REBOOT_PLAYBOOK",
                number_of_iterations=10,
                trigger_stage_builder=bmc_reboot_undrain_stages,
            ),
            # 100G to 400G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=100,
                        patcher_name="change_speed_test_100",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 100,
                            },
                            {
                                "interface_name": "eth1/17/5",
                                "expected_speed": 100,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 100,
                            },
                            {
                                "interface_name": "eth1/33/5",
                                "expected_speed": 100,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_DOWN_100G_TO_400G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 2x100G to 200G/400G Playbook (/5 ports to 400G)
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=100,
                        patcher_name="change_speed_test_100",
                        port_state_change=True,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=True,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/5"],
                        },
                        speed_in_gbps=400,
                        patcher_name="change_speed_test_400",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/17/5",
                                "expected_speed": 400,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/33/5",
                                "expected_speed": 400,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_DOWN_100G_TO_200G/400G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 2x100G to 400G/200G Playbook (/1 ports to 400G)
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=100,
                        patcher_name="change_speed_test_100",
                        port_state_change=True,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=True,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1"],
                        },
                        speed_in_gbps=400,
                        patcher_name="change_speed_test_400",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 400,
                            },
                            {
                                "interface_name": "eth1/17/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 400,
                            },
                            {
                                "interface_name": "eth1/33/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_DOWN_100G_TO_400G/200G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 100G to 800G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/23/1", "eth1/23/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/29/1", "eth1/29/5"],
                        },
                        speed_in_gbps=100,
                        patcher_name="change_speed_test_100",
                        port_state_change=True,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/23/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/29/1"],
                        },
                        speed_in_gbps=800,
                        patcher_name="change_speed_test_800",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/23/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/29/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_DOWN_100G_TO_800G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 200G to 400G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/17/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/33/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_DOWN_200G_TO_400G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 2x200G to 200G/400G Playbook (/1 port to 200G)
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/17/5",
                                "expected_speed": 400,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/33/5",
                                "expected_speed": 400,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_DOWN_200G_TO_200G/400G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 2x200G to 400G/200G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 400,
                            },
                            {
                                "interface_name": "eth1/17/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 400,
                            },
                            {
                                "interface_name": "eth1/33/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_DOWN_200G_TO_400G/200G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 200G to 800G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/23/1", "eth1/23/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/29/1", "eth1/29/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=True,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/23/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/29/1"],
                        },
                        speed_in_gbps=800,
                        patcher_name="change_speed_test_800",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/23/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/29/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_DOWN_200G_TO_800G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 200G/400G to 800G Playbook (/1 port to 200G first)
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/23/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/29/1"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=True,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/23/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/29/1"],
                        },
                        speed_in_gbps=800,
                        patcher_name="change_speed_test_800",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/23/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/29/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_DOWN_200G/400G_TO_800G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 400G/200G to 800G Playbook (/1 port to 200G first)
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/23/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/29/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=True,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/23/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/29/1"],
                        },
                        speed_in_gbps=800,
                        patcher_name="change_speed_test_800",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/23/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/29/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_DOWN_400G/200G_TO_800G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 400G to 800G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/23/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/29/1"],
                        },
                        speed_in_gbps=800,
                        patcher_name="change_speed_test_800",
                        port_state_change=True,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/23/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/29/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_DOWN_400G_TO_800G_PLAYBOOK",
                number_of_iterations=10,
            ),
        ],
    ).build_test_config(),
    # 2. With Port State's unchanged before patcher
    SpeedFlipTestConfig(
        endpoints=["fsw003.p001.m001.qzr1", "rsw001.p001.m001.qzr1"],
        test_config_name="SPEED_FLIP_51T_TEST_PORTS_UP",
        snapshot_health_check_params={
            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
        },
        # All ports are normally at 400G
        # Needs to first revert the ports to 100G
        playbooks=[
            # 100G to 200G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=100,
                        patcher_name="change_speed_test_100",
                        port_state_change=False,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/17/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/33/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_UP_100G_TO_200G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 100G to 400G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=100,
                        patcher_name="change_speed_test_100",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 100,
                            },
                            {
                                "interface_name": "eth1/17/5",
                                "expected_speed": 100,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 100,
                            },
                            {
                                "interface_name": "eth1/33/5",
                                "expected_speed": 100,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_UP_100G_TO_400G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 2x100G to 200G/400G Playbook (/5 ports to 400G)
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=100,
                        patcher_name="change_speed_test_100",
                        port_state_change=False,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=False,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/5"],
                        },
                        speed_in_gbps=400,
                        patcher_name="change_speed_test_400",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/17/5",
                                "expected_speed": 400,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/33/5",
                                "expected_speed": 400,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_UP_100G_TO_200G/400G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 2x100G to 400G/200G Playbook (/1 ports to 400G)
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=100,
                        patcher_name="change_speed_test_100",
                        port_state_change=False,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=False,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1"],
                        },
                        speed_in_gbps=400,
                        patcher_name="change_speed_test_400",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 400,
                            },
                            {
                                "interface_name": "eth1/17/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 400,
                            },
                            {
                                "interface_name": "eth1/33/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_UP_100G_TO_400G/200G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 100G to 800G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=100,
                        patcher_name="change_speed_test_100",
                        port_state_change=False,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1"],
                        },
                        speed_in_gbps=800,
                        patcher_name="change_speed_test_800",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_UP_100G_TO_800G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 200G to 400G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/17/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/33/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_UP_200G_TO_400G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 2x200G to 200G/400G Playbook (/1 port to 200G)
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/17/5",
                                "expected_speed": 400,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 200,
                            },
                            {
                                "interface_name": "eth1/33/5",
                                "expected_speed": 400,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_UP_200G_TO_200G/400G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 2x200G to 400G/200G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 400,
                            },
                            {
                                "interface_name": "eth1/17/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 400,
                            },
                            {
                                "interface_name": "eth1/33/5",
                                "expected_speed": 200,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_UP_200G_TO_400G/200G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 200G to 800G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1", "eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1", "eth1/33/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=False,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1"],
                        },
                        speed_in_gbps=800,
                        patcher_name="change_speed_test_800",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_UP_200G_TO_800G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 200G/400G to 800G Playbook (/1 port to 200G first)
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=False,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1"],
                        },
                        speed_in_gbps=800,
                        patcher_name="change_speed_test_800",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_UP_200G/400G_TO_800G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 400G/200G to 800G Playbook (/1 port to 200G first)
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/5"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/5"],
                        },
                        speed_in_gbps=200,
                        patcher_name="change_speed_test_200",
                        port_state_change=False,
                    ),
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1"],
                        },
                        speed_in_gbps=800,
                        patcher_name="change_speed_test_800",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_UP_400G/200G_TO_800G_PLAYBOOK",
                number_of_iterations=10,
            ),
            # 400G to 800G Playbook
            SpeedFlipPlaybook(
                stages=[
                    SpeedTransitionStage(
                        endpoints={
                            "fsw003.p001.m001.qzr1": ["eth1/17/1"],
                            "rsw001.p001.m001.qzr1": ["eth1/33/1"],
                        },
                        speed_in_gbps=800,
                        patcher_name="change_speed_test_800",
                        port_state_change=False,
                    ),
                ],
                health_check_params={
                    "fsw003.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/17/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                    "rsw001.p001.m001.qzr1": {
                        "interfaces": [
                            {
                                "interface_name": "eth1/33/1",
                                "expected_speed": 800,
                            },
                        ]
                    },
                },
                playbook_name="SPEED_FLIP_51T_TEST_PORTS_UP_400G_TO_800G_PLAYBOOK",
                number_of_iterations=10,
            ),
        ],
    ).build_test_config(),
    # SPD_041: multi-patcher 400G<->800G subsume churn on 51T (fsw003 DUT).
    # 3 dual cages x 2 subports = 6 circuits, all provisioned at 400G, all to
    # peer rsw001. cage_1=eth1/17, cage_2=eth1/21, cage_3=eth1/22 (a_end).
    build_subsume_churn_test_config(
        test_config_name="SPEED_FLIP_51T_SUBSUME_CHURN",
        playbook_name="SPEED_FLIP_51T_SUBSUME_CHURN_PLAYBOOK",
        circuit_info=[
            Circuit(
                a_end_device_name="fsw003.p001.m001.qzr1",
                a_end_interface_name="eth1/17/1",
                z_end_device_name="rsw001.p001.m001.qzr1",
                z_end_interface_name="eth1/1/1",
            ),
            Circuit(
                a_end_device_name="fsw003.p001.m001.qzr1",
                a_end_interface_name="eth1/17/5",
                z_end_device_name="rsw001.p001.m001.qzr1",
                z_end_interface_name="eth1/1/5",
            ),
            Circuit(
                a_end_device_name="fsw003.p001.m001.qzr1",
                a_end_interface_name="eth1/21/1",
                z_end_device_name="rsw001.p001.m001.qzr1",
                z_end_interface_name="eth1/2/1",
            ),
            Circuit(
                a_end_device_name="fsw003.p001.m001.qzr1",
                a_end_interface_name="eth1/21/5",
                z_end_device_name="rsw001.p001.m001.qzr1",
                z_end_interface_name="eth1/2/5",
            ),
            Circuit(
                a_end_device_name="fsw003.p001.m001.qzr1",
                a_end_interface_name="eth1/22/1",
                z_end_device_name="rsw001.p001.m001.qzr1",
                z_end_interface_name="eth1/3/1",
            ),
            Circuit(
                a_end_device_name="fsw003.p001.m001.qzr1",
                a_end_interface_name="eth1/22/5",
                z_end_device_name="rsw001.p001.m001.qzr1",
                z_end_interface_name="eth1/3/5",
            ),
        ],
        churn_iterations=10,
    ),
    SPEED_FLIP_51T_SINGLE_CAGE_TWO_PORT_TEST_CONFIG,
]
