# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

"""Declarative device-local stages; the caller supplies the protected binding."""

from taac.health_checks.healthcheck_definitions import (
    create_device_core_dumps_check,
    create_systemctl_active_state_check,
    create_wedge_agent_configured_check,
)
from taac.playbooks.playbook_definitions import (
    create_stages_playbook,
)
from taac.stages.stage_definitions import create_steps_stage
from taac.steps.step_definitions import create_custom_step
from taac.test_as_a_config import types as taac

PLAYBOOK_NAME = "ni_device_vrf_local"
STAGES = ("create_bind_route64", "replace_route128", "withdraw_routes", "unbind_delete")


def step_params(stage: str) -> dict[str, str | bool]:
    return {
        "custom_step_name": "nicp_device_local",
        "stage": stage,
        "skip_start_traffic": True,
    }


def _health_checks() -> list[taac.PointInTimeHealthCheck]:
    return [
        create_wedge_agent_configured_check(),
        create_systemctl_active_state_check(
            services_json=[
                "fboss_sw_agent",
                "fboss_hw_agent@0",
                "bgpd",
                "fsdb",
                "vrf_agent",
            ]
        ),
        create_device_core_dumps_check(use_start_time=True),
    ]


def get_nicp_device_prechecks() -> list[taac.PointInTimeHealthCheck]:
    """Device health after provisioning, before the first programming step."""
    return _health_checks()


def get_nicp_device_postchecks() -> list[taac.PointInTimeHealthCheck]:
    """Repeat device health while the provisioned stack is still running."""
    return _health_checks()


def get_ni_device_vrf_local_playbook() -> taac.Playbook:
    book = create_stages_playbook(
        name=PLAYBOOK_NAME,
        description="Verify local vrfAgent, FBOSS and BGP++ state on one TH5 RTSW",
        stages=[
            create_steps_stage(
                stage_id=stage,
                terminate_on_step_failure=True,
                steps=[create_custom_step(step_params(stage), description=stage)],
            )
            for stage in STAGES
        ],
    )
    return book(
        prechecks=get_nicp_device_prechecks(), postchecks=get_nicp_device_postchecks()
    )
