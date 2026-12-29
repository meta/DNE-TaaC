# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

# pyre-unsafe
"""Unit tests for the EBB standard pre/post-check wiring in common_health_checks.

Locks the RIB-FIB consistency retry budget: the precheck and postcheck must
retry long enough (exponential backoff) to ride out post-restart RIB->FIB
re-convergence (~117.8s observed on bag011) instead of failing a transient
recovery race.
"""

import json
import unittest

from taac.abstractions.topologies.ebb_full_scale import (
    EBB_OPENR_INJECTED_START_IPV4S_IXIA03,
    EBB_OPENR_INJECTED_START_IPV6S_IXIA03,
)
from taac.testconfigs.routing.util.bgp_ebb_health_checks import (
    create_standard_postchecks,
    create_standard_prechecks,
    get_ebb_full_scale_precheck_thresholds,
    PrecheckConvergenceBudget,
    STARTUP_CONVERGENCE_STALL_ADVISORY_BUDGET,
)
from taac.health_check.health_check import types as hc_types


def _find_check(checks, check_id):
    for check in checks:
        if check.check_id == check_id:
            return check
    raise AssertionError(f"No check with check_id={check_id!r}")


def _json_params(check):
    return json.loads(check.check_params.json_params)


class CommonHealthChecksRibFibRetryTest(unittest.TestCase):
    PRECHECK_ID = "rib_fib_consistency_precheck"
    POSTCHECK_ID = "rib_fib_consistency_postcheck"

    def test_precheck_rib_fib_retry_budget(self):
        """Precheck rides out the ~117.8s post-restart heal via 5x30s exp-backoff."""
        checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
        )
        check = _find_check(checks, self.PRECHECK_ID)
        self.assertEqual(check.name, hc_types.CheckName.BGP_RIB_FIB_CONSISTENCY_CHECK)
        params = _json_params(check)
        # 5 retries from a 30s base with 1.5x backoff -> re-checks at
        # ~30/75/142/244/396s, covering the ~117.8s daemon-restart heal.
        self.assertEqual(params["retry_count"], 5)
        self.assertEqual(params["retry_delay_seconds"], 30)
        # Heal-latency probe stays on so any residual FAIL self-classifies.
        self.assertTrue(params["rib_fib_record_heal_latency"])
        self.assertEqual(params["rib_fib_heal_latency_max_sec"], 480)

    def test_postcheck_rib_fib_retry_budget(self):
        """Postcheck uses the same budget as the precheck (unified mechanism)."""
        checks = create_standard_postchecks()
        check = _find_check(checks, self.POSTCHECK_ID)
        self.assertEqual(check.name, hc_types.CheckName.BGP_RIB_FIB_CONSISTENCY_CHECK)
        params = _json_params(check)
        self.assertEqual(params["retry_count"], 5)
        self.assertEqual(params["retry_delay_seconds"], 30.0)
        self.assertTrue(params["rib_fib_record_heal_latency"])
        self.assertEqual(params["rib_fib_heal_latency_max_sec"], 480)

    def test_precheck_retry_budget_is_overridable(self):
        """Callers can still tune the budget per playbook."""
        checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
            rib_fib_precheck_retry_count=2,
            rib_fib_precheck_retry_delay_seconds=7,
        )
        params = _json_params(_find_check(checks, self.PRECHECK_ID))
        self.assertEqual(params["retry_count"], 2)
        self.assertEqual(params["retry_delay_seconds"], 7)

    def test_precheck_can_be_skipped(self):
        """skip_rib_fib_precheck drops the baseline check entirely."""
        checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
            skip_rib_fib_precheck=True,
        )
        self.assertFalse(any(c.check_id == self.PRECHECK_ID for c in checks))


class CommonHealthChecksBgpConvergenceTest(unittest.TestCase):
    PRECHECK_ID = "startup_bgp_convergence"
    POSTCHECK_ID = "postcheck_bgp_convergence_time"

    def test_precheck_bgp_convergence_strict_assertions_relaxed(self):
        """The startup convergence precheck is wired in, but its strict
        canonical-sequence and EOR-timer-expiry assertions are TEMPORARILY
        relaxed pending the BGP++ cold-start EOR-timer fix (cold start always
        trips the prematurely-started timer). It still gates on reaching
        INITIALIZED within the convergence threshold."""
        checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
        )
        check = _find_check(checks, self.PRECHECK_ID)
        self.assertEqual(check.name, hc_types.CheckName.BGP_CONVERGENCE_CHECK)
        params = _json_params(check)
        self.assertFalse(params["validate_sequence"])
        self.assertFalse(params["fail_on_eor_expired"])
        self.assertEqual(params["convergence_threshold"], 600)

    def test_postcheck_convergence_sequence_validation_relaxed(self):
        """The convergence postcheck no longer validates the canonical sequence
        (temporarily disabled pending the BGP++ cold-start EOR-timer fix). Its
        pre-existing fail_on_eor_expired default is left untouched."""
        checks = create_standard_postchecks()
        check = _find_check(checks, self.POSTCHECK_ID)
        self.assertEqual(check.name, hc_types.CheckName.BGP_CONVERGENCE_CHECK)
        params = _json_params(check)
        self.assertFalse(params["validate_sequence"])
        self.assertTrue(params["fail_on_eor_expired"])

    def test_bgp_convergence_precheck_can_be_skipped(self):
        """check_bgp_convergence=False drops the convergence precheck."""
        checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
            check_bgp_convergence=False,
        )
        self.assertFalse(any(c.check_id == self.PRECHECK_ID for c in checks))

    def test_default_budget_caps_observation_at_the_sla(self):
        """The default hard cap equals the SLA, which is what the runtime does
        when the cap is omitted, and the advisory opt-out is not serialized."""
        checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
        )
        params = _json_params(_find_check(checks, self.PRECHECK_ID))
        self.assertEqual(600, params["convergence_threshold"])
        self.assertEqual(600, params["hard_timeout_seconds"])
        self.assertNotIn("fail_on_converged_late", params)

    def test_stall_advisory_budget_keeps_the_sla_and_relaxes_the_verdict(self):
        """The per-binding stall budget observes past the SLA and makes a
        late-but-complete startup advisory, without moving the SLA."""
        checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
            convergence_budget=STARTUP_CONVERGENCE_STALL_ADVISORY_BUDGET,
        )
        params = _json_params(_find_check(checks, self.PRECHECK_ID))
        self.assertEqual(600, params["convergence_threshold"])
        self.assertEqual(1200, params["hard_timeout_seconds"])
        self.assertFalse(params["fail_on_converged_late"])

    def test_per_binding_budget_is_threaded(self):
        checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
            convergence_budget=PrecheckConvergenceBudget(
                threshold_seconds=900,
                hard_timeout_seconds=1800,
            ),
        )
        params = _json_params(_find_check(checks, self.PRECHECK_ID))
        self.assertEqual(900, params["convergence_threshold"])
        self.assertEqual(1800, params["hard_timeout_seconds"])
        self.assertNotIn("fail_on_converged_late", params)

    def test_budget_rejects_a_cap_below_the_sla(self):
        """A cap under the SLA can never observe a breach, so it is rejected
        where it is written rather than at runtime."""
        with self.assertRaises(ValueError):
            PrecheckConvergenceBudget(
                threshold_seconds=600,
                hard_timeout_seconds=300,
            )


class CommonHealthChecksHardwareCapacityTest(unittest.TestCase):
    PRECHECK_ID = "startup_hardware_capacity_baseline"

    def test_hardware_capacity_precheck_is_enabled_by_default(self):
        checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
        )

        self.assertEqual(1, sum(c.check_id == self.PRECHECK_ID for c in checks))

    def test_hardware_capacity_precheck_can_be_omitted(self):
        checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
            check_hardware_capacity=False,
        )

        self.assertFalse(any(c.check_id == self.PRECHECK_ID for c in checks))

    def test_hardware_capacity_precheck_retry_covers_rib_fib_settling_window(self):
        """The capacity gate must not give up while RIB-FIB is still sweeping.

        Both prechecks start together after setup withdraws routes, while
        FibAgent still holds the withdrawn nexthop groups, so the capacity
        budget matches the RIB-FIB 5x30s backoff (re-checks at
        ~30/75/142/244/396s). The FEC threshold itself is unchanged: a
        persistently over-capacity device still fails.
        """
        checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
        )
        params = _json_params(_find_check(checks, self.PRECHECK_ID))
        self.assertEqual(params["retry_count"], 5)
        self.assertEqual(params["retry_delay_seconds"], 30)
        self.assertEqual(params["retry_delay_multiplier"], 1.5)

    def test_hardware_capacity_precheck_serializes_check_ecmp_levels_opt_out(self):
        default_checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
        )
        default_params = _json_params(_find_check(default_checks, self.PRECHECK_ID))
        self.assertNotIn("check_ecmp_levels", default_params)

        full_scale_checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
            precheck_thresholds=get_ebb_full_scale_precheck_thresholds(),
        )
        full_scale_params = _json_params(
            _find_check(full_scale_checks, self.PRECHECK_ID)
        )
        self.assertEqual(25_000, full_scale_params["fec_threshold"])
        self.assertEqual(1_000, full_scale_params["ecmp_threshold"])
        self.assertFalse(full_scale_params["check_ecmp_levels"])


class CommonHealthChecksCpuLoadAverageTest(unittest.TestCase):
    PRECHECK_ID = "startup_cpu_load_average_baseline"

    def test_cpu_load_average_precheck_is_enabled_by_default(self):
        checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
        )

        self.assertEqual(1, sum(c.check_id == self.PRECHECK_ID for c in checks))

    def test_cpu_load_average_precheck_can_be_omitted(self):
        checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
            check_cpu_load_average=False,
        )

        self.assertFalse(any(c.check_id == self.PRECHECK_ID for c in checks))


class CommonHealthChecksIbgpPnhTest(unittest.TestCase):
    PRECHECK_ID = "startup_ibgp_pnh_verification"

    def test_pnh_precheck_uses_bound_openr_route_ranges(self):
        start_ipv4s = EBB_OPENR_INJECTED_START_IPV4S_IXIA03[:2]
        start_ipv6s = EBB_OPENR_INJECTED_START_IPV6S_IXIA03[:2]

        checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
            check_ibgp_pnh=True,
            ibgp_pnh_start_ipv4s=start_ipv4s,
            ibgp_pnh_start_ipv6s=start_ipv6s,
        )

        params = _json_params(_find_check(checks, self.PRECHECK_ID))
        self.assertEqual(list(start_ipv4s), params["start_ipv4s"])
        self.assertEqual(list(start_ipv6s), params["start_ipv6s"])

    def test_pnh_precheck_preserves_legacy_defaults_for_direct_callers(self):
        checks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
            check_ibgp_pnh=True,
        )

        params = _json_params(_find_check(checks, self.PRECHECK_ID))
        self.assertNotIn("start_ipv4s", params)
        self.assertNotIn("start_ipv6s", params)


if __name__ == "__main__":
    unittest.main()


class IbgpPnhInjectionScalePropagationTest(unittest.TestCase):
    """The readiness check must describe the population setup injected.

    The check previously received only the range starts and fell back to the
    runtime's own defaults of 63 nodes at stride 2. Those happen to equal the
    FY26 scale, so FY26 validated the right population by coincidence of two
    independent defaults rather than by construction. Count and stride now
    travel with the starts from the one resolved plan, which removes the
    coincidence and makes any non-FY26 scale -- FY27, or any override --
    validate the population its own setup injected instead of silently
    checking 63.
    """

    def _pnh_payload(self, **kwargs):
        prechecks = create_standard_prechecks(
            peergroup_ibgp_v6="EB-EB-V6",
            peergroup_ibgp_v4="EB-EB-V4",
            check_ibgp_pnh=True,
            ibgp_pnh_start_ipv4s=EBB_OPENR_INJECTED_START_IPV4S_IXIA03,
            ibgp_pnh_start_ipv6s=EBB_OPENR_INJECTED_START_IPV6S_IXIA03,
            **kwargs,
        )
        check = _find_check(prechecks, "startup_ibgp_pnh_verification")
        return json.loads(check.check_params.json_params)

    def test_fy26_scale_reaches_the_readiness_check(self) -> None:
        payload = self._pnh_payload(ibgp_pnh_count=63, ibgp_pnh_step=2)

        self.assertEqual(63, payload["count"])
        self.assertEqual(2, payload["step"])
        self.assertEqual(
            list(EBB_OPENR_INJECTED_START_IPV4S_IXIA03), payload["start_ipv4s"]
        )
        self.assertEqual(
            list(EBB_OPENR_INJECTED_START_IPV6S_IXIA03), payload["start_ipv6s"]
        )

    def test_fy27_scale_reaches_the_readiness_check(self) -> None:
        payload = self._pnh_payload(ibgp_pnh_count=80, ibgp_pnh_step=2)

        self.assertEqual(80, payload["count"])
        self.assertEqual(2, payload["step"])

    def test_omitted_scale_serializes_the_legacy_payload(self) -> None:
        """A caller with no resolved plan emits exactly what it used to."""
        payload = self._pnh_payload()

        self.assertNotIn("count", payload)
        self.assertNotIn("step", payload)
        self.assertEqual(
            {
                "expected_openr_metric",
                "expected_openr_ad",
                "start_ipv4s",
                "start_ipv6s",
            },
            set(payload),
        )
