# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe
import asyncio
import os
import time
import typing as t

TAAC_OSS = os.environ.get("TAAC_OSS", "").lower() in ("1", "true", "yes")

if not TAAC_OSS:
    from taac.internal.ods_utils import async_query_ods
from taac.utils.driver_factory import async_get_device_driver
from taac.utils.oss_taac_lib_utils import (
    ConsoleFileLogger,
    get_root_logger,
)


LOGGER: ConsoleFileLogger = get_root_logger()


def _parse_memory_value(mem_str: str) -> int:
    """
    Parse memory value from string format to KB.

    Handles formats like:
    - "288236" (KB)
    - "3.3g" (GB)
    - "1.5m" (MB)

    Args:
        mem_str: Memory value as string

    Returns:
        Memory value in KB

    Note:
        Inlined here in Phase 5.0f to break the `utils/` -> `tasks/` cross-layer
        import. The original definition still lives in `tasks/periodic_tasks.py`
        for callers within that module; this is a small enough function (one
        regex-free string parse) that duplication is preferable to introducing
        a third "memory_utils" module just to host one symbol.
    """
    mem_str = mem_str.strip().lower()

    if mem_str.endswith("g"):
        # Convert GB to KB
        return int(float(mem_str[:-1]) * 1024 * 1024)
    elif mem_str.endswith("m"):
        # Convert MB to KB
        return int(float(mem_str[:-1]) * 1024)
    else:
        # Already in KB
        return int(mem_str)


if not TAAC_OSS:

    async def async_get_memory_current_pct(
        hostname: str,
        slice: str,
        start_time: int,
        end_time: int,
        pct: t.Optional[int] = None,
    ) -> float:
        key_desc = f"cgroup.slice.{slice}.memory.current"
        result = await async_query_ods(
            entity_desc=hostname,
            key_desc=key_desc,
            transform_desc=f"pct({pct})" if pct else "",
            start_time=start_time,
            end_time=end_time,
        )
        LOGGER.debug(result)
        return float(list(result[hostname][key_desc].values())[-1])

    async def async_get_memory_current_pct_summed(
        hostname: str,
        slice: str,
        start_time: int,
        end_time: int,
        pct: t.Optional[int] = None,
    ) -> float:
        # memory.current is exported only for leaf cgroups, never the
        # slice aggregate: regex-sum the leaves per timestamp (no
        # intermediate aggregates, so no double-counting). Empty result
        # (e.g. ODS throttling) falls back to 0, not KeyError.
        key_desc = f"regex(cgroup.slice.{slice}.*.memory.current)"
        result = await async_query_ods(
            entity_desc=hostname,
            key_desc=key_desc,
            transform_desc=f"pct({pct})" if pct else "",
            start_time=start_time,
            end_time=end_time,
        )
        LOGGER.debug(result)
        series_by_key = result.get(hostname, {}) if result else {}
        if not series_by_key:
            LOGGER.warning(
                f"No ODS memory.current data for {hostname} slice={slice}; "
                "using 0 for current memory"
            )
            return 0.0
        totals: dict[int, float] = {}
        for series in series_by_key.values():
            for timestamp, value in series.items():
                totals[timestamp] = totals.get(timestamp, 0.0) + float(value)
        if not totals:
            LOGGER.warning(
                f"Empty ODS memory.current series for {hostname} slice={slice}; "
                "using 0 for current memory"
            )
            return 0.0
        return float(totals[max(totals)])
else:
    # OSS stub - this function requires Meta-internal ODS
    async def async_get_memory_current_pct(
        hostname: str,
        slice: str,
        start_time: int,
        end_time: int,
        pct: t.Optional[int] = None,
    ) -> float:
        raise NotImplementedError(
            "async_get_memory_current_pct requires Meta-internal ODS and is not available in OSS mode"
        )

    async def async_get_memory_current_pct_summed(
        hostname: str,
        slice: str,
        start_time: int,
        end_time: int,
        pct: t.Optional[int] = None,
    ) -> float:
        raise NotImplementedError(
            "async_get_memory_current_pct_summed requires Meta-internal ODS and is not available in OSS mode"
        )


def _mean(values: t.Sequence[float]) -> float:
    """Arithmetic mean of ``values`` (0.0 for an empty sequence).

    Used for the full-window steady/stable metric so a caller averages every
    sample instead of trusting a single (flaky) snapshot.
    """
    return sum(values) / len(values) if values else 0.0


def _steady_tail_sample_count(sample_count: int) -> int:
    """Return the historical final-20%-window size, with a one-sample floor."""
    if sample_count <= 0:
        return 0
    # Preserve the original floor(20% * N) definition for comparability with
    # historical runs. The one-sample floor only fixes the old empty slice for
    # N < 5; using ceil(N / 5) would silently widen many historical windows.
    return max(1, sample_count // 5)


def high_cpu_span_seconds(high_cpu_elapsed_times: t.Sequence[float]) -> float:
    """Elapsed span from the first to the last above-threshold CPU sample.

    Approximates the sustained-high-CPU duration as the time between the first
    and last high-CPU sample (0.0 for fewer than two such samples). Used instead
    of peak CPU, which is a single-sample transient during BGP++ convergence.
    Assumes ``high_cpu_elapsed_times`` is in chronological (sample) order.
    """
    if len(high_cpu_elapsed_times) < 2:
        return 0.0
    return high_cpu_elapsed_times[-1] - high_cpu_elapsed_times[0]


async def _wait_for_next_sample(
    sleep_time: float,
    stop_event: t.Optional[asyncio.Event],
) -> None:
    if stop_event is None:
        await asyncio.sleep(sleep_time)
        return
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=sleep_time)
    except asyncio.TimeoutError:
        pass


async def _wait_for_initial_processes(
    driver: t.Any,
    hostname: str,
    process_name: str,
    timeout_seconds: float,
    poll_interval_seconds: float,
) -> t.Mapping[t.Any, t.Mapping[str, t.Any]]:
    """Return the first process snapshot containing ``process_name``."""
    if poll_interval_seconds <= 0:
        raise ValueError("process poll interval must be positive")

    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            output = await driver.async_get_processes_top()
        except Exception as error:
            LOGGER.warning(
                f"Failed while waiting for {process_name} on {hostname}: {error}"
            )
        else:
            # Parse outside the transport retry handler so malformed driver
            # output and programming errors fail immediately instead of being
            # disguised as a process-start timeout.
            processes = output.get("processes", {})
            if any(
                process_name in str(process_data.get("cmd", ""))
                for process_data in processes.values()
            ):
                return processes

        remaining_seconds = deadline - time.monotonic()
        if remaining_seconds <= 0:
            raise TimeoutError(
                f"Timed out after {timeout_seconds}s waiting for {process_name} "
                f"on {hostname}"
            )
        await asyncio.sleep(min(poll_interval_seconds, remaining_seconds))


async def async_collect_peak_cpu_memory(  # noqa: C901
    hostname: str,
    process_name: str,
    duration_seconds: int,
    interval_seconds: int = 30,
    steady_mem: bool = False,
    high_cpu_threshold_percent: float = 50.0,
    wait_for_process_timeout_seconds: float = 0.0,
    process_poll_interval_seconds: float = 1.0,
    stop_event: t.Optional[asyncio.Event] = None,
    steady_state_event: t.Optional[asyncio.Event] = None,
    steady_samples_ready_event: t.Optional[asyncio.Event] = None,
    steady_sample_threshold: int = 0,
) -> t.Dict[str, float]:
    """
    Collect CPU and memory samples for a process and return peak values.

    Uses driver's async_get_processes_top() method to collect samples at regular intervals.
    Useful for monitoring resource usage during test iterations.

    Args:
        hostname: Device hostname
        process_name: Process name to monitor (e.g., "bgpd_main")
        duration_seconds: Duration to monitor in seconds
        interval_seconds: Sampling interval in seconds (default: 30s)
        wait_for_process_timeout_seconds: When positive, wait this long for the
            process before starting the measurement clock.
        process_poll_interval_seconds: Process-start polling interval.
        stop_event: Optional signal to finish after the current sample. This lets
            adaptive workflows collect the complete trigger-to-settle window
            without waiting out the worst-case duration after early convergence.
        steady_state_event: Optional event marking the beginning of an exact
            steady-state window. When supplied, steady values use only samples
            collected after this event instead of the final 20% of all samples.
        steady_samples_ready_event: Optional event set once
            ``steady_sample_threshold`` steady samples are recorded.
        steady_sample_threshold: Steady-sample count that sets
            ``steady_samples_ready_event`` (0 disables).

    Returns:
        Dict containing:
        - peak_cpu_percent: Peak CPU usage percentage
        - peak_memory_mb: Peak memory usage in megabytes
        - avg_cpu_percent: Full-window mean CPU% across all samples
        - avg_memory_mb: Full-window mean memory (MB) across all samples --
          the robust steady/stable value (vs a single flaky snapshot)
        - steady_cpu_percent: Mean CPU over the explicit steady window, or the
          final 20% of samples when no boundary event is supplied
        - steady_memory_mb: Mean memory over the explicit steady window, or the
          final 20% of samples when no boundary event is supplied
        - process_pid: Most recently observed PID for the measured process
        - process_pid_change_count: Number of PID changes observed in the window
        - process_sample_count: Number of samples that matched the process
        - sample_count: Backward-compatible alias for process_sample_count
        - process_pid_changed: 1.0 if the observed process PID changed
        - steady_sample_count: Number of samples used for steady-state values
        - stopped_by_event: 1 when stop_event ended the window, otherwise 0

    Raises:
        RuntimeError: No process sample was collected during monitoring, or an
            explicit steady-state boundary was supplied but no process sample
            was collected after that boundary.

    Example:
        >>> peak_stats = await async_collect_peak_cpu_memory(
        ...     hostname="rsw1aa.p001.f01.frc3",
        ...     process_name="bgpd_main",
        ...     duration_seconds=600,
        ...     interval_seconds=30
        ... )
        >>> print(f"Peak CPU: {peak_stats['peak_cpu_percent']:.2f}%")
        >>> print(f"Peak Memory: {peak_stats['peak_memory_mb']:.2f}MB")
    """
    driver = await async_get_device_driver(hostname)
    initial_processes: t.Optional[t.Mapping[t.Any, t.Mapping[str, t.Any]]] = None
    if wait_for_process_timeout_seconds > 0:
        initial_processes = await _wait_for_initial_processes(
            driver=driver,
            hostname=hostname,
            process_name=process_name,
            timeout_seconds=wait_for_process_timeout_seconds,
            poll_interval_seconds=process_poll_interval_seconds,
        )

    max_cpu = 0.0
    max_memory_mb = 0.0
    process_pid = 0.0
    process_pid_change_count = 0
    sample_count = 0
    # Monotonic clock: all elapsed-duration math below (loop bound, sustained-CPU
    # timestamps, inter-sample sleep) must be immune to wall-clock/NTP steps.
    start_time = time.monotonic()
    memory_record: t.List[float] = []
    cpu_record: t.List[float] = []
    steady_memory_record: t.List[float] = []
    steady_cpu_record: t.List[float] = []
    steady_memory = 0.0
    steady_cpu = 0.0
    steady_sample_count = 0
    stopped_by_event = False
    # Peak CPU is a single-sample transient (BGP++ momentarily spikes to ~100%
    # during convergence, then idles). The meaningful signal is how LONG CPU
    # stays elevated -- collect the elapsed timestamp of every above-threshold
    # sample; count + first->last span are derived after the loop.
    high_cpu_elapsed_times: t.List[float] = []

    LOGGER.info(
        f"Starting CPU/memory monitoring for {process_name} on {hostname} "
        f"(duration={duration_seconds}s, interval={interval_seconds}s)"
    )

    while (time.monotonic() - start_time) < duration_seconds:
        sample_count += 1
        sample_in_steady_window = (
            steady_state_event is not None and steady_state_event.is_set()
        )

        try:
            # Use existing driver method - same as ProcessMonitorTask
            if initial_processes is None:
                output = await driver.async_get_processes_top()
                processes = output.get("processes", {})
            else:
                processes = initial_processes
                initial_processes = None

            # Find the target process and get its metrics
            for pid, process_data in processes.items():
                cmd = process_data.get("cmd", "")
                if process_name in cmd:
                    observed_pid = float(pid)

                    if process_pid and observed_pid != process_pid:
                        process_pid_change_count += 1

                        LOGGER.warning(
                            f"{process_name} PID changed from {int(process_pid)} "
                            f"to {int(observed_pid)} during monitoring; "
                            "reporting the latest PID"
                        )

                    process_pid = observed_pid
                    cpu_pct = float(process_data.get("cpuPct", 0))
                    resident_mem_str = str(process_data.get("residentMem", "0"))

                    # Parse memory using existing utility function
                    # _parse_memory_value returns KB, convert to MB
                    memory_kb = _parse_memory_value(resident_mem_str)
                    memory_mb = memory_kb / 1024.0
                    # Record every sample so callers can take a full-window mean
                    # (the robust steady/stable value) instead of a single flaky
                    # end-of-soak snapshot.
                    cpu_record.append(cpu_pct)
                    memory_record.append(memory_mb)
                    if sample_in_steady_window:
                        steady_cpu_record.append(cpu_pct)
                        steady_memory_record.append(memory_mb)
                        if (
                            steady_samples_ready_event is not None
                            and steady_sample_threshold > 0
                            and len(steady_memory_record) >= steady_sample_threshold
                        ):
                            steady_samples_ready_event.set()

                    # Track peaks
                    max_cpu = max(max_cpu, cpu_pct)
                    max_memory_mb = max(max_memory_mb, memory_mb)

                    if cpu_pct > high_cpu_threshold_percent:
                        high_cpu_elapsed_times.append(time.monotonic() - start_time)

                    LOGGER.info(
                        f"Sample {sample_count}: {process_name} - "
                        f"CPU={cpu_pct:.2f}%, Memory={memory_mb:.2f}MB"
                    )
                    break

        except Exception as e:
            LOGGER.warning(
                f"Failed to collect sample {sample_count} for {process_name}: {str(e)}"
            )

        # Sleep until next sample
        elapsed = time.monotonic() - start_time
        if stop_event is not None and stop_event.is_set():
            stopped_by_event = True
            break
        if elapsed < duration_seconds:
            sleep_time = min(interval_seconds, duration_seconds - elapsed)
            if stop_event is None:
                await _wait_for_next_sample(sleep_time, stop_event)
            else:
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=sleep_time)
                except asyncio.TimeoutError:
                    pass
                else:
                    stopped_by_event = True
                    break

    high_cpu_sample_count = len(high_cpu_elapsed_times)
    high_cpu_duration_seconds = high_cpu_span_seconds(high_cpu_elapsed_times)

    LOGGER.info(
        f"Monitoring completed for {process_name} on {hostname} - "
        f"Peak CPU: {max_cpu:.2f}%, Peak Memory: {max_memory_mb:.2f}MB"
    )
    LOGGER.info(
        f"Sustained high CPU (>{high_cpu_threshold_percent:.0f}%): "
        f"{high_cpu_sample_count} sample(s) spanning ~{high_cpu_duration_seconds:.0f}s "
        "(first->last) -- peak is a transient, this span is the signal"
    )
    # Full-window means across all samples -- the robust steady/stable value a
    # caller should gate on. Memory is sticky, so its mean over the soak is the
    # true steady state (a single end-of-soak snapshot is flaky). Computed for
    # every call, independent of steady_mem.
    if steady_state_event is None and not memory_record:
        raise RuntimeError(
            f"No {process_name} samples were collected during monitoring"
        )
    avg_cpu_percent = _mean(cpu_record)
    avg_memory_mb = _mean(memory_record)

    # These fields are part of the stable return schema, so populate them even
    # for legacy callers that did not opt into the additional steady-state log.
    # Returning zero after successful sampling is indistinguishable from a real
    # idle process and can make a resource gate pass on fabricated evidence.
    if steady_state_event is None:
        steady_sample_count = _steady_tail_sample_count(len(memory_record))
        steady_memory = _mean(memory_record[-steady_sample_count:])
        steady_cpu = _mean(cpu_record[-steady_sample_count:])
    else:
        steady_sample_count = len(steady_memory_record)
        if steady_sample_count == 0:
            raise RuntimeError(
                f"No {process_name} samples were collected after the "
                "steady-state boundary"
            )
        steady_memory = _mean(steady_memory_record)
        steady_cpu = _mean(steady_cpu_record)
    if steady_mem:
        LOGGER.info(f"Steady State Memory: {steady_memory:.2f}MB")
        LOGGER.info(f"Steady State CPU: {steady_cpu:.2f}%")

    LOGGER.info(
        f"Full-window mean over {len(memory_record)} sample(s): "
        f"CPU={avg_cpu_percent:.2f}%, Memory={avg_memory_mb:.2f}MB"
    )

    return {
        "peak_cpu_percent": max_cpu,
        "peak_memory_mb": max_memory_mb,
        "avg_cpu_percent": avg_cpu_percent,
        "avg_memory_mb": avg_memory_mb,
        "steady_cpu_percent": steady_cpu,
        "steady_memory_mb": steady_memory,
        "high_cpu_sample_count": float(high_cpu_sample_count),
        "high_cpu_duration_seconds": high_cpu_duration_seconds,
        "process_pid": process_pid,
        "process_pid_change_count": float(process_pid_change_count),
        "process_sample_count": float(len(memory_record)),
        "sample_count": float(len(memory_record)),
        "process_pid_changed": float(process_pid_change_count > 0),
        "steady_sample_count": float(steady_sample_count),
        "stopped_by_event": 1.0 if stopped_by_event else 0.0,
    }


async def async_get_current_memory_mb(
    hostname: str,
    process_name: str,
) -> float:
    """
    Get current memory usage for a process in MB.

    Quick snapshot (no monitoring period) - useful for checking memory at a specific point in time.

    Args:
        hostname: Device hostname
        process_name: Process name to check (e.g., "bgpd_main")

    Returns:
        float: Current memory usage in MB, or 0.0 if process not found

    Example:
        >>> memory_mb = await async_get_current_memory_mb(
        ...     hostname="eb03.lab.ash6",
        ...     process_name="bgpd_main"
        ... )
        >>> print(f"Current memory: {memory_mb:.2f} MB")
    """
    driver = await async_get_device_driver(hostname)

    try:
        output = await driver.async_get_processes_top()
        processes = output.get("processes", {})

        # Find the target process
        for _pid, process_data in processes.items():
            cmd = process_data.get("cmd", "")
            if process_name in cmd:
                resident_mem_str = str(process_data.get("residentMem", "0"))
                # Parse memory using existing utility (_parse_memory_value returns KB)
                memory_kb = _parse_memory_value(resident_mem_str)
                memory_mb = memory_kb / 1024.0
                return memory_mb

        LOGGER.warning(f"Process {process_name} not found on {hostname}")
        return 0.0

    except Exception as e:
        LOGGER.error(f"Failed to get memory for {process_name} on {hostname}: {str(e)}")
        return 0.0


async def async_get_current_cpu_and_memory(
    hostname: str,
    process_name: str,
) -> t.Dict[str, float]:
    """
    Get current CPU and memory usage for a process.

    Quick snapshot (no monitoring period) - useful for checking stable state.

    Args:
        hostname: Device hostname
        process_name: Process name to check (e.g., "bgpd_main")

    Returns:
        Dict with:
        - cpu_percent: Current CPU usage percentage
        - memory_mb: Current memory usage in MB
        Returns 0.0 for both if process not found

    Example:
        >>> stats = await async_get_current_cpu_and_memory(
        ...     hostname="eb03.lab.ash6",
        ...     process_name="bgpd_main"
        ... )
        >>> print(f"CPU: {stats['cpu_percent']:.2f}%, Memory: {stats['memory_mb']:.2f} MB")
    """
    driver = await async_get_device_driver(hostname)

    try:
        output = await driver.async_get_processes_top()
        processes = output.get("processes", {})

        # Find the target process
        for _pid, process_data in processes.items():
            cmd = process_data.get("cmd", "")
            if process_name in cmd:
                cpu_percent = float(process_data.get("cpuPct", 0))
                resident_mem_str = str(process_data.get("residentMem", "0"))
                # Parse memory using existing utility (_parse_memory_value returns KB)
                memory_kb = _parse_memory_value(resident_mem_str)
                memory_mb = memory_kb / 1024.0

                return {
                    "cpu_percent": cpu_percent,
                    "memory_mb": memory_mb,
                }

        LOGGER.warning(f"Process {process_name} not found on {hostname}")
        return {"cpu_percent": 0.0, "memory_mb": 0.0}

    except Exception as e:
        LOGGER.error(
            f"Failed to get CPU/memory for {process_name} on {hostname}: {str(e)}"
        )
        return {"cpu_percent": 0.0, "memory_mb": 0.0}


async def async_deploy_cpu_stress(
    hostname: str,
    n: int = 5000,
    duration_seconds: int = 3600,
) -> bool:
    """Deploy and launch a CPU stress script on the device via chunked base64."""
    import base64

    from taac.task_definitions import (
        CPU_STRESS_REMOTE_PATH,
        CPU_STRESS_SCRIPT,
    )
    from taac.utils.arista_utils import find_pid_in_output

    b64 = base64.b64encode(CPU_STRESS_SCRIPT.encode()).decode()
    driver = await async_get_device_driver(hostname)

    try:
        LOGGER.info("  Deploying CPU stress script...")
        chunk_size = 120
        chunks = [b64[i : i + chunk_size] for i in range(0, len(b64), chunk_size)]
        for i, chunk in enumerate(chunks):
            op = ">" if i == 0 else ">>"
            await driver.async_run_cmd_on_shell(
                f"bash echo '{chunk}' {op} /tmp/cpu_stress.b64"
            )
        await driver.async_run_cmd_on_shell(
            f"bash base64 -d /tmp/cpu_stress.b64 > {CPU_STRESS_REMOTE_PATH}"
        )
        await driver.async_run_cmd_on_shell("bash rm -f /tmp/cpu_stress.b64")

        LOGGER.info(f"  Launching: python3 cpu_stress.py {n} {duration_seconds}")
        launch_cmd = (
            f"bash sudo su\n"
            f"nohup python3 {CPU_STRESS_REMOTE_PATH} {n} {duration_seconds}"
            f" > /tmp/cpu_stress.log 2>&1 &\n"
            f"exit"
        )
        await driver.async_run_cmd_on_shell(launch_cmd)
        await asyncio.sleep(2)

        check = await driver.async_run_cmd_on_shell("bash pgrep -f cpu_stress.py")
        pid = find_pid_in_output(check)
        if pid:
            LOGGER.info(f"  CPU stress running (PID: {pid})")
            return True
        else:
            LOGGER.warning(
                f"  CPU stress not found after launch (pgrep output: {repr(check)})"
            )
            log_out = await driver.async_run_cmd_on_shell(
                "bash cat /tmp/cpu_stress.log"
            )
            if log_out and log_out.strip():
                LOGGER.warning(f"  cpu_stress.log: {log_out.strip()[:200]}")
            return False
    except Exception as e:
        LOGGER.warning(f"  Failed to deploy CPU stress: {e}")
        return False


async def async_cleanup_cpu_stress(hostname: str) -> None:
    """Kill the CPU stress script on the device."""
    from taac.task_definitions import CPU_STRESS_REMOTE_PATH

    try:
        driver = await async_get_device_driver(hostname)
        await driver.async_run_cmd_on_shell(
            f"bash sudo su\npkill -f {CPU_STRESS_REMOTE_PATH} || true\nexit"
        )
        await driver.async_run_cmd_on_shell(f"bash rm -f {CPU_STRESS_REMOTE_PATH}")
        LOGGER.info("  CPU stress cleaned up")
    except Exception as e:
        LOGGER.warning(f"  Failed to cleanup CPU stress: {e}")
