# Copyright (c) Meta Platforms, Inc. and affiliates.
# pyre-unsafe
import os
import typing as t

TAAC_OSS = os.environ.get("TAAC_OSS", "").lower() in ("1", "true", "yes")

# Gate all internal tasks that have Meta-specific dependencies.
# `t.TYPE_CHECKING or` keeps the real classes visible to Pyre (which can't
# statically resolve the runtime TAAC_OSS env check) so the conditional
# TASK_REGISTRY.extend() below doesn't trip "may be uninitialized".
if t.TYPE_CHECKING or not TAAC_OSS:
    from taac.internal.tasks.bgp_clear_route_filter_task import (
        BgpClearRouteFilterTask,
    )
    from taac.internal.tasks.bgp_lifecycle_convergence_task import (
        BgpLifecycleConvergenceTask,
    )
    from taac.internal.tasks.bgp_peer_group_config_task import (
        GetEnforceFirstAsRejectsTask,
        SetPeerGroupEnforceFirstAsTask,
    )
    from taac.internal.tasks.bgp_queue_backpressure_poll_task import (
        BgpQueueBackpressurePoll,
    )
    from taac.internal.tasks.bgp_replace_peers_task import (
        ReplaceBgpPeersTask,
        RestoreBgpPeersTask,
    )
    from taac.internal.tasks.bgp_route_registry_cleanup_task import (
        BgpRouteRegistryCleanupTask,
    )
    from taac.internal.tasks.bgp_set_peer_groups_policy_task import (
        BgpSetPeerGroupsPolicyTask,
    )
    from taac.internal.tasks.bgp_set_peers_policy_task import (
        BgpSetPeersPolicyTask,
    )
    from taac.internal.tasks.bgp_set_route_filter_task import (
        BgpSetRouteFilterTask,
    )
    from taac.internal.tasks.bgp_setting_config_task import (
        DisableMedComparisonTask,
        EnableMedComparisonTask,
        SetBgpSettingConfigTask,
    )
    from taac.internal.tasks.bgp_verify_received_routes_task import (
        BgpVerifyReceivedRoutesTask,
    )
    from taac.internal.tasks.bgp_weight_policy_task import (
        AddBgpWeightPolicyTask,
        RemoveBgpWeightPolicyTask,
    )
    from taac.internal.tasks.device_provisioning_task import (
        DeviceProvisioningTask,
    )
    from taac.internal.tasks.eos_compiler_lifecycle_task import (
        EosCompilerLifecycleTask,
    )
    from taac.internal.tasks.eos_os_upgrade_task import (
        EosOsUpgradeTask,
    )
    from taac.internal.tasks.ixia_preflight_task import (
        IxiaPreflightTask,
    )
    from taac.internal.tasks.openr_fib_programming_task import (
        OpenRFibProgrammingTask,
    )
    from taac.internal.tasks.openr_route_action_task import (
        OpenRRouteActionTask,
    )
    from taac.internal.tasks.openr_scale_cold_boot_fixture_task import (
        OpenRScaleColdBootFixtureTask,
    )
    from taac.internal.tasks.openr_scale_cold_boot_monitor import (
        OpenRScaleColdBootMonitor,
    )
    from taac.internal.tasks.openr_scale_isolation_task import (
        OpenRScaleIsolationTask,
    )
    from taac.internal.tasks.openr_scale_link_fixture_task import (
        OpenRScaleLinkFixtureTask,
    )
    from taac.tasks.bgp_policy_generator_task import (
        GenerateCommunityBgpPolicyAndInjectTask,
        GenerateCommunityBgpPolicyTask,
        GenerateMultipleCommunityBgpPoliciesTask,
    )

    # Meta-internal deps (internal.driver / netcastle.paramiko_utils): not shipped in OSS.
    from taac.tasks.deploy_exabgp_task import (
        CleanupExaBGPTask,
        DeployExaBGPTask,
    )
    from taac.tasks.eos import (
        AddEosBgpPrefixListToPeerGroup,
        BackupRunningConfigTask,
        ConfigureEosParallelBgpPeers,
        CreateEosBgpPeerGroup,
        RestoreRunningConfigTask,
        WaitForEosInterfacesTask,
    )
    from taac.tasks.fpf_collector_tasks import (
        FpfStartCollectorsTask,
        FpfStopCollectorsTask,
        FpfWithdrawStalePrefixesTask,
    )
    from taac.tasks.fpf_ib_traffic_task import (
        FpfStartIbTrafficTask,
        FpfStopIbTrafficTask,
    )
    from taac.tasks.fpf_inject_bgp_prefixes_task import (
        FpfInjectBgpPrefixesTask,
    )
    from taac.tasks.fpf_interface_admin_task import (
        FpfEnsureInterfacesEnabledTask,
    )
    from taac.tasks.fpf_restart_service_task import (
        FpfRestartServiceTask,
    )
    from taac.tasks.full_reboot_task import FullRebootTask
from taac.tasks.all import (
    AddBgpPolicyMatchPrefixToPropagateRoutes,
    AddStressStaticRoutes,
    AllocateCgroupSliceMemory,
    AristaCreateFileFromConfig,
    AristaDaemonControlTask,
    AssertAgentWarmBoot,
    AssertProcessVmHwm,
    AssertThriftRateLimitEnabledTask,
    ConfigureParallelBgpPeers,
    CoopApplyPatchersTask,
    CoopApplyPatchersV2,
    CoopRegisterPatcherTask,
    CoopSetAccessPolicyTask,
    CoopUnregisterPatchersTask,
    CreateVipInjectors,
    DeployEosImageTask,
    InjectBgpPolicyStatements,
    InvokeConcurrentThriftRequestsTask,
    IsolatePorts,
    IxiaStopTrafficAndWaitTask,
    IxiaSyncRawSourceMacsTask,
    ProgramAgentRoutes,
    RunCommandsOnShell,
    ScpFile,
    SetPortChannelMinLinkPatcherTask,
    ValidateAccessPolicyHardwareTask,
    ValidateBgpcppConfigOnDevice,
    ValidateBgpcppUpdateGroupState,
    VerifyBgpcppStackTask,
    VerifySelectedBgpRoutes,
    VerifySelectedForwarding,
    WaitForAgentConvergenceTask,
    WaitForBgpConvergenceTask,
)
from taac.tasks.base_task import BaseTask
from taac.tasks.bgp_tcpdump_task import BgpTcpdumpTask
from taac.tasks.configure_bgpcpp_startup_task import (
    ConfigureBgpcppStartupTask,
)
from taac.tasks.interface_ip_configuration_task import (
    InterfaceIpCleanupTask,
    InterfaceIpConfigurationTask,
)
from taac.tasks.ixia_tasks import (
    ConfigureIxiaInterfaces,
    InvokeIxiaApiTask,
    IxiaChangeAsPathLength,
    IxiaDrainUndrainBgpPeers,
    IxiaEnableDisableBgpPrefixes,
    IxiaModifyBgpPrefixesCommunities,
    IxiaModifyBgpPrefixesMedValue,
    IxiaModifyBgpPrefixesOriginValue,
    IxiaPacketCaptureTask,
    IxiaRandomizeBgpPrefixLocalPreference,
    IxiaRestartBgpSessions,
    IxiaSetBgpPrefixesLocalPreference,
)
from taac.tasks.periodic_tasks import (
    CounterThresholdTask,
    CpuLoadAverageTask,
    NexthopGroupPoll,
    OpticsTemperatureTask,
    ProcessMonitorTask,
    ThriftStressPeriodicTask,
)

# RBB SRv6 qualification tasks (see taac/testconfigs/routing/qual_rbb.py).
from taac.tasks.rbb_dut_bootstrap_task import RbbDutBootstrapTask
from taac.tasks.rbb_edge_ebgp_task import RbbEdgeEbgpTask
from taac.tasks.rbb_ixia_capability_task import RbbIxiaCapabilityTask
from taac.tasks.rbb_srv6_counter_delta_task import (
    RbbSrv6CounterDeltaTask,
)
from taac.tasks.rbb_srv6_capture_mirror_task import (
    RbbSrv6CaptureMirrorTask,
)
from taac.tasks.rbb_srv6_direct_route_task import (
    RbbSrv6DirectRouteTask,
)
from taac.tasks.rbb_srv6_named_nhg_task import RbbSrv6NamedNhgTask
from taac.tasks.rbb_srv6_pcap_verify_task import RbbSrv6PcapVerifyTask
from taac.tasks.rbb_srv6_verify_task import RbbSrv6VerifyTask
from taac.tasks.rbb_traffic_counter_correlation_task import (
    RbbTrafficCounterCorrelationTask,
)
from taac.tasks.setup_base_configs_task import (
    SetupBaseConfigsTask,
)
from taac.tasks.verify_best_path_changes_task import (
    VerifyBestPathChangesTask,
)

TASK_REGISTRY: t.List[t.Type[BaseTask]] = [
    AristaDaemonControlTask,
    VerifyBgpcppStackTask,
    AssertThriftRateLimitEnabledTask,
    BgpTcpdumpTask,
    CoopUnregisterPatchersTask,
    DeployEosImageTask,
    InterfaceIpCleanupTask,
    InterfaceIpConfigurationTask,
    WaitForAgentConvergenceTask,
    WaitForBgpConvergenceTask,
    ConfigureParallelBgpPeers,
    CoopRegisterPatcherTask,
    CoopSetAccessPolicyTask,
    CoopApplyPatchersTask,
    InvokeConcurrentThriftRequestsTask,
    IxiaStopTrafficAndWaitTask,
    IxiaSyncRawSourceMacsTask,
    AddStressStaticRoutes,
    CreateVipInjectors,
    ScpFile,
    AssertAgentWarmBoot,
    AssertProcessVmHwm,
    VerifySelectedForwarding,
    VerifySelectedBgpRoutes,
    ProgramAgentRoutes,
    RunCommandsOnShell,
    AllocateCgroupSliceMemory,
    InjectBgpPolicyStatements,
    IsolatePorts,
    IxiaEnableDisableBgpPrefixes,
    IxiaRandomizeBgpPrefixLocalPreference,
    IxiaModifyBgpPrefixesOriginValue,
    IxiaDrainUndrainBgpPeers,
    IxiaRestartBgpSessions,
    AddBgpPolicyMatchPrefixToPropagateRoutes,
    CoopApplyPatchersV2,
    CounterThresholdTask,
    CpuLoadAverageTask,
    ProcessMonitorTask,
    OpticsTemperatureTask,
    InvokeIxiaApiTask,
    ConfigureIxiaInterfaces,
    IxiaModifyBgpPrefixesMedValue,
    IxiaChangeAsPathLength,
    IxiaModifyBgpPrefixesCommunities,
    IxiaSetBgpPrefixesLocalPreference,
    IxiaPacketCaptureTask,
    NexthopGroupPoll,
    ThriftStressPeriodicTask,
    AristaCreateFileFromConfig,
    ValidateBgpcppConfigOnDevice,
    ValidateBgpcppUpdateGroupState,
    ValidateAccessPolicyHardwareTask,
    ConfigureBgpcppStartupTask,
    VerifyBestPathChangesTask,
    SetPortChannelMinLinkPatcherTask,
    SetupBaseConfigsTask,
    RbbDutBootstrapTask,
    RbbEdgeEbgpTask,
    RbbIxiaCapabilityTask,
    RbbSrv6CounterDeltaTask,
    RbbSrv6CaptureMirrorTask,
    RbbSrv6DirectRouteTask,
    RbbSrv6NamedNhgTask,
    RbbSrv6PcapVerifyTask,
    RbbSrv6VerifyTask,
    RbbTrafficCounterCorrelationTask,
]

# Add internal tasks only when not in OSS mode
if not TAAC_OSS:
    TASK_REGISTRY.extend(
        [
            OpenRFibProgrammingTask,
            OpenRRouteActionTask,
            OpenRScaleColdBootFixtureTask,
            OpenRScaleColdBootMonitor,
            OpenRScaleIsolationTask,
            OpenRScaleLinkFixtureTask,
            DeviceProvisioningTask,
            EosCompilerLifecycleTask,
            EosOsUpgradeTask,
            BgpQueueBackpressurePoll,
            BgpLifecycleConvergenceTask,
            BgpRouteRegistryCleanupTask,
            BgpSetRouteFilterTask,
            BgpClearRouteFilterTask,
            BgpSetPeerGroupsPolicyTask,
            BgpSetPeersPolicyTask,
            BgpVerifyReceivedRoutesTask,
            AddBgpWeightPolicyTask,
            RemoveBgpWeightPolicyTask,
            ReplaceBgpPeersTask,
            RestoreBgpPeersTask,
            SetBgpSettingConfigTask,
            EnableMedComparisonTask,
            DisableMedComparisonTask,
            SetPeerGroupEnforceFirstAsTask,
            GetEnforceFirstAsRejectsTask,
            FpfStartCollectorsTask,
            FpfStopCollectorsTask,
            FpfWithdrawStalePrefixesTask,
            FpfInjectBgpPrefixesTask,
            FpfRestartServiceTask,
            DeployExaBGPTask,
            CleanupExaBGPTask,
            FullRebootTask,
            AddEosBgpPrefixListToPeerGroup,
            BackupRunningConfigTask,
            ConfigureEosParallelBgpPeers,
            CreateEosBgpPeerGroup,
            RestoreRunningConfigTask,
            WaitForEosInterfacesTask,
            GenerateCommunityBgpPolicyTask,
            GenerateMultipleCommunityBgpPoliciesTask,
            GenerateCommunityBgpPolicyAndInjectTask,
            IxiaPreflightTask,
            FpfStartIbTrafficTask,
            FpfStopIbTrafficTask,
            FpfEnsureInterfacesEnabledTask,
        ]
    )

TASK_NAME_TO_CLASS = {task.NAME: task for task in TASK_REGISTRY}
