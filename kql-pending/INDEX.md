# Pending rules from open SigmaHQ pull requests

> [!CAUTION]
> These rules come from **open pull requests that SigmaHQ has not reviewed or merged**. They may change, be rejected, or be wrong. Machine-converted and untested. Use for early hunting only.

Rebuilt 2027-01-01 15:12 UTC from 300 open pull requests. When a pull request is merged or closed, its pending rules are removed automatically on the next run.

## [#6903](https://github.com/SigmaHQ/sigma/pull/6903) new: Linux detections for AI coding agent permission bypass, exposed LLM servers, and MCP config modification

| Rule | Change | Level |
|---|---|---|
| [AI Coding Agent Executed With Permission Bypass Flag](pr-6903/rules/linux/process_creation/proc_creation_lnx_ai_coding_agent_bypass_permissions.kql) | new rule | medium |
| [Local LLM Inference Server Bound To All Network Interfaces](pr-6903/rules/linux/process_creation/proc_creation_lnx_local_llm_server_exposed_bind.kql) | new rule | medium |

## [#6897](https://github.com/SigmaHQ/sigma/pull/6897) new: Hexacorn Persistence Techniques - File, Image Load And Process - 22 rules

| Rule | Change | Level |
|---|---|---|
| [Potential Persistence Via Adobe Plug-In Or Startup Script File Creation](pr-6897/rules/windows/file/file_event/file_event_win_adobe_plugin_startup_script_creation.kql) | new rule | medium |
| [Potential Phantom DLL Hijacking Via Uncommon Non-Existent System DLL Creation](pr-6897/rules/windows/file/file_event/file_event_win_create_non_existent_dlls_uncommon.kql) | new rule | medium |
| [Potential DLL Search Order Hijacking Via DotLocal Redirection Folder](pr-6897/rules/windows/file/file_event/file_event_win_dll_creation_in_dotlocal_redirection_folder.kql) | new rule | medium |
| [Potential DLL Redirection Via DotLocal File Creation](pr-6897/rules/windows/file/file_event/file_event_win_dotlocal_redirection_file_creation.kql) | new rule | medium |
| [Potential Persistence Via Local Group Policy Script - File Creation](pr-6897/rules/windows/file/file_event/file_event_win_local_gpo_script_file_creation.kql) | new rule | medium |
| [Potential Persistence Via Word Normal Template Written By Uncommon Process](pr-6897/rules/windows/file/file_event/file_event_win_office_normal_template_uncommon_process.kql) | new rule | medium |
| [Suspicious DLL Sideloading Payload File Creation - ShadowPad Loader Pairs](pr-6897/rules/windows/file/file_event/file_event_win_shadowpad_sideload_payload_dat_file.kql) | new rule | high |
| [Potential Persistence Via The Bat! Plugin Configuration File Creation](pr-6897/rules/windows/file/file_event/file_event_win_thebat_tbplugin_ini_modification.kql) | new rule | medium |
| [Potential Path Interception Via Unquoted Program Files Path - File Creation](pr-6897/rules/windows/file/file_event/file_event_win_unquoted_path_interception_file_creation.kql) | new rule | medium |
| [Potential HP Or Symantec DLL Sideloading - Hpqhvsei And RasTls](pr-6897/rules/windows/image_load/image_load_side_load_hp_symantec_shadowpad_pairs.kql) | new rule | medium |
| [Potential Rich Edit DLL Sideloading](pr-6897/rules/windows/image_load/image_load_side_load_riched20.kql) | new rule | medium |
| [Potential Persistence Via OBS Studio Script Child Process](pr-6897/rules/windows/process_creation/proc_creation_win_obs_studio_susp_child_process.kql) | new rule | medium |
| [Potential Proxy Execution Via Rundll32 Advpack UserInstStubWrapper](pr-6897/rules/windows/process_creation/proc_creation_win_rundll32_advpack_userinststubwrapper.kql) | new rule | medium |

## [#6896](https://github.com/SigmaHQ/sigma/pull/6896) new: Hexacorn Persistence Techniques - Registry - 71 rules

| Rule | Change | Level |
|---|---|---|
| [Potential Inno Setup Uninstaller Hijack Via Unins000 File Creation](pr-6896/rules/windows/file/file_event/file_event_win_inno_setup_uninstaller_overwrite_susp_process.kql) | new rule | medium |
| [Potential Persistence Via File Creation In Local Logon Script Directory](pr-6896/rules/windows/file/file_event/file_event_win_logon_script_repl_import_scripts.kql) | new rule | medium |
| [Potential Persistence Via Word WWLIBcxm DLL - File Creation](pr-6896/rules/windows/file/file_event/file_event_win_office_wwlibcxm_dll_creation.kql) | new rule | medium |
| [Potential Persistence Via ServerCoreShellLaunch.BAT Modification](pr-6896/rules/windows/file/file_event/file_event_win_servercoreshelllaunch_bat_modification.kql) | new rule | medium |
| [Potential Persistence Via ThinApp Plug-in DLL - File Creation](pr-6896/rules/windows/file/file_event/file_event_win_thinapp_plugin_dll_creation.kql) | new rule | medium |
| [Potential Persistence Via VMware Tools Default Power Script Modification](pr-6896/rules/windows/file/file_event/file_event_win_vmware_tools_power_script_modification.kql) | new rule | medium |
| [Uncommon Child Process Of Change.EXE, Query.EXE Or Reset.EXE](pr-6896/rules/windows/process_creation/proc_creation_win_change_query_reset_uncommon_child_process.kql) | new rule | medium |
| [Potential Persistence Via Net User Logon Script Path](pr-6896/rules/windows/process_creation/proc_creation_win_net_user_scriptpath_logon_script.kql) | new rule | medium |
| [Potential Local Session Manager Debugger Hijack Via Ntsd](pr-6896/rules/windows/process_creation/proc_creation_win_ntsd_lsm_debugger_launch.kql) | new rule | medium |
| [Potential DLL Loading Via Rundll32 Fwpolicyiomgr LoadGPExtensionDll](pr-6896/rules/windows/process_creation/proc_creation_win_rundll32_fwpolicyiomgr_loadgpextensiondll.kql) | new rule | medium |
| [Potential RunOnce Persistence Via SPReview.EXE Execution](pr-6896/rules/windows/process_creation/proc_creation_win_spreview_wuexecuted.kql) | new rule | medium |
| [Potential Persistence Via Rover Or OASys Test Hook Registry Keys](pr-6896/rules/windows/registry/registry_event/registry_event_persistence_rover_oaclient_test_hooks.kql) | new rule | medium |
| [Potential Persistence Via AeDebugProtected ProtectedDebugger Registry Value](pr-6896/rules/windows/registry/registry_set/registry_set_aedebugprotected_protecteddebugger.kql) | new rule | medium |
| [Potential Persistence Via Application URL Registry Value Pointing To Local File](pr-6896/rules/windows/registry/registry_set/registry_set_app_url_value_local_file.kql) | new rule | medium |
| [Potential Java Runtime Hijack Via JavaHome Registry Value](pr-6896/rules/windows/registry/registry_set/registry_set_java_javahome_susp_location.kql) | new rule | medium |
| [Potential Persistence Via MUI CallbackDlls Registry Key](pr-6896/rules/windows/registry/registry_set/registry_set_mui_callbackdlls_dllpath.kql) | new rule | medium |
| [Potential Persistence Via Office Startup Folder Redirection](pr-6896/rules/windows/registry/registry_set/registry_set_office_startup_folder_redirection.kql) | new rule | medium |
| [Potential Persistence Via Word CxmDll Registry Value](pr-6896/rules/windows/registry/registry_set/registry_set_office_word_cxmdll_enabled.kql) | new rule | medium |
| [Potential Persistence Via Application DLL Path Registry Value](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_app_dll_path_values.kql) | new rule | medium |
| [Potential Persistence Via BidInterface Loader Path Registry Value](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_bidinterface_loader_path.kql) | new rule | medium |
| [Potential Persistence Via Code Loading Environment Variable](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_code_loading_env_variables.kql) | new rule | medium |
| [Potential Persistence Via Cryptography ExpoOffload DLL Registration](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_cryptography_expooffload.kql) | new rule | medium |
| [Potential Persistence Via Text Services Framework Input Processor Registration](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_ctf_tip_registration_uncommon_process.kql) | new rule | medium |
| [Potential Persistence Via Dbghelp Auxiliary DLL Registry Values](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_dbghelp_auxiliary_dlls.kql) | new rule | medium |
| [Potential Persistence Via Default HTML Editor Registry Keys](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_default_html_editor.kql) | new rule | medium |
| [Potential Persistence Via Explorer AppKey ShellExecute Value](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_explorer_appkey_shellexecute.kql) | new rule | medium |
| [Potential Explorer Open New Window Handler Modification](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_explorer_opennewwindow_handler.kql) | new rule | medium |
| [Potential Persistence Via Explorer Folder Shell Verb Modification](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_explorer_shell_verb_susp_command.kql) | new rule | medium |
| [Potential Persistence Via Handwriting Recognizer DLL Registration](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_handwriting_recognizer_dll.kql) | new rule | medium |
| [Potential Persistence Via IdentityStore Authentication Package Plug-in](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_identitystore_ap_plugin.kql) | new rule | medium |
| [Potential Persistence Via Windows Installer RunOnceEntries Registry Key](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_installer_runonceentries.kql) | new rule | medium |
| [Potential Persistence Via Java Agent In Java Options Environment Variable](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_java_options_agent_env_variable.kql) | new rule | medium |
| [Potential Persistence Via Legacy CPL Map Registry Key](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_legacy_cpl_map.kql) | new rule | medium |
| [Potential Persistence Via UserInitLogonScript Environment Variable](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_logon_scripts_userinitlogonscript.kql) | new rule | medium |
| [Potential Persistence Via Local Session Manager Debugger Values](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_lsm_debugger_values.kql) | new rule | medium |
| [Potential Persistence Via RPC Extensions Registry Key](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_rpc_extensions.kql) | new rule | medium |
| [Potential COM Hijacking Of Script Debugger Components](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_script_debugger_com_hijack.kql) | new rule | medium |
| [Potential Persistence Via Shell Launcher Registry Configuration](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_shell_launcher_shell.kql) | new rule | medium |
| [Potential Persistence Via SPReviewEnabler Registry Value](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_spreview_enabler.kql) | new rule | medium |
| [Potential Persistence Via ThinApp Update Environment Variables](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_thinapp_update_env_vars.kql) | new rule | medium |
| [Potential Persistence Via Uninstall String Hijack](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_uninstall_string_hijack.kql) | new rule | medium |
| [Potential Persistence Via VBA Monitors Or VBE Add-In Registry Keys](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_vba_monitors_vbe_addins.kql) | new rule | medium |
| [Potential Persistence Via Windows Internal DLL Load Hook Registry Values](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_windows_internal_dll_load_hooks.kql) | new rule | medium |
| [Potential Persistence Via Windows Update ServiceStartup Registry Key](pr-6896/rules/windows/registry/registry_set/registry_set_persistence_windows_update_servicestartup.kql) | new rule | medium |
| [Potential Persistence Via PolicyManager DLL Path Registry Values](pr-6896/rules/windows/registry/registry_set/registry_set_policymanager_dll_path_values.kql) | new rule | medium |
| [Potential Persistence Via PushRouter TestDllPath2 Registry Value](pr-6896/rules/windows/registry/registry_set/registry_set_pushrouter_testdllpath2.kql) | new rule | medium |
| [Potential Autoruns Evasion Via Environment Variable As Run Key Program](pr-6896/rules/windows/registry/registry_set/registry_set_run_key_bare_environment_variable.kql) | new rule | medium |
| [Potential Persistence Via Suspicious Service Failure Command](pr-6896/rules/windows/registry/registry_set/registry_set_service_failure_command_susp.kql) | new rule | medium |
| [Potential DLL Sideloading Preparation Via PreferExternalManifest](pr-6896/rules/windows/registry/registry_set/registry_set_sidebyside_preferexternalmanifest_enabled.kql) | new rule | medium |
| [Potential Persistence Via Terminal Server Utilities Registry Command Table](pr-6896/rules/windows/registry/registry_set/registry_set_terminal_server_utilities_command_table.kql) | new rule | medium |
| [Potential Persistence Via VMware Tools Usermode ShimPath Registry Value](pr-6896/rules/windows/registry/registry_set/registry_set_vmware_tools_usermode_shimpath.kql) | new rule | medium |
| [Potential Windows Update Test Mode Abuse Via Registry](pr-6896/rules/windows/registry/registry_set/registry_set_windows_update_test_key.kql) | new rule | medium |
| [Potential Persistence Via Wireless Docking Provider DLL Registration](pr-6896/rules/windows/registry/registry_set/registry_set_wireless_docking_provider_dll.kql) | new rule | medium |
| [Suspicious WOW64 Per-Process CPU Emulation DLL Registration](pr-6896/rules/windows/registry/registry_set/registry_set_wow64_per_process_dll_redirection.kql) | new rule | high |
| [Potential Persistence Via WSMAN NitsInjector Registry Value](pr-6896/rules/windows/registry/registry_set/registry_set_wsman_nitsinjector.kql) | new rule | medium |

## [#6895](https://github.com/SigmaHQ/sigma/pull/6895) Add Linux anacron backdoor detections (CVE-2026-159651)

| Rule | Change | Level |
|---|---|---|
| [Anacron Backdoor Trigger File Creation - CVE-2026-159651](pr-6895/rules/linux/file_event/file_event_lnx_anacron_backdoor_trigger_file.kql) | new rule | high |
| [Unexpected Child Process Of Anacron](pr-6895/rules/linux/process_creation/proc_creation_lnx_anacron_unexpected_child.kql) | new rule | medium |

## [#6894](https://github.com/SigmaHQ/sigma/pull/6894) Fix: Linux Logs Clearing Attempts - sysstat filter

| Rule | Change | Level |
|---|---|---|
| [Linux Logs Clearing Attempts](pr-6894/rules/linux/process_creation/proc_creation_lnx_clear_logs.kql) | update to existing rule | medium |

## [#6893](https://github.com/SigmaHQ/sigma/pull/6893) new: Potential CVE-2026-136270 Exploitation - OUTPUT_CHARSET Set to UTF-7

| Rule | Change | Level |
|---|---|---|
| [Potential CVE-2026-136270 Exploitation - OUTPUT_CHARSET Set to UTF-7](pr-6893/rules-emerging-threats/2026/Exploits/CVE-2026-136270/proc_creation_lnx_exploit_cve_2026_136270_glibc_lpe.kql) | new rule | high |

## [#6892](https://github.com/SigmaHQ/sigma/pull/6892) New Rules: ESXi VM Termination via Esxcli/Vim-Cmd & Reverse Proxy Tunneling via Chisel/Plink

| Rule | Change | Level |
|---|---|---|
| [Forced Virtual Machine Termination via Esxcli or Vim-Cmd](pr-6892/rules/linux/process_creation/proc_creation_lnx_esxi_vm_termination.kql) | new rule | high |
| [Reverse Proxy Tunneling via Chisel or Plink](pr-6892/rules/linux/process_creation/proc_creation_win_proxy_tunneling_chisel_plink.kql) | new rule | high |
| [WmiApSrv Service Registry Key Tampering](pr-6892/rules/windows/registry/registry_event/registry_event_win_wmiapsrv_service_hijack.kql) | new rule | high |

## [#6891](https://github.com/SigmaHQ/sigma/pull/6891) new: Tunnelling Tools - 13 rules for reverse tunnels, relay networks and overlay VPN clients

| Rule | Change | Level |
|---|---|---|
| [Potential ReGeorg Or Suo5 HTTP Tunnel Webshell File Creation - Linux](pr-6891/rules/linux/file_event/file_event_lnx_webshell_http_tunnel_regeorg_suo5.kql) | new rule | medium |
| [Suspicious Global Socket Or QSocket Netcat Execution - Linux](pr-6891/rules/linux/process_creation/proc_creation_lnx_gsocket_qsocket_netcat_execution.kql) | new rule | high |
| [HackTool - ReGeorg, Neo-reGeorg Or Suo5 Client Execution - Linux](pr-6891/rules/linux/process_creation/proc_creation_lnx_hktl_regeorg_neoreg_suo5_client.kql) | new rule | high |
| [Potential ReGeorg Or Suo5 HTTP Tunnel Webshell File Creation](pr-6891/rules/windows/file/file_event/file_event_win_webshell_http_tunnel_regeorg_suo5.kql) | new rule | medium |
| [Suspicious Global Socket Or QSocket Netcat Execution](pr-6891/rules/windows/process_creation/proc_creation_win_gsocket_qsocket_netcat_execution.kql) | new rule | high |
| [HackTool - ReGeorg, Neo-reGeorg Or Suo5 Client Execution - Windows](pr-6891/rules/windows/process_creation/proc_creation_win_hktl_regeorg_neoreg_suo5_client.kql) | new rule | high |
| [HackTool - Yuze Tunneling Tool Execution](pr-6891/rules/windows/process_creation/proc_creation_win_hktl_yuze_tunneling_tool.kql) | new rule | high |
| [Potential Overlay VPN Enrolment Or Service Exposure Via Command Line](pr-6891/rules/windows/process_creation/proc_creation_win_overlay_vpn_enrolment_or_exposure.kql) | new rule | medium |
| [PUA - Self-Hosted Tunnel Tool Execution](pr-6891/rules/windows/process_creation/proc_creation_win_pua_self_hosted_tunnel_tools.kql) | new rule | medium |

## [#6890](https://github.com/SigmaHQ/sigma/pull/6890) new: The Gentlemen Ransomware - 7 rules for affiliate tooling and pre-encryption activity

| Rule | Change | Level |
|---|---|---|
| [HackTool - SharpADWS Execution](pr-6890/rules/windows/process_creation/proc_creation_win_hktl_sharpadws_execution.kql) | new rule | high |
| [Potential Security Software Removal Via Kaspersky Removal Tool](pr-6890/rules/windows/process_creation/proc_creation_win_kavremover_execution.kql) | new rule | medium |
| [Suspicious Bulk Force Stop Of Hyper-V Virtual Machines Via PowerShell](pr-6890/rules/windows/process_creation/proc_creation_win_powershell_hyperv_bulk_vm_force_stop.kql) | new rule | high |
| [Potential PsExec Download From Live Sysinternals Via Command Line](pr-6890/rules/windows/process_creation/proc_creation_win_psexec_download_from_live_sysinternals.kql) | new rule | medium |
| [PUA - OpenArk Or Windows Kernel Explorer Execution](pr-6890/rules/windows/process_creation/proc_creation_win_pua_openark_windows_kernel_explorer_execution.kql) | new rule | medium |
| [Potential Domain Reconnaissance Preparation Via RSAT Active Directory Tools Installation](pr-6890/rules/windows/process_creation/proc_creation_win_rsat_ad_tools_installation_via_cli.kql) | new rule | medium |
| [Suspicious Deletion Of Defender Support Or RDP Log Files Via Command Line](pr-6890/rules/windows/process_creation/proc_creation_win_susp_defender_support_rdp_log_deletion.kql) | new rule | high |

## [#6887](https://github.com/SigmaHQ/sigma/pull/6887) Exclude IPv4 and IPv6 loopback destinations from Linux Reverse Shell Indicator

| Rule | Change | Level |
|---|---|---|
| [Linux Reverse Shell Indicator](pr-6887/rules/linux/network_connection/net_connection_lnx_back_connect_shell_dev.kql) | update to existing rule | critical |

## [#6882](https://github.com/SigmaHQ/sigma/pull/6882) Fix dump file extension documentation in archive detection rules

| Rule | Change | Level |
|---|---|---|
| [7Zip Compressing Dump Files](pr-6882/rules/windows/process_creation/proc_creation_win_7zip_exfil_dmp_files.kql) | update to existing rule | medium |
| [Winrar Compressing Dump Files](pr-6882/rules/windows/process_creation/proc_creation_win_winrar_exfil_dmp_files.kql) | update to existing rule | medium |

## [#6878](https://github.com/SigmaHQ/sigma/pull/6878) fix: Windows Suspicious Child Process from Node.js - React2Shell - correct the escaping of the node_modules path

| Rule | Change | Level |
|---|---|---|
| [Windows Suspicious Child Process from Node.js - React2Shell](pr-6878/rules-emerging-threats/2025/Exploits/CVE-2025-55182/proc_creation_win_exploit_cve_2025_55182_susp_nodejs_server_child_process.kql) | update to existing rule | high |

## [#6877](https://github.com/SigmaHQ/sigma/pull/6877) Sort ATT&CK tags alphabetically

| Rule | Change | Level |
|---|---|---|
| [ZxShell Malware](pr-6877/rules-emerging-threats/2014/TA/Axiom/proc_creation_win_apt_zxshell.kql) | update to existing rule | critical |
| [Turla Group Lateral Movement](pr-6877/rules-emerging-threats/2014/TA/Turla/proc_creation_win_apt_turla_commands_critical.kql) | update to existing rule | critical |
| [Turla Group Commands May 2020](pr-6877/rules-emerging-threats/2014/TA/Turla/proc_creation_win_apt_turla_comrat_may20.kql) | update to existing rule | critical |
| [Exploit for CVE-2017-0261](pr-6877/rules-emerging-threats/2017/Exploits/CVE-2017-0261/proc_creation_win_exploit_cve_2017_0261.kql) | update to existing rule | medium |
| [Droppers Exploiting CVE-2017-11882](pr-6877/rules-emerging-threats/2017/Exploits/CVE-2017-11882/proc_creation_win_exploit_cve_2017_11882.kql) | update to existing rule | critical |
| [Exploit for CVE-2017-8759](pr-6877/rules-emerging-threats/2017/Exploits/CVE-2017-8759/proc_creation_win_exploit_cve_2017_8759.kql) | update to existing rule | critical |
| [Potential PlugX Activity](pr-6877/rules-emerging-threats/2017/Malware/PlugX/proc_creation_win_malware_plugx_susp_exe_locations.kql) | update to existing rule | high |
| [WannaCry Ransomware Activity](pr-6877/rules-emerging-threats/2017/Malware/WannaCry/proc_creation_win_malware_wannacry.kql) | update to existing rule | critical |
| [Ps.exe Renamed SysInternals Tool](pr-6877/rules-emerging-threats/2017/TA/Dragonfly/proc_creation_win_apt_ta17_293a_ps.kql) | update to existing rule | high |
| [Elise Backdoor Activity](pr-6877/rules-emerging-threats/2018/Malware/Elise-Backdoor/proc_creation_win_malware_elise.kql) | update to existing rule | critical |
| [APT27 - Emissary Panda Activity](pr-6877/rules-emerging-threats/2018/TA/APT27/proc_creation_win_apt_apt27_emissary_panda.kql) | update to existing rule | critical |
| [Sofacy Trojan Loader Activity](pr-6877/rules-emerging-threats/2018/TA/APT28/proc_creation_win_apt_sofacy.kql) | update to existing rule | high |
| [OceanLotus Registry Activity](pr-6877/rules-emerging-threats/2018/TA/APT32-Oceanlotus/registry_event_apt_oceanlotus_registry.kql) | update to existing rule | critical |
| [Potential MuddyWater APT Activity](pr-6877/rules-emerging-threats/2018/TA/MuddyWater/proc_creation_win_apt_muddywater_activity.kql) | update to existing rule | high |
| [OilRig APT Activity](pr-6877/rules-emerging-threats/2018/TA/OilRig/proc_creation_win_apt_oilrig_mar18.kql) | update to existing rule | critical |
| [OilRig APT Registry Persistence](pr-6877/rules-emerging-threats/2018/TA/OilRig/registry_event_apt_oilrig_mar18.kql) | update to existing rule | critical |
| [Defrag Deactivation](pr-6877/rules-emerging-threats/2018/TA/Slingshot/proc_creation_win_apt_slingshot.kql) | update to existing rule | medium |
| [Potential BearLPE Exploitation](pr-6877/rules-emerging-threats/2019/Exploits/BearLPE-Exploit/proc_creation_win_exploit_other_bearlpe.kql) | update to existing rule | high |
| [Exploiting SetupComplete.cmd CVE-2019-1378](pr-6877/rules-emerging-threats/2019/Exploits/CVE-2019-1378/proc_creation_win_exploit_cve_2019_1378.kql) | update to existing rule | high |
| [Potential Baby Shark Malware Activity](pr-6877/rules-emerging-threats/2019/Malware/BabyShark/proc_creation_win_malware_babyshark.kql) | update to existing rule | high |
| [Potential Dridex Activity](pr-6877/rules-emerging-threats/2019/Malware/Dridex/proc_creation_win_malware_dridex.kql) | update to existing rule | critical |
| [Potential Emotet Activity](pr-6877/rules-emerging-threats/2019/Malware/Emotet/proc_creation_win_malware_emotet.kql) | update to existing rule | high |
| [Potential Ryuk Ransomware Activity](pr-6877/rules-emerging-threats/2019/Malware/Ryuk/proc_creation_win_malware_ryuk.kql) | update to existing rule | high |
| [Potential Ursnif Malware Activity - Registry](pr-6877/rules-emerging-threats/2019/Malware/Ursnif/registry_add_malware_ursnif.kql) | update to existing rule | high |
| [APT31 Judgement Panda Activity](pr-6877/rules-emerging-threats/2019/TA/APT31/proc_creation_win_apt_apt31_judgement_panda.kql) | update to existing rule | critical |
| [Potential Russian APT Credential Theft Activity](pr-6877/rules-emerging-threats/2019/TA/Bear-APT-Activity/proc_creation_win_apt_bear_activity_gtr19.kql) | update to existing rule | critical |
| [Equation Group DLL_U Export Function Load](pr-6877/rules-emerging-threats/2019/TA/EquationGroup/proc_creation_win_apt_equationgroup_dll_u_load.kql) | update to existing rule | critical |
| [Mustang Panda Dropper](pr-6877/rules-emerging-threats/2019/TA/MustangPanda/proc_creation_win_apt_mustangpanda.kql) | update to existing rule | high |
| [Operation Wocao Activity](pr-6877/rules-emerging-threats/2019/TA/Operation-Wocao/proc_creation_win_apt_wocao.kql) | update to existing rule | high |
| [Exploited CVE-2020-10189 Zoho ManageEngine](pr-6877/rules-emerging-threats/2020/Exploits/CVE-2020-10189/proc_creation_win_exploit_cve_2020_10189.kql) | update to existing rule | high |
| [Suspicious PrinterPorts Creation (CVE-2020-1048)](pr-6877/rules-emerging-threats/2020/Exploits/CVE-2020-1048/proc_creation_win_exploit_cve_2020_1048.kql) | update to existing rule | high |
| [CVE-2020-1048 Exploitation Attempt - Suspicious New Printer Ports - Registry](pr-6877/rules-emerging-threats/2020/Exploits/CVE-2020-1048/registry_set_exploit_cve_2020_1048_new_printer_port.kql) | update to existing rule | high |
| [DNS RCE CVE-2020-1350](pr-6877/rules-emerging-threats/2020/Exploits/CVE-2020-1350/proc_creation_win_exploit_cve_2020_1350.kql) | update to existing rule | critical |
| [Blue Mockingbird](pr-6877/rules-emerging-threats/2020/Malware/Blue-Mockingbird/proc_creation_win_malware_blue_mockingbird.kql) | update to existing rule | high |
| [Blue Mockingbird - Registry](pr-6877/rules-emerging-threats/2020/Malware/Blue-Mockingbird/registry_set_mal_blue_mockingbird.kql) | update to existing rule | high |
| [FlowCloud Registry Markers](pr-6877/rules-emerging-threats/2020/Malware/FlowCloud/registry_event_malware_flowcloud_markers.kql) | update to existing rule | critical |
| [Potential Maze Ransomware Activity](pr-6877/rules-emerging-threats/2020/Malware/Maze/proc_creation_win_malware_maze_ransomware.kql) | update to existing rule | critical |
| [GALLIUM IOCs](pr-6877/rules-emerging-threats/2020/TA/GALLIUM/proc_creation_win_apt_gallium_iocs.kql) | update to existing rule | high |
| [Greenbug Espionage Group Indicators](pr-6877/rules-emerging-threats/2020/TA/Greenbug/proc_creation_win_apt_greenbug_may20.kql) | update to existing rule | critical |
| [Lazarus Group Activity](pr-6877/rules-emerging-threats/2020/TA/Lazarus/proc_creation_win_apt_lazarus_group_activity.kql) | update to existing rule | critical |
| [Leviathan Registry Key Activity](pr-6877/rules-emerging-threats/2020/TA/Leviathan/registry_event_apt_leviathan.kql) | update to existing rule | critical |
| [UNC2452 PowerShell Pattern](pr-6877/rules-emerging-threats/2020/TA/SolarWinds-Supply-Chain/proc_creation_win_apt_unc2452_ps.kql) | update to existing rule | critical |
| [Suspicious VBScript UN2452 Pattern](pr-6877/rules-emerging-threats/2020/TA/SolarWinds-Supply-Chain/proc_creation_win_apt_unc2452_vbscript_pattern.kql) | update to existing rule | high |
| [TAIDOOR RAT DLL Load](pr-6877/rules-emerging-threats/2020/TA/TAIDOOR-RAT/proc_creation_win_apt_taidoor.kql) | update to existing rule | high |
| [Winnti Malware HK University Campaign](pr-6877/rules-emerging-threats/2020/TA/Winnti/proc_creation_win_apt_winnti_mal_hk_jan20.kql) | update to existing rule | critical |
| [Winnti Pipemon Characteristics](pr-6877/rules-emerging-threats/2020/TA/Winnti/proc_creation_win_apt_winnti_pipemon.kql) | update to existing rule | critical |
| [Potential PrintNightmare Exploitation Attempt](pr-6877/rules-emerging-threats/2021/Exploits/CVE-2021-1675/file_delete_win_exploit_cve_2021_1675_print_nightmare.kql) | update to existing rule | high |
| [Potential Atlassian Confluence CVE-2021-26084 Exploitation Attempt](pr-6877/rules-emerging-threats/2021/Exploits/CVE-2021-26084/proc_creation_win_exploit_cve_2021_26084_atlassian_confluence.kql) | update to existing rule | high |
| [Potential CVE-2021-26857 Exploitation Attempt](pr-6877/rules-emerging-threats/2021/Exploits/CVE-2021-26857/proc_creation_win_exploit_cve_2021_26857_msexchange.kql) | update to existing rule | high |
| [CVE-2021-26858 Exchange Exploitation](pr-6877/rules-emerging-threats/2021/Exploits/CVE-2021-26858/file_event_win_cve_2021_26858_msexchange.kql) | update to existing rule | high |
| [CVE-2021-31979 CVE-2021-33771 Exploits by Sourgum](pr-6877/rules-emerging-threats/2021/Exploits/CVE-2021-33771/file_event_win_cve_2021_31979_cve_2021_33771_exploits.kql) | update to existing rule | critical |
| [CVE-2021-31979 CVE-2021-33771 Exploits](pr-6877/rules-emerging-threats/2021/Exploits/CVE-2021-33771/registry_set_cve_2021_31979_cve_2021_33771_exploits.kql) | update to existing rule | critical |
| [Potential Exploitation Attempt From Office Application](pr-6877/rules-emerging-threats/2021/Exploits/CVE-2021-40444/proc_creation_win_exploit_cve_2021_40444_office_directory_traversal.kql) | update to existing rule | high |
| [Suspicious RazerInstaller Explorer Subprocess](pr-6877/rules-emerging-threats/2021/Exploits/RazerInstaller-LPE-Exploit/proc_creation_win_exploit_other_razorinstaller_lpe.kql) | update to existing rule | high |
| [Potential BlackByte Ransomware Activity](pr-6877/rules-emerging-threats/2021/Malware/BlackByte/proc_creation_win_malware_blackbyte_ransomware.kql) | update to existing rule | high |
| [Blackbyte Ransomware Registry](pr-6877/rules-emerging-threats/2021/Malware/BlackByte/registry_set_win_malware_blackbyte_privesc_registry.kql) | update to existing rule | high |
| [Conti Volume Shadow Listing](pr-6877/rules-emerging-threats/2021/Malware/Conti/proc_creation_win_malware_conti.kql) | update to existing rule | high |
| [Potential Devil Bait Related Indicator](pr-6877/rules-emerging-threats/2021/Malware/Devil-Bait/file_event_win_malware_devil_bait_script_drop.kql) | update to existing rule | high |
| [Goofy Guineapig Backdoor IOC](pr-6877/rules-emerging-threats/2021/Malware/Goofy-Guineapig/file_event_win_malware_goofy_guineapig_file_indicators.kql) | update to existing rule | high |
| [Potential Goofy Guineapig GoolgeUpdate Process Anomaly](pr-6877/rules-emerging-threats/2021/Malware/Goofy-Guineapig/proc_creation_win_malware_goofy_guineapig_googleupdate_uncommon_child_instance.kql) | update to existing rule | high |
| [Potential NetWire RAT Activity - Registry](pr-6877/rules-emerging-threats/2021/Malware/Netwire/registry_add_malware_netwire.kql) | update to existing rule | high |
| [Pingback Backdoor File Indicators](pr-6877/rules-emerging-threats/2021/Malware/Pingback/file_event_win_malware_pingback_backdoor.kql) | update to existing rule | high |
| [Pingback Backdoor DLL Loading Activity](pr-6877/rules-emerging-threats/2021/Malware/Pingback/image_load_malware_pingback_backdoor.kql) | update to existing rule | high |
| [Pingback Backdoor Activity](pr-6877/rules-emerging-threats/2021/Malware/Pingback/proc_creation_win_malware_pingback_backdoor.kql) | update to existing rule | high |
| [Small Sieve Malware CommandLine Indicator](pr-6877/rules-emerging-threats/2021/Malware/Small-Sieve/proc_creation_win_malware_small_sieve_cli_arg.kql) | update to existing rule | high |
| [HAFNIUM Exchange Exploitation Activity](pr-6877/rules-emerging-threats/2021/TA/HAFNIUM/proc_creation_win_apt_hafnium.kql) | update to existing rule | critical |
| [REvil Kaseya Incident Malware Patterns](pr-6877/rules-emerging-threats/2021/TA/Kaseya-Supply-Chain/proc_creation_win_apt_revil_kaseya.kql) | update to existing rule | critical |
| [SOURGUM Actor Behaviours](pr-6877/rules-emerging-threats/2021/TA/SOURGUM/proc_creation_win_apt_sourgrum.kql) | update to existing rule | high |
| [Potential CVE-2023-21554 QueueJumper Exploitation](pr-6877/rules-emerging-threats/2022/Exploits/CVE-2022-21554/proc_creation_win_exploit_cve_2023_21554_queuejumper.kql) | update to existing rule | high |
| [Atlassian Confluence CVE-2022-26134](pr-6877/rules-emerging-threats/2022/Exploits/CVE-2022-26134/proc_creation_lnx_exploit_cve_2022_26134_atlassian_confluence.kql) | update to existing rule | high |
| [Potential CVE-2022-26809 Exploitation Attempt](pr-6877/rules-emerging-threats/2022/Exploits/CVE-2022-26809/proc_creation_win_exploit_cve_2022_26809_rpcss_child_process_anomaly.kql) | update to existing rule | high |
| [ChromeLoader Malware Execution](pr-6877/rules-emerging-threats/2022/Malware/ChromeLoader/proc_creation_win_malware_chrome_loader_execution.kql) | update to existing rule | high |
| [Serpent Backdoor Payload Execution Via Scheduled Task](pr-6877/rules-emerging-threats/2022/Malware/Serpent-Backdoor/proc_creation_win_malware_serpent_backdoor_payload_execution.kql) | update to existing rule | high |
| [Potential ACTINIUM Persistence Activity](pr-6877/rules-emerging-threats/2022/TA/ACTINIUM/proc_creation_win_apt_actinium_persistence.kql) | update to existing rule | high |
| [MERCURY APT Activity](pr-6877/rules-emerging-threats/2022/TA/MERCURY/proc_creation_win_apt_mercury.kql) | update to existing rule | high |
| [CVE-2023-22518 Exploitation Attempt - Suspicious Confluence Child Process (Linux)](pr-6877/rules-emerging-threats/2023/Exploits/CVE-2023-22518/proc_creation_lnx_exploit_cve_2023_22518_confluence_java_child_proc.kql) | update to existing rule | high |
| [CVE-2023-22518 Exploitation Attempt - Suspicious Confluence Child Process (Windows)](pr-6877/rules-emerging-threats/2023/Exploits/CVE-2023-22518/proc_creation_win_exploit_cve_2023_22518_confluence_tomcat_child_proc.kql) | update to existing rule | medium |
| [Potential CVE-2023-36884 Exploitation Dropped File](pr-6877/rules-emerging-threats/2023/Exploits/CVE-2023-36884/file_event_win_exploit_cve_2023_36884_office_windows_html_rce_file_patterns.kql) | update to existing rule | medium |
| [CVE-2023-38331 Exploitation Attempt - Suspicious WinRAR Child Process](pr-6877/rules-emerging-threats/2023/Exploits/CVE-2023-38831/proc_creation_win_exploit_cve_2023_38831_winrar_child_proc.kql) | update to existing rule | high |
| [Potential COLDSTEEL RAT File Indicators](pr-6877/rules-emerging-threats/2023/Malware/COLDSTEEL/file_event_win_malware_coldsteel_renamed_cmd.kql) | update to existing rule | high |
| [Potential COLDSTEEL Persistence Service DLL Creation](pr-6877/rules-emerging-threats/2023/Malware/COLDSTEEL/file_event_win_malware_coldsteel_service_dll_creation.kql) | update to existing rule | high |
| [Potential COLDSTEEL Persistence Service DLL Load](pr-6877/rules-emerging-threats/2023/Malware/COLDSTEEL/image_load_malware_coldsteel_persistence_service_dll.kql) | update to existing rule | high |
| [COLDSTEEL RAT Anonymous User Process Execution](pr-6877/rules-emerging-threats/2023/Malware/COLDSTEEL/proc_creation_win_malware_coldsteel_anonymous_process.kql) | update to existing rule | high |
| [COLDSTEEL RAT Cleanup Command Execution](pr-6877/rules-emerging-threats/2023/Malware/COLDSTEEL/proc_creation_win_malware_coldsteel_cleanup.kql) | update to existing rule | critical |
| [COLDSTEEL RAT Service Persistence Execution](pr-6877/rules-emerging-threats/2023/Malware/COLDSTEEL/proc_creation_win_malware_coldsteel_service_persistence.kql) | update to existing rule | critical |
| [DarkGate - Autoit3.EXE File Creation By Uncommon Process](pr-6877/rules-emerging-threats/2023/Malware/DarkGate/file_event_win_malware_darkgate_autoit3_binary_creation.kql) | update to existing rule | medium |
| [Pikabot Fake DLL Extension Execution Via Rundll32.EXE](pr-6877/rules-emerging-threats/2023/Malware/Pikabot/proc_creation_win_malware_pikabot_rundll32_uncommon_extension.kql) | update to existing rule | high |
| [Qakbot Regsvr32 Calc Pattern](pr-6877/rules-emerging-threats/2023/Malware/Qakbot/proc_creation_win_malware_qakbot_regsvr32_calc_pattern.kql) | update to existing rule | high |
| [Potential Qakbot Rundll32 Execution](pr-6877/rules-emerging-threats/2023/Malware/Qakbot/proc_creation_win_malware_qakbot_rundll32_execution.kql) | update to existing rule | high |
| [Qakbot Rundll32 Exports Execution](pr-6877/rules-emerging-threats/2023/Malware/Qakbot/proc_creation_win_malware_qakbot_rundll32_exports.kql) | update to existing rule | critical |
| [Qakbot Rundll32 Fake DLL Extension Execution](pr-6877/rules-emerging-threats/2023/Malware/Qakbot/proc_creation_win_malware_qakbot_rundll32_fake_dll_execution.kql) | update to existing rule | critical |
| [Rorschach Ransomware Execution Activity](pr-6877/rules-emerging-threats/2023/Malware/Rorschach/proc_creation_win_malware_rorschach_ransomware_activity.kql) | update to existing rule | critical |
| [Malicious DLL Load By Compromised 3CXDesktopApp](pr-6877/rules-emerging-threats/2023/TA/3CX-Supply-Chain/image_load_malware_3cx_compromise_susp_dll.kql) | update to existing rule | critical |
| [Potential Compromised 3CXDesktopApp Execution](pr-6877/rules-emerging-threats/2023/TA/3CX-Supply-Chain/proc_creation_win_malware_3cx_compromise_execution.kql) | update to existing rule | high |
| [Potential Compromised 3CXDesktopApp Update Activity](pr-6877/rules-emerging-threats/2023/TA/3CX-Supply-Chain/proc_creation_win_malware_3cx_compromise_susp_update.kql) | update to existing rule | high |
| [DLL Names Used By SVR For GraphicalProton Backdoor](pr-6877/rules-emerging-threats/2023/TA/Cozy-Bear/image_load_apt_cozy_bear_graphical_proton_dlls.kql) | update to existing rule | medium |
| [Diamond Sleet APT DLL Sideloading Indicators](pr-6877/rules-emerging-threats/2023/TA/Diamond-Sleet/image_load_apt_diamond_sleet_side_load.kql) | update to existing rule | high |
| [Lazarus APT DLL Sideloading Activity](pr-6877/rules-emerging-threats/2023/TA/Lazarus/image_load_apt_lazarus_side_load_activity.kql) | update to existing rule | high |
| [UNC4841 - Email Exfiltration File Pattern](pr-6877/rules-emerging-threats/2023/TA/UNC4841-Barracuda-ESG-Zero-Day-Exploitation/file_event_lnx_apt_unc4841_exfil_mail_pattern.kql) | update to existing rule | high |
| [UNC4841 - Barracuda ESG Exploitation Indicators](pr-6877/rules-emerging-threats/2023/TA/UNC4841-Barracuda-ESG-Zero-Day-Exploitation/file_event_lnx_apt_unc4841_file_indicators.kql) | update to existing rule | high |
| [CVE-2024-50623 Exploitation Attempt - Cleo](pr-6877/rules-emerging-threats/2024/Exploits/CVE-2024-50623/proc_creation_win_exploit_cve_2024_50623_cleo.kql) | update to existing rule | high |
| [Potential KamiKakaBot Activity - Winlogon Shell Persistence](pr-6877/rules-emerging-threats/2024/Malware/KamiKakaBot/registry_set_malware_kamikakabot_winlogon_persistence.kql) | update to existing rule | high |
| [Potential Kapeka Decrypted Backdoor Indicator](pr-6877/rules-emerging-threats/2024/Malware/kapeka/file_event_win_malware_kapeka_backdoor_indicators.kql) | update to existing rule | high |
| [Kapeka Backdoor Persistence Activity](pr-6877/rules-emerging-threats/2024/Malware/kapeka/proc_creation_win_malware_kapeka_backdoor_persistence.kql) | update to existing rule | high |
| [Kapeka Backdoor Autorun Persistence](pr-6877/rules-emerging-threats/2024/Malware/kapeka/registry_set_malware_kapeka_backdoor_autorun_persistence.kql) | update to existing rule | high |
| [Kapeka Backdoor Configuration Persistence](pr-6877/rules-emerging-threats/2024/Malware/kapeka/registry_set_malware_kapeka_backdoor_configuration.kql) | update to existing rule | medium |
| [Forest Blizzard APT - Process Creation Activity](pr-6877/rules-emerging-threats/2024/TA/Forest-Blizzard/proc_creation_win_apt_forest_blizzard_activity.kql) | update to existing rule | high |
| [Forest Blizzard APT - Custom Protocol Handler Creation](pr-6877/rules-emerging-threats/2024/TA/Forest-Blizzard/registry_set_apt_forest_blizzard_custom_protocol_handler.kql) | update to existing rule | high |
| [Forest Blizzard APT - Custom Protocol Handler DLL Registry Set](pr-6877/rules-emerging-threats/2024/TA/Forest-Blizzard/registry_set_apt_forest_blizzard_custom_protocol_handler_dll.kql) | update to existing rule | high |
| [ScreenConnect - SlashAndGrab Exploitation Indicators](pr-6877/rules-emerging-threats/2024/TA/SlashAndGrab-Exploitation-In-Wild/file_event_win_apt_unknown_exploitation_indicators.kql) | update to existing rule | high |
| [Potential Exploitation of GoAnywhere MFT Vulnerability](pr-6877/rules-emerging-threats/2025/Exploits/CVE-2025-10035/proc_creation_win_exploit_cve_2025_10035.kql) | update to existing rule | high |
| [Suspicious Creation of .library-ms File — Potential CVE-2025-24054 Exploit](pr-6877/rules-emerging-threats/2025/Exploits/CVE-2025-24054/file_event_win_exploit_cve_2025_24054_library_ms.kql) | update to existing rule | medium |
| [Suspicious Process Spawned by CentreStack Portal AppPool](pr-6877/rules-emerging-threats/2025/Exploits/CVE-2025-30406/proc_creation_win_exploit_cve_2025_30406_centrestack_portal_child_process.kql) | update to existing rule | high |
| [Suspicious CrushFTP Child Process](pr-6877/rules-emerging-threats/2025/Exploits/CVE-2025-31161/proc_creation_win_crushftp_susp_child_processes.kql) | update to existing rule | medium |
| [Potential SAP NetWeaver Webshell Creation - Linux](pr-6877/rules-emerging-threats/2025/Exploits/CVE-2025-31324/file_event_lnx_sap_netweaver_webshell_creation.kql) | update to existing rule | medium |
| [Potential SAP NetWeaver Webshell Creation](pr-6877/rules-emerging-threats/2025/Exploits/CVE-2025-31324/file_event_win_sap_netweaver_webshell_creation.kql) | update to existing rule | medium |
| [Potential Exploitation of RCE Vulnerability CVE-2025-33053 - Image Load](pr-6877/rules-emerging-threats/2025/Exploits/CVE-2025-33053/image_load_win_exploit_cve_2025_33053.kql) | update to existing rule | high |
| [Potential Notepad++ CVE-2025-49144 Exploitation](pr-6877/rules-emerging-threats/2025/Exploits/CVE-2025-49144/proc_creation_win_exploit_cve_2025_49144.kql) | update to existing rule | high |
| [Potential Exploitation of CrushFTP RCE Vulnerability (CVE-2025-54309)](pr-6877/rules-emerging-threats/2025/Exploits/CVE-2025-54309/proc_creation_win_exploit_cve_2025_54309.kql) | update to existing rule | high |
| [Linux Suspicious Child Process from Node.js - React2Shell](pr-6877/rules-emerging-threats/2025/Exploits/CVE-2025-55182/proc_creation_lnx_exploit_cve_2025_55182_susp_nodejs_server_child_process.kql) | update to existing rule | high |
| [Windows Suspicious Child Process from Node.js - React2Shell](pr-6877/rules-emerging-threats/2025/Exploits/CVE-2025-55182/proc_creation_win_exploit_cve_2025_55182_susp_nodejs_server_child_process.kql) | update to existing rule | high |
| [Commvault QLogin with PublicSharingUser and GUID Password (CVE-2025-57788)](pr-6877/rules-emerging-threats/2025/Exploits/CVE-2025-57788/proc_creation_win_exploit_cve_2025_57788.kql) | update to existing rule | medium |
| [Commvault QOperation Path Traversal Webshell Drop (CVE-2025-57790)](pr-6877/rules-emerging-threats/2025/Exploits/CVE-2025-57790/proc_creation_win_exploit_cve_2025_57790.kql) | update to existing rule | high |
| [Commvault QLogin Argument Injection Authentication Bypass (CVE-2025-57791)](pr-6877/rules-emerging-threats/2025/Exploits/CVE-2025-57791/proc_creation_win_exploit_cve_2025_57791.kql) | update to existing rule | high |
| [Potential Exploitation of CVE-2025-5054 or CVE-2025-4598](pr-6877/rules-emerging-threats/2025/Exploits/CVE_2025_4598/proc_creation_lnx_exploit_cve_2025_5054_or_cve_2025_4598.kql) | update to existing rule | medium |
| [Atomic MacOS Stealer - Persistence Indicators](pr-6877/rules-emerging-threats/2025/Malware/Atomic-MacOS-Stealer/file_event_macos_malware_amos_persistence.kql) | update to existing rule | high |
| [Grixba Malware Reconnaissance Activity](pr-6877/rules-emerging-threats/2025/Malware/Grixba/proc_creation_win_malware_grixba_recon.kql) | update to existing rule | high |
| [Shai-Hulud Malicious GitHub Workflow Creation](pr-6877/rules-emerging-threats/2025/Malware/Shai-Hulud/file_event_lnx_mal_shai_hulud_workflow.kql) | update to existing rule | high |
| [Shai-Hulud Malicious Bun Execution - Linux](pr-6877/rules-emerging-threats/2025/Malware/Shai-Hulud/proc_creation_lnx_mal_shai_hulud_malicious_node_bun_execution.kql) | update to existing rule | high |
| [Shai-Hulud 2.0 Malicious NPM Package Installation - Linux](pr-6877/rules-emerging-threats/2025/Malware/Shai-Hulud/proc_creation_lnx_mal_shai_hulud_malicious_npm_package_installation.kql) | update to existing rule | high |
| [Shai-Hulud NPM Package Malicious Exfiltration via Curl](pr-6877/rules-emerging-threats/2025/Malware/Shai-Hulud/proc_creation_lnx_mal_shai_hululd_exfiltration.kql) | update to existing rule | high |
| [Shai-Hulud Malicious Bun Execution](pr-6877/rules-emerging-threats/2025/Malware/Shai-Hulud/proc_creation_win_mal_shai_hulud_malicious_node_bun_execution.kql) | update to existing rule | high |
| [Shai-Hulud 2.0 Malicious NPM Package Installation](pr-6877/rules-emerging-threats/2025/Malware/Shai-Hulud/proc_creation_win_mal_shai_hulud_malicious_npm_package_installation.kql) | update to existing rule | high |
| [Kalambur Backdoor Curl TOR SOCKS Proxy Execution](pr-6877/rules-emerging-threats/2025/Malware/proc_creation_win_malware_kalambur_curl_socks_tor.kql) | update to existing rule | high |
| [Authencesn Crypto Module Load via Modprobe - Copy-Fail Indicator](pr-6877/rules-emerging-threats/2026/Exploits/CVE-2026-31431/proc_creation_lnx_exploit_cve_2026_31431_copyfail.kql) | update to existing rule | high |
| [Potential CVE-2026-33829 Exploitation - Windows Snipping Tool Remote File Path URI](pr-6877/rules-emerging-threats/2026/Exploits/CVE-2026-33829/proc_creation_win_exploit_cve_2026_33829.kql) | update to existing rule | high |
| [RedSun - Conhost.exe Spawned by TieringEngineService.exe](pr-6877/rules-emerging-threats/2026/Exploits/RedSun/proc_creation_win_redsun_conhost_via_tiering_engine.kql) | update to existing rule | high |
| [Axios NPM Compromise File Creation Indicators - Linux](pr-6877/rules-emerging-threats/2026/Malware/Axios-NPM-Compromise/file_event_lnx_axios_npm_compromise_indicators.kql) | update to existing rule | high |
| [Axios NPM Compromise File Creation Indicators - MacOS](pr-6877/rules-emerging-threats/2026/Malware/Axios-NPM-Compromise/file_event_macos_axios_npm_compromise_indicators.kql) | update to existing rule | high |
| [Axios NPM Compromise Indicators - Linux](pr-6877/rules-emerging-threats/2026/Malware/Axios-NPM-Compromise/proc_creation_lnx_axios_npm_compromise_indicators.kql) | update to existing rule | high |
| [Axios NPM Compromise Indicators - macOS](pr-6877/rules-emerging-threats/2026/Malware/Axios-NPM-Compromise/proc_creation_macos_axios_npm_compromise_indicators.kql) | update to existing rule | high |
| [Axios NPM Compromise Indicators - Windows](pr-6877/rules-emerging-threats/2026/Malware/Axios-NPM-Compromise/proc_creation_win_axios_npm_compromise_indicators.kql) | update to existing rule | high |
| [TanStack Supply-Chain Attack File Creation Indicators - Linux](pr-6877/rules-emerging-threats/2026/Malware/TanStack-Supply-Chain/file_event_lnx_malware_tanstack_supply_chain.kql) | update to existing rule | medium |
| [TanStack Supply-Chain Attack File Creation Indicators - Windows](pr-6877/rules-emerging-threats/2026/Malware/TanStack-Supply-Chain/file_event_win_malware_tanstack_supply_chain.kql) | update to existing rule | medium |
| [TanStack Supply-Chain Attack Execution Indicators - Linux](pr-6877/rules-emerging-threats/2026/Malware/TanStack-Supply-Chain/proc_creation_lnx_malware_tanstack_supply_chain.kql) | update to existing rule | high |
| [TeamPCP LiteLLM Supply Chain Attack Persistence Indicators](pr-6877/rules-emerging-threats/2026/TA/TeamPCP/file_event_lnx_teampcp_litellm_supply_chain_attack_indicators.kql) | update to existing rule | high |
| [LiteLLM / TeamPCP Supply Chain Attack Indicators](pr-6877/rules-emerging-threats/2026/TA/TeamPCP/proc_creation_lnx_teampcp_litellm_supply_chain_attack_indicators.kql) | update to existing rule | high |
| [WebDAV Temporary Local File Creation](pr-6877/rules-threat-hunting/windows/file/file_event/file_event_win_webdav_tmpfile_creation.kql) | update to existing rule | medium |
| [Dllhost.EXE Initiated Network Connection To Non-Local IP Address](pr-6877/rules-threat-hunting/windows/network_connection/net_connection_win_dllhost_non_local_ip.kql) | update to existing rule | medium |
| [Potentially Suspicious Azure Front Door Connection](pr-6877/rules-threat-hunting/windows/network_connection/net_connection_win_susp_azurefd_connection.kql) | update to existing rule | medium |
| [Potential Data Exfiltration Via Curl.EXE](pr-6877/rules-threat-hunting/windows/process_creation/proc_creation_win_curl_fileupload.kql) | update to existing rule | medium |
| [ClickOnce Deployment Execution - Dfsvc.EXE Child Process](pr-6877/rules-threat-hunting/windows/process_creation/proc_creation_win_dfsvc_child_processes.kql) | update to existing rule | medium |
| [Diskshadow Child Process Spawned](pr-6877/rules-threat-hunting/windows/process_creation/proc_creation_win_diskshadow_child_process.kql) | update to existing rule | medium |
| [Diskshadow Script Mode Execution](pr-6877/rules-threat-hunting/windows/process_creation/proc_creation_win_diskshadow_script_mode.kql) | update to existing rule | medium |
| [Suspicious New Instance Of An Office COM Object](pr-6877/rules-threat-hunting/windows/process_creation/proc_creation_win_office_svchost_parent.kql) | update to existing rule | medium |
| [Invocation Of Crypto-Classes From The "Cryptography" PowerShell Namespace](pr-6877/rules-threat-hunting/windows/process_creation/proc_creation_win_powershell_crypto_namespace.kql) | update to existing rule | medium |
| [EventLog Query Requests By Builtin Utilities](pr-6877/rules-threat-hunting/windows/process_creation/proc_creation_win_susp_event_log_query.kql) | update to existing rule | medium |
| [Tunneling Tool Execution](pr-6877/rules-threat-hunting/windows/process_creation/proc_creation_win_susp_exfil_and_tunneling_tool_execution.kql) | update to existing rule | medium |
| [Arbitrary Command Execution Using WSL](pr-6877/rules-threat-hunting/windows/process_creation/proc_creation_win_wsl_arbitrary_command_execution.kql) | update to existing rule | medium |
| [Microsoft Office Trusted Location Updated](pr-6877/rules-threat-hunting/windows/registry/registry_set/registry_set_office_trusted_location.kql) | update to existing rule | medium |
| [Registry Set With Crypto-Classes From The "Cryptography" PowerShell Namespace](pr-6877/rules-threat-hunting/windows/registry/registry_set/registry_set_powershell_crypto_namespace.kql) | update to existing rule | medium |
| [Service Binary in User Controlled Folder](pr-6877/rules-threat-hunting/windows/registry/registry_set/registry_set_service_image_path_user_controlled_folder.kql) | update to existing rule | medium |
| [Persistence Via Sudoers Files](pr-6877/rules/linux/file_event/file_event_lnx_persistence_sudoers_files.kql) | update to existing rule | medium |
| [Suspicious Filename with Embedded Base64 Commands](pr-6877/rules/linux/file_event/file_event_lnx_susp_filename_with_embedded_base64_command.kql) | update to existing rule | high |
| [Triple Cross eBPF Rootkit Default Persistence](pr-6877/rules/linux/file_event/file_event_lnx_triple_cross_rootkit_persistence.kql) | update to existing rule | high |
| [Communication To LocaltoNet Tunneling Service Initiated - Linux](pr-6877/rules/linux/network_connection/net_connection_lnx_domain_localtonet_tunnel.kql) | update to existing rule | high |
| [Communication To Ngrok Tunneling Service - Linux](pr-6877/rules/linux/network_connection/net_connection_lnx_ngrok_tunnel.kql) | update to existing rule | high |
| [Kaspersky Endpoint Security Stopped Via CommandLine - Linux](pr-6877/rules/linux/process_creation/proc_creation_lnx_av_kaspersky_av_disabled.kql) | update to existing rule | high |
| [ESXi Network Configuration Discovery Via ESXCLI](pr-6877/rules/linux/process_creation/proc_creation_lnx_esxcli_network_discovery.kql) | update to existing rule | medium |
| [ESXi Admin Permission Assigned To Account Via ESXCLI](pr-6877/rules/linux/process_creation/proc_creation_lnx_esxcli_permission_change_admin.kql) | update to existing rule | high |
| [ESXi Storage Information Discovery Via ESXCLI](pr-6877/rules/linux/process_creation/proc_creation_lnx_esxcli_storage_discovery.kql) | update to existing rule | medium |
| [ESXi Syslog Configuration Change Via ESXCLI](pr-6877/rules/linux/process_creation/proc_creation_lnx_esxcli_syslog_config_change.kql) | update to existing rule | medium |
| [ESXi System Information Discovery Via ESXCLI](pr-6877/rules/linux/process_creation/proc_creation_lnx_esxcli_system_discovery.kql) | update to existing rule | medium |
| [ESXi Account Creation Via ESXCLI](pr-6877/rules/linux/process_creation/proc_creation_lnx_esxcli_user_account_creation.kql) | update to existing rule | medium |
| [ESXi VM List Discovery Via ESXCLI](pr-6877/rules/linux/process_creation/proc_creation_lnx_esxcli_vm_discovery.kql) | update to existing rule | medium |
| [ESXi VSAN Information Discovery Via ESXCLI](pr-6877/rules/linux/process_creation/proc_creation_lnx_esxcli_vsan_discovery.kql) | update to existing rule | medium |
| [PUA - TruffleHog Execution - Linux](pr-6877/rules/linux/process_creation/proc_creation_lnx_pua_trufflehog.kql) | update to existing rule | medium |
| [Python One-Liners with Base64 Decoding - Linux](pr-6877/rules/linux/process_creation/proc_creation_lnx_python_base64_encoded_execution.kql) | update to existing rule | high |
| [Disable Or Stop Services](pr-6877/rules/linux/process_creation/proc_creation_lnx_services_stop_and_disable.kql) | update to existing rule | medium |
| [Suspicious Curl File Upload - Linux](pr-6877/rules/linux/process_creation/proc_creation_lnx_susp_curl_fileupload.kql) | update to existing rule | medium |
| [Process Execution From Shared Memory Directory](pr-6877/rules/linux/process_creation/proc_creation_lnx_susp_exec_from_dev_shm.kql) | update to existing rule | high |
| [Interactive Bash Suspicious Children](pr-6877/rules/linux/process_creation/proc_creation_lnx_susp_interactive_bash.kql) | update to existing rule | medium |
| [Linux Recon Indicators](pr-6877/rules/linux/process_creation/proc_creation_lnx_susp_recon_indicators.kql) | update to existing rule | high |
| [Script Interpreter Spawning Credential Scanner - Linux](pr-6877/rules/linux/process_creation/proc_creation_lnx_susp_script_interpretor_spawn_credential_scanner.kql) | update to existing rule | high |
| [Mask System Power Settings Via Systemctl](pr-6877/rules/linux/process_creation/proc_creation_lnx_systemctl_mask_power_settings.kql) | update to existing rule | high |
| [User Added To Root/Sudoers Group Using Usermod](pr-6877/rules/linux/process_creation/proc_creation_lnx_usermod_susp_group.kql) | update to existing rule | medium |
| [Vim GTFOBin Abuse - Linux](pr-6877/rules/linux/process_creation/proc_creation_lnx_vim_shell_execution.kql) | update to existing rule | high |
| [Hidden Flag Set On File/Directory Via Chflags - MacOS](pr-6877/rules/macos/process_creation/proc_creation_macos_chflags_hidden_flag.kql) | update to existing rule | medium |
| [Clipboard Access Via OSAScript](pr-6877/rules/macos/process_creation/proc_creation_macos_clipboard_access_via_osascript.kql) | update to existing rule | medium |
| [User Added To Admin Group Via Dscl](pr-6877/rules/macos/process_creation/proc_creation_macos_dscl_add_user_to_admin_group.kql) | update to existing rule | medium |
| [User Added To Admin Group Via DseditGroup](pr-6877/rules/macos/process_creation/proc_creation_macos_dseditgroup_add_to_admin_group.kql) | update to existing rule | medium |
| [Root Account Enable Via Dsenableroot](pr-6877/rules/macos/process_creation/proc_creation_macos_dsenableroot_enable_root_account.kql) | update to existing rule | medium |
| [Disk Image Mounting Via Hdiutil - MacOS](pr-6877/rules/macos/process_creation/proc_creation_macos_hdiutil_mount.kql) | update to existing rule | medium |
| [Suspicious Installer Package Child Process](pr-6877/rules/macos/process_creation/proc_creation_macos_installer_susp_child_process.kql) | update to existing rule | medium |
| [JXA In-memory Execution Via OSAScript](pr-6877/rules/macos/process_creation/proc_creation_macos_jxa_in_memory_execution.kql) | update to existing rule | high |
| [Launch Agent/Daemon Execution Via Launchctl](pr-6877/rules/macos/process_creation/proc_creation_macos_launchctl_execution.kql) | update to existing rule | medium |
| [OSACompile Run-Only Execution](pr-6877/rules/macos/process_creation/proc_creation_macos_osacompile_runonly_execution.kql) | update to existing rule | high |
| [Payload Decoded and Decrypted via Built-in Utilities](pr-6877/rules/macos/process_creation/proc_creation_macos_payload_decoded_and_decrypted.kql) | update to existing rule | medium |
| [Potential Persistence Via PlistBuddy](pr-6877/rules/macos/process_creation/proc_creation_macos_persistence_via_plistbuddy.kql) | update to existing rule | high |
| [Remote Access Tool - Renamed MeshAgent Execution - MacOS](pr-6877/rules/macos/process_creation/proc_creation_macos_remote_access_tools_renamed_meshagent_execution.kql) | update to existing rule | high |
| [Suspicious Browser Child Process - MacOS](pr-6877/rules/macos/process_creation/proc_creation_macos_susp_browser_child_process.kql) | update to existing rule | medium |
| [Suspicious Execution via macOS Script Editor](pr-6877/rules/macos/process_creation/proc_creation_macos_susp_execution_macos_script_editor.kql) | update to existing rule | medium |
| [User Added To Admin Group Via Sysadminctl](pr-6877/rules/macos/process_creation/proc_creation_macos_sysadminctl_add_user_to_admin_group.kql) | update to existing rule | medium |
| [System Information Discovery Via Sysctl - MacOS](pr-6877/rules/macos/process_creation/proc_creation_macos_sysctl_discovery.kql) | update to existing rule | medium |
| [WCE wceaux.dll Access](pr-6877/rules/windows/builtin/security/win_security_mal_wceaux_dll.kql) | update to existing rule | critical |
| [SAM Registry Hive Handle Request](pr-6877/rules/windows/builtin/security/win_security_sam_registry_hive_handle_request.kql) | update to existing rule | high |
| [Potential Secure Deletion with SDelete](pr-6877/rules/windows/builtin/security/win_security_sdelete_potential_secure_deletion.kql) | update to existing rule | medium |
| [Unusual File Modification by dns.exe](pr-6877/rules/windows/file/file_change/file_change_win_unusual_modification_by_dns_exe.kql) | update to existing rule | high |
| [Unusual File Deletion by Dns.exe](pr-6877/rules/windows/file/file_delete/file_delete_win_unusual_deletion_by_dns_exe.kql) | update to existing rule | high |
| [ADSI-Cache File Creation By Uncommon Tool](pr-6877/rules/windows/file/file_event/file_event_win_adsi_cache_creation_by_uncommon_tool.kql) | update to existing rule | medium |
| [Suspicious File Created by ArcSOC.exe](pr-6877/rules/windows/file/file_event/file_event_win_arcsoc_susp_file_created.kql) | update to existing rule | high |
| [BloodHound Collection Files](pr-6877/rules/windows/file/file_event/file_event_win_bloodhound_collection.kql) | update to existing rule | high |
| [Potentially Suspicious File Creation by OpenEDR's ITSMService](pr-6877/rules/windows/file/file_event/file_event_win_comodo_itsm_potentially_suspicious_file_creation.kql) | update to existing rule | medium |
| [Creation Of Non-Existent System DLL](pr-6877/rules/windows/file/file_event/file_event_win_create_non_existent_dlls.kql) | update to existing rule | medium |
| [New Custom Shim Database Created](pr-6877/rules/windows/file/file_event/file_event_win_creation_new_shim_database.kql) | update to existing rule | medium |
| [Suspicious Screensaver Binary File Creation](pr-6877/rules/windows/file/file_event/file_event_win_creation_scr_binary_file.kql) | update to existing rule | medium |
| [Creation Exe for Service with Unquoted Path](pr-6877/rules/windows/file/file_event/file_event_win_creation_unquoted_service_path.kql) | update to existing rule | high |
| [CSExec Service File Creation](pr-6877/rules/windows/file/file_event/file_event_win_csexec_service.kql) | update to existing rule | medium |
| [Desktop.INI Created by Uncommon Process](pr-6877/rules/windows/file/file_event/file_event_win_desktop_ini_created_by_uncommon_process.kql) | update to existing rule | medium |
| [DLL Search Order Hijackig Via Additional Space in Path](pr-6877/rules/windows/file/file_event/file_event_win_dll_sideloading_space_path.kql) | update to existing rule | high |
| [Suspicious File Drop by Exchange](pr-6877/rules/windows/file/file_event/file_event_win_exchange_webshell_drop_suspicious.kql) | update to existing rule | medium |
| [Uncommon File Created by Notepad++ Updater Gup.EXE](pr-6877/rules/windows/file/file_event/file_event_win_gup_uncommon_file_creation.kql) | update to existing rule | high |
| [HackTool - NetExec File Indicators](pr-6877/rules/windows/file/file_event/file_event_win_hktl_netexec_file_indicators.kql) | update to existing rule | high |
| [HackTool - Powerup Write Hijack DLL](pr-6877/rules/windows/file/file_event/file_event_win_hktl_powerup_dllhijacking.kql) | update to existing rule | high |
| [Potential Initial Access via DLL Search Order Hijacking](pr-6877/rules/windows/file/file_event/file_event_win_initial_access_dll_search_order_hijacking.kql) | update to existing rule | medium |
| [Malicious DLL File Dropped in the Teams or OneDrive Folder](pr-6877/rules/windows/file/file_event/file_event_win_iphlpapi_dll_sideloading.kql) | update to existing rule | high |
| [File Creation In Suspicious Directory By Msdt.EXE](pr-6877/rules/windows/file/file_event/file_event_win_msdt_susp_directories.kql) | update to existing rule | high |
| [New Outlook Macro Created](pr-6877/rules/windows/file/file_event/file_event_win_office_outlook_macro_creation.kql) | update to existing rule | medium |
| [Suspicious Outlook Macro Created](pr-6877/rules/windows/file/file_event/file_event_win_office_outlook_susp_macro_creation.kql) | update to existing rule | high |
| [File With Uncommon Extension Created By An Office Application](pr-6877/rules/windows/file/file_event/file_event_win_office_susp_file_extension.kql) | update to existing rule | high |
| [Potential Startup Shortcut Persistence Via PowerShell.EXE](pr-6877/rules/windows/file/file_event/file_event_win_powershell_startup_shortcuts.kql) | update to existing rule | high |
| [RemCom Service File Creation](pr-6877/rules/windows/file/file_event/file_event_win_remcom_service.kql) | update to existing rule | medium |
| [Potential RipZip Attack on Startup Folder](pr-6877/rules/windows/file/file_event/file_event_win_ripzip_attack.kql) | update to existing rule | high |
| [Startup Folder File Write](pr-6877/rules/windows/file/file_event/file_event_win_startup_folder_file_write.kql) | update to existing rule | medium |
| [Created Files by Microsoft Sync Center](pr-6877/rules/windows/file/file_event/file_event_win_susp_creation_by_mobsync.kql) | update to existing rule | medium |
| [DPAPI Backup Keys And Certificate Export Activity IOC](pr-6877/rules/windows/file/file_event/file_event_win_susp_dpapi_backup_and_cert_export_ioc.kql) | update to existing rule | high |
| [Suspicious MSExchangeMailboxReplication ASPX Write](pr-6877/rules/windows/file/file_event/file_event_win_susp_exchange_aspx_write.kql) | update to existing rule | high |
| [Suspicious File Write to Webapps Root Directory](pr-6877/rules/windows/file/file_event/file_event_win_susp_file_write_in_webapps_root.kql) | update to existing rule | medium |
| [Suspicious File Write to SharePoint Layouts Directory](pr-6877/rules/windows/file/file_event/file_event_win_susp_filewrite_in_sharepoint_layouts_dir.kql) | update to existing rule | high |
| [Suspicious Get-Variable.exe Creation](pr-6877/rules/windows/file/file_event/file_event_win_susp_get_variable.kql) | update to existing rule | high |
| [Legitimate Application Writing Files In Uncommon Location](pr-6877/rules/windows/file/file_event/file_event_win_susp_legitimate_app_dropping_in_uncommon_location.kql) | update to existing rule | high |
| [Registry Hive File Staged Outside Standard User Profile Path](pr-6877/rules/windows/file/file_event/file_event_win_susp_registry_hive_file_creation.kql) | update to existing rule | high |
| [Suspicious Startup Folder Persistence](pr-6877/rules/windows/file/file_event/file_event_win_susp_startup_folder_persistence.kql) | update to existing rule | high |
| [Suspicious Scheduled Task Write to System32 Tasks](pr-6877/rules/windows/file/file_event/file_event_win_susp_task_write.kql) | update to existing rule | high |
| [Windows Terminal Profile Settings Modification By Uncommon Process](pr-6877/rules/windows/file/file_event/file_event_win_susp_windows_terminal_profile.kql) | update to existing rule | medium |
| [ADExplorer Writing Complete AD Snapshot Into .dat File](pr-6877/rules/windows/file/file_event/file_event_win_sysinternals_adexplorer_dump_written.kql) | update to existing rule | medium |
| [PSEXEC Remote Execution File Artefact](pr-6877/rules/windows/file/file_event/file_event_win_sysinternals_psexec_service_key.kql) | update to existing rule | high |
| [Creation of WerFault.exe/Wer.dll in Unusual Folder](pr-6877/rules/windows/file/file_event/file_event_win_werfault_dll_hijacking.kql) | update to existing rule | medium |
| [WinRAR Creating Files in Startup Locations](pr-6877/rules/windows/file/file_event/file_event_win_winrar_file_creation_in_startup_folder.kql) | update to existing rule | high |
| [WMI Persistence - Script Event Consumer File Write](pr-6877/rules/windows/file/file_event/file_event_win_wmi_persistence_script_event_consumer_write.kql) | update to existing rule | high |
| [Wmiexec Default Output File](pr-6877/rules/windows/file/file_event/file_event_win_wmiexec_default_filename.kql) | update to existing rule | critical |
| [Wmiprvse Wbemcomn DLL Hijack - File](pr-6877/rules/windows/file/file_event/file_event_win_wmiprvse_wbemcomn_dll_hijack.kql) | update to existing rule | critical |
| [Writing Local Admin Share](pr-6877/rules/windows/file/file_event/file_event_win_writing_local_admin_share.kql) | update to existing rule | medium |
| [CredUI.DLL Loaded By Uncommon Process](pr-6877/rules/windows/image_load/image_load_dll_credui_uncommon_process_load.kql) | update to existing rule | medium |
| [Load Of RstrtMgr.DLL By A Suspicious Process](pr-6877/rules/windows/image_load/image_load_dll_rstrtmgr_suspicious_load.kql) | update to existing rule | high |
| [PowerShell Core DLL Loaded By Non PowerShell Process](pr-6877/rules/windows/image_load/image_load_dll_system_management_automation_susp_load.kql) | update to existing rule | medium |
| [Time Travel Debugging Utility Usage - Image](pr-6877/rules/windows/image_load/image_load_dll_tttracer_module_load.kql) | update to existing rule | high |
| [Microsoft Office Application Loading Task Scheduler DLL](pr-6877/rules/windows/image_load/image_load_office_taskschd_dll_load.kql) | update to existing rule | medium |
| [WMI ActiveScriptEventConsumers Activity Via Scrcons.EXE DLL Load](pr-6877/rules/windows/image_load/image_load_scrcons_wmi_scripteventconsumer.kql) | update to existing rule | medium |
| [Potential Antivirus Software DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_antivirus.kql) | update to existing rule | medium |
| [Potential appverifUI.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_appverifui.kql) | update to existing rule | high |
| [Aruba Network Service Potential DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_aruba_networks_virtual_intranet_access.kql) | update to existing rule | high |
| [Potential AVKkid.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_avkkid.kql) | update to existing rule | medium |
| [Potential CCleanerDU.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_ccleaner_du.kql) | update to existing rule | medium |
| [Potential CCleanerReactivator.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_ccleaner_reactivator.kql) | update to existing rule | medium |
| [Potential Chrome Frame Helper DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_chrome_frame_helper.kql) | update to existing rule | medium |
| [Potential DLL Sideloading Via ClassicExplorer32.dll](pr-6877/rules/windows/image_load/image_load_side_load_classicexplorer32.kql) | update to existing rule | medium |
| [Potential DLL Sideloading Via comctl32.dll](pr-6877/rules/windows/image_load/image_load_side_load_comctl32.kql) | update to existing rule | high |
| [Potential DLL Sideloading Using Coregen.exe](pr-6877/rules/windows/image_load/image_load_side_load_coregen.kql) | update to existing rule | medium |
| [System Control Panel Item Loaded From Uncommon Location](pr-6877/rules/windows/image_load/image_load_side_load_cpl_from_non_system_location.kql) | update to existing rule | high |
| [Potential DLL Sideloading Of DBGCORE.DLL](pr-6877/rules/windows/image_load/image_load_side_load_dbgcore.kql) | update to existing rule | medium |
| [Potential DLL Sideloading Of DBGHELP.DLL](pr-6877/rules/windows/image_load/image_load_side_load_dbghelp.kql) | update to existing rule | medium |
| [Potential DLL Sideloading Of DbgModel.DLL](pr-6877/rules/windows/image_load/image_load_side_load_dbgmodel.kql) | update to existing rule | medium |
| [Potential EACore.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_eacore.kql) | update to existing rule | high |
| [Potential Edputil.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_edputil.kql) | update to existing rule | high |
| [Potential System DLL Sideloading From Non System Locations](pr-6877/rules/windows/image_load/image_load_side_load_from_non_system_location.kql) | update to existing rule | high |
| [Potential Goopdate.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_goopdate.kql) | update to existing rule | medium |
| [Potential DLL Sideloading Of Libcurl.DLL Via GUP.EXE](pr-6877/rules/windows/image_load/image_load_side_load_gup_libcurl.kql) | update to existing rule | medium |
| [Potential Iviewers.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_iviewers.kql) | update to existing rule | high |
| [Potential DLL Sideloading Via JsSchHlp](pr-6877/rules/windows/image_load/image_load_side_load_jsschhlp.kql) | update to existing rule | medium |
| [Potential Libvlc.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_libvlc.kql) | update to existing rule | medium |
| [Potential Mfdetours.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_mfdetours.kql) | update to existing rule | medium |
| [Potential DLL Sideloading Of MpSvc.DLL](pr-6877/rules/windows/image_load/image_load_side_load_mpsvc.kql) | update to existing rule | medium |
| [Potential DLL Sideloading Of MsCorSvc.DLL](pr-6877/rules/windows/image_load/image_load_side_load_mscorsvc.kql) | update to existing rule | medium |
| [Microsoft Office DLL Sideload](pr-6877/rules/windows/image_load/image_load_side_load_office_dlls.kql) | update to existing rule | high |
| [Potential Rcdll.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_rcdll.kql) | update to existing rule | high |
| [Potential RjvPlatform.DLL Sideloading From Default Location](pr-6877/rules/windows/image_load/image_load_side_load_rjvplatform_default_location.kql) | update to existing rule | medium |
| [Potential RjvPlatform.DLL Sideloading From Non-Default Location](pr-6877/rules/windows/image_load/image_load_side_load_rjvplatform_non_default_location.kql) | update to existing rule | high |
| [Potential RoboForm.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_robform.kql) | update to existing rule | medium |
| [DLL Sideloading Of ShellChromeAPI.DLL](pr-6877/rules/windows/image_load/image_load_side_load_shell_chrome_api.kql) | update to existing rule | high |
| [Potential ShellDispatch.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_shelldispatch.kql) | update to existing rule | medium |
| [Potential SmadHook.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_smadhook.kql) | update to existing rule | high |
| [Potential SolidPDFCreator.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_solidpdfcreator.kql) | update to existing rule | medium |
| [Third Party Software DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_third_party.kql) | update to existing rule | medium |
| [Fax Service DLL Search Order Hijack](pr-6877/rules/windows/image_load/image_load_side_load_ualapi.kql) | update to existing rule | high |
| [Potential Vivaldi_elf.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_vivaldi_elf.kql) | update to existing rule | medium |
| [Potential DLL Sideloading Via VMware Xfer](pr-6877/rules/windows/image_load/image_load_side_load_vmware_xfer.kql) | update to existing rule | high |
| [Potential Waveedit.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_waveedit.kql) | update to existing rule | high |
| [Potential Wazuh Security Platform DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_wazuh.kql) | update to existing rule | medium |
| [Potential Mpclient.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_windows_defender.kql) | update to existing rule | high |
| [Potential WWlib.DLL Sideloading](pr-6877/rules/windows/image_load/image_load_side_load_wwlib.kql) | update to existing rule | medium |
| [BaaUpdate.exe Suspicious DLL Load](pr-6877/rules/windows/image_load/image_load_susp_baaupdate_dll_load.kql) | update to existing rule | high |
| [UAC Bypass With Fake DLL](pr-6877/rules/windows/image_load/image_load_uac_bypass_via_dism.kql) | update to existing rule | high |
| [Trusted Path Bypass via Windows Directory Spoofing](pr-6877/rules/windows/image_load/image_load_win_trusted_path_bypass.kql) | update to existing rule | high |
| [WMI Persistence - Command Line Event Consumer](pr-6877/rules/windows/image_load/image_load_wmi_persistence_commandline_event_consumer.kql) | update to existing rule | high |
| [Wmiprvse Wbemcomn DLL Hijack](pr-6877/rules/windows/image_load/image_load_wmiprvse_wbemcomn_dll_hijack.kql) | update to existing rule | high |
| [Suspicious WSMAN Provider Image Loads](pr-6877/rules/windows/image_load/image_load_wsman_provider_image_load.kql) | update to existing rule | medium |
| [Outbound Network Connection Initiated By Microsoft Dialer](pr-6877/rules/windows/network_connection/net_connection_win_dialer_initiated_connection.kql) | update to existing rule | high |
| [Network Connection Initiated To BTunnels Domains](pr-6877/rules/windows/network_connection/net_connection_win_domain_btunnels.kql) | update to existing rule | medium |
| [Network Connection Initiated To Cloudflared Tunnels Domains](pr-6877/rules/windows/network_connection/net_connection_win_domain_cloudflared_communication.kql) | update to existing rule | medium |
| [Network Connection Initiated To DevTunnels Domain](pr-6877/rules/windows/network_connection/net_connection_win_domain_devtunnels.kql) | update to existing rule | medium |
| [Communication To LocaltoNet Tunneling Service Initiated](pr-6877/rules/windows/network_connection/net_connection_win_domain_localtonet_tunnel.kql) | update to existing rule | high |
| [Process Initiated Network Connection To Ngrok Domain](pr-6877/rules/windows/network_connection/net_connection_win_domain_ngrok.kql) | update to existing rule | high |
| [Communication To Ngrok Tunneling Service Initiated](pr-6877/rules/windows/network_connection/net_connection_win_domain_ngrok_tunnel.kql) | update to existing rule | high |
| [Network Communication Initiated To Portmap.IO Domain](pr-6877/rules/windows/network_connection/net_connection_win_domain_portmap.kql) | update to existing rule | medium |
| [Suspicious Non-Browser Network Communication With Telegram API](pr-6877/rules/windows/network_connection/net_connection_win_domain_telegram_api_non_browser_access.kql) | update to existing rule | medium |
| [Network Connection Initiated To Visual Studio Code Tunnels Domain](pr-6877/rules/windows/network_connection/net_connection_win_domain_vscode_tunnel_connection.kql) | update to existing rule | medium |
| [Network Connection Initiated via Finger.EXE](pr-6877/rules/windows/network_connection/net_connection_win_finger.kql) | update to existing rule | high |
| [Network Connection Initiated Via Notepad.EXE](pr-6877/rules/windows/network_connection/net_connection_win_notepad.kql) | update to existing rule | high |
| [RDP Over Reverse SSH Tunnel](pr-6877/rules/windows/network_connection/net_connection_win_rdp_reverse_tunnel.kql) | update to existing rule | high |
| [Network Connection Initiated By Regsvr32.EXE](pr-6877/rules/windows/network_connection/net_connection_win_regsvr32_network_activity.kql) | update to existing rule | medium |
| [Remote Access Tool - AnyDesk Incoming Connection](pr-6877/rules/windows/network_connection/net_connection_win_remote_access_tools_anydesk_incoming_connection.kql) | update to existing rule | medium |
| [Rundll32 Internet Connection](pr-6877/rules/windows/network_connection/net_connection_win_rundll32_net_connections.kql) | update to existing rule | medium |
| [Uncommon Outbound Kerberos Connection](pr-6877/rules/windows/network_connection/net_connection_win_susp_outbound_kerberos_connection.kql) | update to existing rule | medium |
| [Microsoft Sync Center Suspicious Network Connections](pr-6877/rules/windows/network_connection/net_connection_win_susp_outbound_mobsync_connection.kql) | update to existing rule | medium |
| [Outbound Network Connection To Public IP Via Winlogon](pr-6877/rules/windows/network_connection/net_connection_win_winlogon_net_connections.kql) | update to existing rule | medium |
| [Potential Adplus.EXE Abuse](pr-6877/rules/windows/process_creation/proc_creation_win_adplus_memory_dump.kql) | update to existing rule | high |
| [Uncommon Child Process Of Appvlp.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_appvlp_uncommon_child_process.kql) | update to existing rule | medium |
| [Interactive AT Job](pr-6877/rules/windows/process_creation/proc_creation_win_at_interactive_execution.kql) | update to existing rule | high |
| [Suspicious Autorun Registry Modified via WMI](pr-6877/rules/windows/process_creation/proc_creation_win_autorun_registry_modified_via_wmic.kql) | update to existing rule | high |
| [Suspicious BitLocker Access Agent Update Utility Execution](pr-6877/rules/windows/process_creation/proc_creation_win_baaupdate_susp_child_process.kql) | update to existing rule | high |
| [Potential Ransomware or Unauthorized MBR Tampering Via Bcdedit.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_bcdedit_susp_execution.kql) | update to existing rule | medium |
| [Suspicious Child Process Of BgInfo.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_bginfo_suspicious_child_process.kql) | update to existing rule | high |
| [Uncommon Child Process Of BgInfo.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_bginfo_uncommon_child_process.kql) | update to existing rule | medium |
| [File Download Via Bitsadmin](pr-6877/rules/windows/process_creation/proc_creation_win_bitsadmin_download.kql) | update to existing rule | medium |
| [Suspicious Download From Direct IP Via Bitsadmin](pr-6877/rules/windows/process_creation/proc_creation_win_bitsadmin_download_direct_ip.kql) | update to existing rule | high |
| [Suspicious Download From File-Sharing Website Via Bitsadmin](pr-6877/rules/windows/process_creation/proc_creation_win_bitsadmin_download_file_sharing_domains.kql) | update to existing rule | high |
| [File With Suspicious Extension Downloaded Via Bitsadmin](pr-6877/rules/windows/process_creation/proc_creation_win_bitsadmin_download_susp_extensions.kql) | update to existing rule | high |
| [File Download Via Bitsadmin To A Suspicious Target Folder](pr-6877/rules/windows/process_creation/proc_creation_win_bitsadmin_download_susp_targetfolder.kql) | update to existing rule | high |
| [Monitoring For Persistence Via BITS](pr-6877/rules/windows/process_creation/proc_creation_win_bitsadmin_potential_persistence.kql) | update to existing rule | medium |
| [Potential Data Stealing Via Chromium Headless Debugging](pr-6877/rules/windows/process_creation/proc_creation_win_browsers_chromium_headless_debugging.kql) | update to existing rule | high |
| [Browser Started with Remote Debugging](pr-6877/rules/windows/process_creation/proc_creation_win_browsers_remote_debugging.kql) | update to existing rule | medium |
| [Potential Binary Proxy Execution Via Cdb.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_cdb_arbitrary_command_execution.kql) | update to existing rule | medium |
| [Suspicious Download Via Certutil.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_certutil_download.kql) | update to existing rule | medium |
| [Suspicious File Downloaded From Direct IP Via Certutil.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_certutil_download_direct_ip.kql) | update to existing rule | high |
| [Suspicious File Downloaded From File-Sharing Website Via Certutil.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_certutil_download_file_sharing_domains.kql) | update to existing rule | high |
| [Process Access via TrolleyExpress Exclusion](pr-6877/rules/windows/process_creation/proc_creation_win_citrix_trolleyexpress_procdump.kql) | update to existing rule | high |
| [Cloudflared Tunnel Connections Cleanup](pr-6877/rules/windows/process_creation/proc_creation_win_cloudflared_tunnel_cleanup.kql) | update to existing rule | medium |
| [Cloudflared Tunnel Execution](pr-6877/rules/windows/process_creation/proc_creation_win_cloudflared_tunnel_run.kql) | update to existing rule | medium |
| [Change Default File Association To Executable Via Assoc](pr-6877/rules/windows/process_creation/proc_creation_win_cmd_assoc_tamper_exe_file_association.kql) | update to existing rule | high |
| [Curl Download And Execute Combination](pr-6877/rules/windows/process_creation/proc_creation_win_cmd_curl_download_exec_combo.kql) | update to existing rule | high |
| [Command Line Execution with Suspicious URL and AppData Strings](pr-6877/rules/windows/process_creation/proc_creation_win_cmd_http_appdata.kql) | update to existing rule | medium |
| [Potential Privilege Escalation Using Symlink Between Osk and Cmd](pr-6877/rules/windows/process_creation/proc_creation_win_cmd_mklink_osk_cmd.kql) | update to existing rule | high |
| [Sticky Key Like Backdoor Execution](pr-6877/rules/windows/process_creation/proc_creation_win_cmd_sticky_key_like_backdoor_execution.kql) | update to existing rule | critical |
| [Persistence Via Sticky Key Backdoor](pr-6877/rules/windows/process_creation/proc_creation_win_cmd_sticky_keys_replace.kql) | update to existing rule | critical |
| [Potential Arbitrary File Download Via Cmdl32.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_cmdl32_arbitrary_file_download.kql) | update to existing rule | medium |
| [CMSTP Execution Process Creation](pr-6877/rules/windows/process_creation/proc_creation_win_cmstp_execution_by_creation.kql) | update to existing rule | high |
| [OpenEDR Spawning Command Shell](pr-6877/rules/windows/process_creation/proc_creation_win_comodo_ssh_shellhost_cmd_spawn.kql) | update to existing rule | medium |
| [Control Panel Items](pr-6877/rules/windows/process_creation/proc_creation_win_control_panel_item.kql) | update to existing rule | high |
| [New DMSA Service Account Created in Specific OUs](pr-6877/rules/windows/process_creation/proc_creation_win_create_new_dmsasvc_account.kql) | update to existing rule | medium |
| [CreateDump Process Dump](pr-6877/rules/windows/process_creation/proc_creation_win_createdump_lolbin_execution.kql) | update to existing rule | high |
| [Csc.EXE Execution Form Potentially Suspicious Parent](pr-6877/rules/windows/process_creation/proc_creation_win_csc_susp_parent.kql) | update to existing rule | high |
| [Suspicious Csi.exe Usage](pr-6877/rules/windows/process_creation/proc_creation_win_csi_execution.kql) | update to existing rule | medium |
| [Active Directory Structure Export Via Csvde.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_csvde_export.kql) | update to existing rule | medium |
| [Uncommon Child Process Of Defaultpack.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_defaultpack_uncommon_child_process.kql) | update to existing rule | medium |
| [Devcon Execution Disabling VMware VMCI Device](pr-6877/rules/windows/process_creation/proc_creation_win_devcon_disable_vmci_driver.kql) | update to existing rule | high |
| [Potential DLL Sideloading Via DeviceEnroller.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_deviceenroller_dll_sideloading.kql) | update to existing rule | medium |
| [PowerShell Web Access Feature Enabled Via DISM](pr-6877/rules/windows/process_creation/proc_creation_win_dism_enable_powershell_web_access_feature.kql) | update to existing rule | high |
| [DLL Sideloading by VMware Xfer Utility](pr-6877/rules/windows/process_creation/proc_creation_win_dll_sideload_vmware_xfer.kql) | update to existing rule | high |
| [DNS Exfiltration and Tunneling Tools Execution](pr-6877/rules/windows/process_creation/proc_creation_win_dns_exfiltration_tools_execution.kql) | update to existing rule | high |
| [Unusual Child Process of dns.exe](pr-6877/rules/windows/process_creation/proc_creation_win_dns_susp_child_process.kql) | update to existing rule | high |
| [New DNS ServerLevelPluginDll Installed Via Dnscmd.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_dnscmd_install_new_server_level_plugin_dll.kql) | update to existing rule | high |
| [Potential Application Whitelisting Bypass via Dnx.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_dnx_execute_csharp_code.kql) | update to existing rule | medium |
| [DumpMinitool Execution](pr-6877/rules/windows/process_creation/proc_creation_win_dumpminitool_execution.kql) | update to existing rule | medium |
| [Suspicious DumpMinitool Execution](pr-6877/rules/windows/process_creation/proc_creation_win_dumpminitool_susp_execution.kql) | update to existing rule | high |
| [Esentutl Gather Credentials](pr-6877/rules/windows/process_creation/proc_creation_win_esentutl_params.kql) | update to existing rule | medium |
| [Copying Sensitive Files with Credential Data](pr-6877/rules/windows/process_creation/proc_creation_win_esentutl_sensitive_file_copy.kql) | update to existing rule | high |
| [Security Event Logging Disabled via MiniNt Registry Key - Process](pr-6877/rules/windows/process_creation/proc_creation_win_event_logging_disable_via_key_minint.kql) | update to existing rule | high |
| [Remote File Download Via Findstr.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_findstr_download.kql) | update to existing rule | medium |
| [Findstr Launching .lnk File](pr-6877/rules/windows/process_creation/proc_creation_win_findstr_lnk.kql) | update to existing rule | medium |
| [Filter Driver Unloaded Via Fltmc.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_fltmc_unload_driver.kql) | update to existing rule | medium |
| [Sysmon Driver Unloaded Via Fltmc.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_fltmc_unload_driver_sysmon.kql) | update to existing rule | high |
| [Potentially Suspicious NTFS Symlink Behavior Modification](pr-6877/rules/windows/process_creation/proc_creation_win_fsutil_symlinkevaluation.kql) | update to existing rule | medium |
| [Github Self-Hosted Runner Execution](pr-6877/rules/windows/process_creation/proc_creation_win_github_self_hosted_runner.kql) | update to existing rule | medium |
| [Suspicious Child Process of Notepad++ Updater - GUP.Exe](pr-6877/rules/windows/process_creation/proc_creation_win_gup_susp_child_process.kql) | update to existing rule | high |
| [Suspicious GUP Usage](pr-6877/rules/windows/process_creation/proc_creation_win_gup_suspicious_execution.kql) | update to existing rule | high |
| [HackTool - Bloodhound/Sharphound Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_bloodhound_sharphound.kql) | update to existing rule | high |
| [HackTool - Certify Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_certify.kql) | update to existing rule | high |
| [HackTool - Certipy Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_certipy.kql) | update to existing rule | high |
| [HackTool - CrackMapExec Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_crackmapexec_execution.kql) | update to existing rule | high |
| [HackTool - CrackMapExec Execution Patterns](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_crackmapexec_execution_patterns.kql) | update to existing rule | high |
| [HackTool - CrackMapExec PowerShell Obfuscation](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_crackmapexec_powershell_obfuscation.kql) | update to existing rule | high |
| [Hacktool Execution - PE Metadata](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_execution_via_pe_metadata.kql) | update to existing rule | high |
| [HackTool - GoldenDMSA Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_goldendmsa.kql) | update to existing rule | high |
| [HackTool - Htran/NATBypass Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_htran_or_natbypass.kql) | update to existing rule | high |
| [HackTool - Potential Impacket Lateral Movement Activity](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_impacket_lateral_movement.kql) | update to existing rule | high |
| [HackTool - Impacket Tools Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_impacket_tools.kql) | update to existing rule | high |
| [Invoke-Obfuscation CLIP+ Launcher](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_invoke_obfuscation_clip.kql) | update to existing rule | high |
| [Invoke-Obfuscation Obfuscated IEX Invocation](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_invoke_obfuscation_obfuscated_iex_commandline.kql) | update to existing rule | high |
| [Invoke-Obfuscation STDIN+ Launcher](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_invoke_obfuscation_stdin.kql) | update to existing rule | high |
| [Invoke-Obfuscation VAR+ Launcher](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_invoke_obfuscation_var.kql) | update to existing rule | high |
| [Invoke-Obfuscation COMPRESS OBFUSCATION](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_invoke_obfuscation_via_compress.kql) | update to existing rule | medium |
| [Invoke-Obfuscation Via Stdin](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_invoke_obfuscation_via_stdin.kql) | update to existing rule | high |
| [Invoke-Obfuscation Via Use Clip](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_invoke_obfuscation_via_use_clip.kql) | update to existing rule | high |
| [Invoke-Obfuscation Via Use MSHTA](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_invoke_obfuscation_via_use_mhsta.kql) | update to existing rule | high |
| [Invoke-Obfuscation VAR++ LAUNCHER OBFUSCATION](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_invoke_obfuscation_via_var.kql) | update to existing rule | high |
| [HackTool - KrbRelayUp Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_krbrelayup.kql) | update to existing rule | high |
| [HackTool - NetExec Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_netexec.kql) | update to existing rule | high |
| [HackTool - PCHunter Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_pchunter.kql) | update to existing rule | high |
| [HackTool - Default PowerSploit/Empire Scheduled Task Creation](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_powersploit_empire_default_schtasks.kql) | update to existing rule | high |
| [HackTool - PurpleSharp Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_purplesharp_indicators.kql) | update to existing rule | critical |
| [HackTool - RedMimicry Winnti Playbook Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_redmimicry_winnti_playbook.kql) | update to existing rule | high |
| [Potential SMB Relay Attack Tool Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_relay_attacks_tools.kql) | update to existing rule | critical |
| [HackTool - Rubeus Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_rubeus.kql) | update to existing rule | critical |
| [HackTool - SharPersist Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_sharpersist.kql) | update to existing rule | high |
| [HackTool - SharpUp PrivEsc Tool Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_sharpup.kql) | update to existing rule | critical |
| [HackTool - SharpView Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_sharpview.kql) | update to existing rule | high |
| [HackTool - Stracciatella Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_stracciatella_execution.kql) | update to existing rule | high |
| [HackTool - winPEAS Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_winpeas.kql) | update to existing rule | high |
| [HackTool - XORDump Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_xordump.kql) | update to existing rule | high |
| [Suspicious ZipExec Execution](pr-6877/rules/windows/process_creation/proc_creation_win_hktl_zipexec.kql) | update to existing rule | medium |
| [Suspicious HWP Sub Processes](pr-6877/rules/windows/process_creation/proc_creation_win_hwp_exploits.kql) | update to existing rule | high |
| [Java Running with Remote Debugging](pr-6877/rules/windows/process_creation/proc_creation_win_java_remote_debugging.kql) | update to existing rule | medium |
| [Attempts of Kerberos Coercion Via DNS SPN Spoofing](pr-6877/rules/windows/process_creation/proc_creation_win_kerberos_coercion_via_dns_spn_spoofing.kql) | update to existing rule | high |
| [Potentially Suspicious Child Process of KeyScrambler.exe](pr-6877/rules/windows/process_creation/proc_creation_win_keyscrambler_susp_child_process.kql) | update to existing rule | medium |
| [Import LDAP Data Interchange Format File Via Ldifde.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_ldifde_file_load.kql) | update to existing rule | medium |
| [Potential Reconnaissance Activity Via GatherNetworkInfo.VBS](pr-6877/rules/windows/process_creation/proc_creation_win_lolbin_gather_network_info.kql) | update to existing rule | medium |
| [Execute Pcwrun.EXE To Leverage Follina](pr-6877/rules/windows/process_creation/proc_creation_win_lolbin_pcwrun_follina.kql) | update to existing rule | high |
| [Using SettingSyncHost.exe as LOLBin](pr-6877/rules/windows/process_creation/proc_creation_win_lolbin_settingsynchost.kql) | update to existing rule | high |
| [Suspicious Driver Install by pnputil.exe](pr-6877/rules/windows/process_creation/proc_creation_win_lolbin_susp_driver_installed_by_pnputil.kql) | update to existing rule | medium |
| [Suspicious GrpConv Execution](pr-6877/rules/windows/process_creation/proc_creation_win_lolbin_susp_grpconv.kql) | update to existing rule | high |
| [SyncAppvPublishingServer VBS Execute Arbitrary PowerShell Code](pr-6877/rules/windows/process_creation/proc_creation_win_lolbin_syncappvpublishingserver_vbs_execute_psh.kql) | update to existing rule | medium |
| [Time Travel Debugging Utility Usage](pr-6877/rules/windows/process_creation/proc_creation_win_lolbin_tttracer_mod_load.kql) | update to existing rule | high |
| [Windows Default Domain GPO Modification via GPME](pr-6877/rules/windows/process_creation/proc_creation_win_mmc_default_domain_gpo_modification_via_gpme.kql) | update to existing rule | medium |
| [MMC Executing Files with Reversed Extensions Using RTLO Abuse](pr-6877/rules/windows/process_creation/proc_creation_win_mmc_rlo_abuse_pattern.kql) | update to existing rule | high |
| [Potential Mpclient.DLL Sideloading Via Defender Binaries](pr-6877/rules/windows/process_creation/proc_creation_win_mpcmdrun_dll_sideload_defender.kql) | update to existing rule | high |
| [File Download Via Windows Defender MpCmpRun.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_mpcmdrun_download_arbitrary_file.kql) | update to existing rule | high |
| [MSDT Execution Via Answer File](pr-6877/rules/windows/process_creation/proc_creation_win_msdt_answer_file_exec.kql) | update to existing rule | high |
| [MSHTA Execution with Suspicious File Extensions](pr-6877/rules/windows/process_creation/proc_creation_win_mshta_susp_execution.kql) | update to existing rule | high |
| [MsiExec Web Install](pr-6877/rules/windows/process_creation/proc_creation_win_msiexec_web_install.kql) | update to existing rule | medium |
| [Suspicious Child Process Of SQL Server](pr-6877/rules/windows/process_creation/proc_creation_win_mssql_susp_child_process.kql) | update to existing rule | high |
| [Password Provided In Command Line Of Net.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_net_use_password_plaintext.kql) | update to existing rule | medium |
| [New Firewall Rule Added Via Netsh.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_netsh_fw_add_rule.kql) | update to existing rule | medium |
| [Firewall Disabled via Netsh.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_netsh_fw_disable.kql) | update to existing rule | medium |
| [Potential Persistence Via Netsh Helper DLL](pr-6877/rules/windows/process_creation/proc_creation_win_netsh_helper_dll_persistence.kql) | update to existing rule | medium |
| [New Network Trace Capture Started Via Netsh.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_netsh_packet_capture.kql) | update to existing rule | medium |
| [New Port Forwarding Rule Added Via Netsh.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_netsh_port_forwarding.kql) | update to existing rule | medium |
| [RDP Port Forwarding Rule Added Via Netsh.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_netsh_port_forwarding_3389.kql) | update to existing rule | high |
| [Harvesting Of Wifi Credentials Via Netsh.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_netsh_wifi_credential_harvesting.kql) | update to existing rule | medium |
| [Node Process Executions](pr-6877/rules/windows/process_creation/proc_creation_win_node_adobe_creative_cloud_abuse.kql) | update to existing rule | medium |
| [Network Reconnaissance Activity](pr-6877/rules/windows/process_creation/proc_creation_win_nslookup_domain_discovery.kql) | update to existing rule | high |
| [Potential Excel.EXE DCOM Lateral Movement Via ActivateMicrosoftApp](pr-6877/rules/windows/process_creation/proc_creation_win_office_excel_dcom_lateral_movement.kql) | update to existing rule | high |
| [Suspicious Microsoft OneNote Child Process](pr-6877/rules/windows/process_creation/proc_creation_win_office_onenote_susp_child_processes.kql) | update to existing rule | high |
| [Suspicious Binary In User Directory Spawned From Office Application](pr-6877/rules/windows/process_creation/proc_creation_win_office_spawn_exe_from_users_directory.kql) | update to existing rule | high |
| [Ping Hex IP](pr-6877/rules/windows/process_creation/proc_creation_win_ping_hex_ip.kql) | update to existing rule | high |
| [PktMon.EXE Execution](pr-6877/rules/windows/process_creation/proc_creation_win_pktmon_execution.kql) | update to existing rule | medium |
| [Suspicious Plink Port Forwarding](pr-6877/rules/windows/process_creation/proc_creation_win_plink_port_forwarding.kql) | update to existing rule | high |
| [AADInternals PowerShell Cmdlets Execution - ProccessCreation](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_aadinternals_cmdlets_execution.kql) | update to existing rule | high |
| [Potential Active Directory Enumeration Using AD Module - ProcCreation](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_active_directory_module_dll_import.kql) | update to existing rule | medium |
| [PowerShell Base64 Encoded FromBase64String Cmdlet](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_base64_frombase64string.kql) | update to existing rule | high |
| [PowerShell Base64 Encoded Invoke Keyword](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_base64_invoke.kql) | update to existing rule | high |
| [PowerShell Base64 Encoded Reflective Assembly Load](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_base64_reflection_assembly_load.kql) | update to existing rule | high |
| [Suspicious Encoded And Obfuscated Reflection Assembly Load Function Call](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_base64_reflection_assembly_load_obfusc.kql) | update to existing rule | high |
| [PowerShell Base64 Encoded WMI Classes](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_base64_wmi_classes.kql) | update to existing rule | high |
| [ConvertTo-SecureString Cmdlet Usage Via CommandLine](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_cmdline_convertto_securestring.kql) | update to existing rule | medium |
| [Potential PowerShell Obfuscation Via Reversed Commands](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_cmdline_reversed_strings.kql) | update to existing rule | high |
| [Obfuscated PowerShell MSI Install via WindowsInstaller COM](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_comobject_msi.kql) | update to existing rule | high |
| [PowerShell MSI Install via WindowsInstaller COM From Remote Location](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_comobject_msi_remote.kql) | update to existing rule | medium |
| [Obfuscated PowerShell OneLiner Execution](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_download_cradle_obfuscated.kql) | update to existing rule | high |
| [Certificate Exported Via PowerShell](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_export_certificate.kql) | update to existing rule | medium |
| [Base64 Encoded PowerShell Command Detected](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_frombase64string.kql) | update to existing rule | high |
| [Abuse of Service Permissions to Hide Services Via Set-Service](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_hide_services_via_set_service.kql) | update to existing rule | high |
| [Malicious PowerShell Commandlets - ProcessCreation](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_malicious_cmdlets.kql) | update to existing rule | high |
| [Potential PowerShell Obfuscation Via WCHAR/CHAR](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_obfuscation_via_utf8.kql) | update to existing rule | high |
| [Suspicious Service DACL Modification Via Set-Service Cmdlet](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_service_dacl_modification_set_service.kql) | update to existing rule | high |
| [Service StartupType Change Via PowerShell Set-Service](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_set_service_disabled.kql) | update to existing rule | medium |
| [Exchange PowerShell Snap-Ins Usage](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_snapins_hafnium.kql) | update to existing rule | high |
| [Suspicious XOR Encoded PowerShell Command](pr-6877/rules/windows/process_creation/proc_creation_win_powershell_xor_commandline.kql) | update to existing rule | medium |
| [Sensitive File Dump Via Print.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_print_dump_sensitive_files.kql) | update to existing rule | high |
| [PUA - AdFind Suspicious Execution](pr-6877/rules/windows/process_creation/proc_creation_win_pua_adfind_susp_usage.kql) | update to existing rule | high |
| [PUA - AdvancedRun Execution](pr-6877/rules/windows/process_creation/proc_creation_win_pua_advancedrun.kql) | update to existing rule | medium |
| [PUA - CsExec Execution](pr-6877/rules/windows/process_creation/proc_creation_win_pua_csexec.kql) | update to existing rule | high |
| [PUA - Memory Dump Mount Via MemProcFS](pr-6877/rules/windows/process_creation/proc_creation_win_pua_memprocfs.kql) | update to existing rule | high |
| [PUA - Mouse Lock Execution](pr-6877/rules/windows/process_creation/proc_creation_win_pua_mouselock_execution.kql) | update to existing rule | medium |
| [PUA - NirCmd Execution](pr-6877/rules/windows/process_creation/proc_creation_win_pua_nircmd.kql) | update to existing rule | medium |
| [PUA - NirCmd Execution As LOCAL SYSTEM](pr-6877/rules/windows/process_creation/proc_creation_win_pua_nircmd_as_system.kql) | update to existing rule | high |
| [PUA - NSudo Execution](pr-6877/rules/windows/process_creation/proc_creation_win_pua_nsudo.kql) | update to existing rule | high |
| [PUA - Process Hacker Execution](pr-6877/rules/windows/process_creation/proc_creation_win_pua_process_hacker.kql) | update to existing rule | medium |
| [PUA - Potential PE Metadata Tamper Using Rcedit](pr-6877/rules/windows/process_creation/proc_creation_win_pua_rcedit_execution.kql) | update to existing rule | medium |
| [PUA - RunXCmd Execution](pr-6877/rules/windows/process_creation/proc_creation_win_pua_runxcmd.kql) | update to existing rule | high |
| [PUA - Seatbelt Execution](pr-6877/rules/windows/process_creation/proc_creation_win_pua_seatbelt.kql) | update to existing rule | high |
| [PUA - System Informer Execution](pr-6877/rules/windows/process_creation/proc_creation_win_pua_system_informer.kql) | update to existing rule | medium |
| [PUA - TruffleHog Execution](pr-6877/rules/windows/process_creation/proc_creation_win_pua_trufflehog.kql) | update to existing rule | medium |
| [Python One-Liners with Base64 Decoding](pr-6877/rules/windows/process_creation/proc_creation_win_python_base64_encoded_execution.kql) | update to existing rule | high |
| [RDP Enable or Disable via Win32_TerminalServiceSetting WMI Class](pr-6877/rules/windows/process_creation/proc_creation_win_rdp_enable_or_disable_via_win32_terminalservicesetting_wmi_class.kql) | update to existing rule | medium |
| [Potential Persistence Attempt Via Run Keys Using Reg.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_reg_add_run_key.kql) | update to existing rule | medium |
| [Dropping Of Password Filter DLL](pr-6877/rules/windows/process_creation/proc_creation_win_reg_credential_access_via_password_filter.kql) | update to existing rule | medium |
| [Potentially Suspicious Desktop Background Change Using Reg.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_reg_desktop_background_change.kql) | update to existing rule | medium |
| [Direct Autorun Keys Modification](pr-6877/rules/windows/process_creation/proc_creation_win_reg_direct_asep_registry_keys_modification.kql) | update to existing rule | medium |
| [Potential Suspicious Registry File Imported Via Reg.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_reg_import_from_suspicious_paths.kql) | update to existing rule | medium |
| [Registry Tampering Of Internal Tools Settings](pr-6877/rules/windows/process_creation/proc_creation_win_reg_internal_tools_setting_tampering.kql) | update to existing rule | medium |
| [RestrictedAdminMode Registry Value Tampering - ProcCreation](pr-6877/rules/windows/process_creation/proc_creation_win_reg_lsa_disable_restricted_admin.kql) | update to existing rule | high |
| [Modify Group Policy Settings](pr-6877/rules/windows/process_creation/proc_creation_win_reg_modify_group_policy_settings.kql) | update to existing rule | medium |
| [Enable LM Hash Storage - ProcCreation](pr-6877/rules/windows/process_creation/proc_creation_win_reg_nolmhash.kql) | update to existing rule | high |
| [Potential Configuration And Service Reconnaissance Via Reg.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_reg_query_registry.kql) | update to existing rule | medium |
| [Potential Tampering With RDP Related Registry Keys Via Reg.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_reg_rdp_keys_tamper.kql) | update to existing rule | high |
| [Changing Existing Service ImagePath Value Via Reg.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_reg_service_imagepath_change.kql) | update to existing rule | medium |
| [Reg Add Suspicious Paths](pr-6877/rules/windows/process_creation/proc_creation_win_reg_susp_paths.kql) | update to existing rule | high |
| [Exports Critical Registry Keys To a File](pr-6877/rules/windows/process_creation/proc_creation_win_regedit_export_critical_keys.kql) | update to existing rule | high |
| [Imports Registry Key From a File](pr-6877/rules/windows/process_creation/proc_creation_win_regedit_import_keys.kql) | update to existing rule | medium |
| [Imports Registry Key From an ADS](pr-6877/rules/windows/process_creation/proc_creation_win_regedit_import_keys_ads.kql) | update to existing rule | high |
| [Suspicious Registry Modification From ADS Via Regini.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_regini_ads.kql) | update to existing rule | high |
| [DLL Execution Via Register-cimprovider.exe](pr-6877/rules/windows/process_creation/proc_creation_win_registry_cimprovider_dll_load.kql) | update to existing rule | medium |
| [Potential Persistence Via Logon Scripts - CommandLine](pr-6877/rules/windows/process_creation/proc_creation_win_registry_logon_script.kql) | update to existing rule | high |
| [Potential Privilege Escalation via Service Permissions Weakness](pr-6877/rules/windows/process_creation/proc_creation_win_registry_privilege_escalation_via_service_key.kql) | update to existing rule | high |
| [Regsvr32 DLL Execution With Uncommon Extension](pr-6877/rules/windows/process_creation/proc_creation_win_regsvr32_uncommon_extension.kql) | update to existing rule | medium |
| [Remote Access Tool - Renamed MeshAgent Execution - Windows](pr-6877/rules/windows/process_creation/proc_creation_win_remote_access_tools_renamed_meshagent_execution.kql) | update to existing rule | high |
| [Remote Access Tool - ScreenConnect Installation Execution](pr-6877/rules/windows/process_creation/proc_creation_win_remote_access_tools_screenconnect_installation_cli_param.kql) | update to existing rule | medium |
| [Remote Access Tool - TacticalRMM Agent Registration to Potentially Attacker-Controlled Server](pr-6877/rules/windows/process_creation/proc_creation_win_remote_access_tools_tacticalrmm_agent_registration_via_cli.kql) | update to existing rule | medium |
| [Renamed BrowserCore.EXE Execution](pr-6877/rules/windows/process_creation/proc_creation_win_renamed_browsercore.kql) | update to existing rule | high |
| [Renamed CreateDump Utility Execution](pr-6877/rules/windows/process_creation/proc_creation_win_renamed_createdump.kql) | update to existing rule | high |
| [Renamed Remote Utilities RAT (RURAT) Execution](pr-6877/rules/windows/process_creation/proc_creation_win_renamed_rurat.kql) | update to existing rule | medium |
| [Renamed Vmnat.exe Execution](pr-6877/rules/windows/process_creation/proc_creation_win_renamed_vmnat.kql) | update to existing rule | high |
| [Suspicious NTLM Authentication on the Printer Spooler Service](pr-6877/rules/windows/process_creation/proc_creation_win_rundll32_ntlmrelay.kql) | update to existing rule | high |
| [Process Memory Dump Via Comsvcs.DLL](pr-6877/rules/windows/process_creation/proc_creation_win_rundll32_process_dump_via_comsvcs.kql) | update to existing rule | high |
| [Rundll32 Registered COM Objects](pr-6877/rules/windows/process_creation/proc_creation_win_rundll32_registered_com_objects.kql) | update to existing rule | high |
| [ShimCache Flush](pr-6877/rules/windows/process_creation/proc_creation_win_rundll32_susp_shimcache_flush.kql) | update to existing rule | high |
| [Potentially Suspicious Rundll32.EXE Execution of UDL File](pr-6877/rules/windows/process_creation/proc_creation_win_rundll32_udl_exec.kql) | update to existing rule | medium |
| [Rundll32 Execution Without Parameters](pr-6877/rules/windows/process_creation/proc_creation_win_rundll32_without_parameters.kql) | update to existing rule | high |
| [Possible Privilege Escalation via Weak Service Permissions](pr-6877/rules/windows/process_creation/proc_creation_win_sc_change_sevice_image_path_by_non_admin.kql) | update to existing rule | high |
| [Service StartupType Change Via Sc.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_sc_disable_service.kql) | update to existing rule | medium |
| [Allow Service Access Using Security Descriptor Tampering Via Sc.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_sc_sdset_allow_service_changes.kql) | update to existing rule | high |
| [Deny Service Access Using Security Descriptor Tampering Via Sc.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_sc_sdset_deny_service_access.kql) | update to existing rule | high |
| [Service DACL Abuse To Hide Services Via Sc.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_sc_sdset_hide_sevices.kql) | update to existing rule | high |
| [Service Security Descriptor Tampering Via Sc.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_sc_sdset_modification.kql) | update to existing rule | medium |
| [Potential Persistence Attempt Via Existing Service Tampering](pr-6877/rules/windows/process_creation/proc_creation_win_sc_service_tamper_for_persistence.kql) | update to existing rule | medium |
| [Suspicious Schtasks Execution AppData Folder](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_appdata_local_system.kql) | update to existing rule | high |
| [Suspicious Modification Of Scheduled Tasks](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_change.kql) | update to existing rule | high |
| [Suspicious Scheduled Task Creation Involving Temp Folder](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_creation_temp_folder.kql) | update to existing rule | high |
| [Scheduled Task Creation with Curl and PowerShell Execution Combo](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_curl_and_powershell_combo.kql) | update to existing rule | medium |
| [Schedule Task Creation From Env Variable Or Potentially Suspicious Path Via Schtasks.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_env_folder.kql) | update to existing rule | medium |
| [Schtasks From Suspicious Folders](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_folder_combos.kql) | update to existing rule | high |
| [Suspicious Scheduled Task Name As GUID](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_guid_task_name.kql) | update to existing rule | medium |
| [Potential SSH Tunnel Persistence Install Using A Scheduled Task](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_openssh_tunnelling.kql) | update to existing rule | high |
| [Potential Persistence Via Microsoft Compatibility Appraiser](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_persistence_windows_telemetry.kql) | update to existing rule | medium |
| [Potential Persistence Via Powershell Search Order Hijacking - Task](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_powershell_persistence.kql) | update to existing rule | high |
| [Scheduled Task Executing Payload from Registry](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_reg_loader.kql) | update to existing rule | medium |
| [Scheduled Task Executing Encoded Payload from Registry](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_reg_loader_encoded.kql) | update to existing rule | high |
| [Suspicious Schtasks Schedule Types](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_schedule_type.kql) | update to existing rule | high |
| [Suspicious Schtasks Schedule Type With High Privileges](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_schedule_type_system.kql) | update to existing rule | medium |
| [Suspicious Scheduled Task Creation via Masqueraded XML File](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_schedule_via_masqueraded_xml_file.kql) | update to existing rule | medium |
| [Suspicious Command Patterns In Scheduled Task Creation](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_susp_pattern.kql) | update to existing rule | high |
| [Schtasks Creation Or Modification With SYSTEM Privileges](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_system.kql) | update to existing rule | high |
| [Scheduled Task Creation Masquerading as System Processes](pr-6877/rules/windows/process_creation/proc_creation_win_schtasks_system_process.kql) | update to existing rule | high |
| [Potential Suspicious Activity Using SeCEdit](pr-6877/rules/windows/process_creation/proc_creation_win_secedit_execution.kql) | update to existing rule | medium |
| [Uncommon Child Process Of Setres.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_setres_uncommon_child_process.kql) | update to existing rule | high |
| [Setup16.EXE Execution With Custom .Lst File](pr-6877/rules/windows/process_creation/proc_creation_win_setup16_custom_lst_execution.kql) | update to existing rule | medium |
| [Suspicious Spool Service Child Process](pr-6877/rules/windows/process_creation/proc_creation_win_spoolsv_susp_child_processes.kql) | update to existing rule | high |
| [SQLite Chromium Profile Data DB Access](pr-6877/rules/windows/process_creation/proc_creation_win_sqlite_chromium_profile_data.kql) | update to existing rule | high |
| [SQLite Firefox Profile Data DB Access](pr-6877/rules/windows/process_creation/proc_creation_win_sqlite_firefox_gecko_profile_data.kql) | update to existing rule | high |
| [Port Forwarding Activity Via SSH.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_ssh_port_forward.kql) | update to existing rule | medium |
| [User Added to Local Administrators Group](pr-6877/rules/windows/process_creation/proc_creation_win_susp_add_user_local_admin_group.kql) | update to existing rule | medium |
| [User Added To Highly Privileged Group](pr-6877/rules/windows/process_creation/proc_creation_win_susp_add_user_privileged_group.kql) | update to existing rule | high |
| [User Added to Remote Desktop Users Group](pr-6877/rules/windows/process_creation/proc_creation_win_susp_add_user_remote_desktop_group.kql) | update to existing rule | high |
| [Arbitrary Shell Command Execution Via Settingcontent-Ms](pr-6877/rules/windows/process_creation/proc_creation_win_susp_arbitrary_shell_execution_via_settingcontent.kql) | update to existing rule | medium |
| [Automated Collection Command Prompt](pr-6877/rules/windows/process_creation/proc_creation_win_susp_automated_collection.kql) | update to existing rule | medium |
| [Suspicious Explorer Process with Whitespace Padding - ClickFix/FileFix](pr-6877/rules/windows/process_creation/proc_creation_win_susp_clickfix_filefix_whitespace_padding.kql) | update to existing rule | high |
| [Suspicious Usage of For Loop with Recursive Directory Search in CMD](pr-6877/rules/windows/process_creation/proc_creation_win_susp_cmd_for_loop_execution_with_recursive_directory_search.kql) | update to existing rule | medium |
| [Copy From Or To Admin Share Or Sysvol Folder](pr-6877/rules/windows/process_creation/proc_creation_win_susp_copy_lateral_movement.kql) | update to existing rule | medium |
| [ETW Trace Evasion Activity](pr-6877/rules/windows/process_creation/proc_creation_win_susp_etw_trace_evasion.kql) | update to existing rule | high |
| [Suspicious Eventlog Clearing or Configuration Change Activity](pr-6877/rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.kql) | update to existing rule | high |
| [Potentially Suspicious EventLog Recon Activity Using Log Query Utilities](pr-6877/rules/windows/process_creation/proc_creation_win_susp_eventlog_content_recon.kql) | update to existing rule | medium |
| [Potentially Suspicious Execution From Parent Process In Public Folder](pr-6877/rules/windows/process_creation/proc_creation_win_susp_execution_from_public_folder_as_parent.kql) | update to existing rule | high |
| [Suspicious Reconnaissance Activity Via GatherNetworkInfo.VBS](pr-6877/rules/windows/process_creation/proc_creation_win_susp_gather_network_info_execution.kql) | update to existing rule | high |
| [Writing Of Malicious Files To The Fonts Folder](pr-6877/rules/windows/process_creation/proc_creation_win_susp_hiding_malware_in_fonts_folder.kql) | update to existing rule | medium |
| [Execution Of Non-Existing File](pr-6877/rules/windows/process_creation/proc_creation_win_susp_image_missing.kql) | update to existing rule | high |
| [Suspicious LNK Command-Line Padding with Whitespace Characters](pr-6877/rules/windows/process_creation/proc_creation_win_susp_lnk_exec_hidden_cmd.kql) | update to existing rule | high |
| [Suspicious Scan Loop Network](pr-6877/rules/windows/process_creation/proc_creation_win_susp_network_scan_loop.kql) | update to existing rule | medium |
| [Non-privileged Usage of Reg or Powershell](pr-6877/rules/windows/process_creation/proc_creation_win_susp_non_priv_reg_or_ps.kql) | update to existing rule | high |
| [Registry Modification of MS-settings Protocol Handler](pr-6877/rules/windows/process_creation/proc_creation_win_susp_registry_modification_of_ms_setting_protocol_handler.kql) | update to existing rule | medium |
| [Script Interpreter Spawning Credential Scanner - Windows](pr-6877/rules/windows/process_creation/proc_creation_win_susp_script_interpretor_spawn_credential_scanner.kql) | update to existing rule | high |
| [Suspicious Windows Service Tampering](pr-6877/rules/windows/process_creation/proc_creation_win_susp_service_tamper.kql) | update to existing rule | high |
| [Suspicious SYSTEM User Process Creation](pr-6877/rules/windows/process_creation/proc_creation_win_susp_system_user_anomaly.kql) | update to existing rule | high |
| [Tasks Folder Evasion](pr-6877/rules/windows/process_creation/proc_creation_win_susp_task_folder_evasion.kql) | update to existing rule | high |
| [Suspicious Process By Web Server Process](pr-6877/rules/windows/process_creation/proc_creation_win_susp_webserver_child_process.kql) | update to existing rule | high |
| [Suspicious Web Server Child Process Hacking Activity](pr-6877/rules/windows/process_creation/proc_creation_win_susp_webserver_child_process_hacking.kql) | update to existing rule | high |
| [Suspicious Web Server Child Process Reconnaissance Activity](pr-6877/rules/windows/process_creation/proc_creation_win_susp_webserver_child_process_recon.kql) | update to existing rule | high |
| [Suspicious Web Server Child Process Scripting Utility Enumeration](pr-6877/rules/windows/process_creation/proc_creation_win_susp_webserver_child_process_scripting_enum.kql) | update to existing rule | high |
| [Terminal Service Process Spawn](pr-6877/rules/windows/process_creation/proc_creation_win_svchost_termserv_proc_spawn.kql) | update to existing rule | high |
| [Active Directory Database Snapshot Via ADExplorer](pr-6877/rules/windows/process_creation/proc_creation_win_sysinternals_adexplorer_execution.kql) | update to existing rule | medium |
| [Suspicious Active Directory Database Snapshot Via ADExplorer](pr-6877/rules/windows/process_creation/proc_creation_win_sysinternals_adexplorer_susp_execution.kql) | update to existing rule | high |
| [Procdump Execution](pr-6877/rules/windows/process_creation/proc_creation_win_sysinternals_procdump.kql) | update to existing rule | medium |
| [Potential SysInternals ProcDump Evasion](pr-6877/rules/windows/process_creation/proc_creation_win_sysinternals_procdump_evasion.kql) | update to existing rule | high |
| [Potential LSASS Process Dump Via Procdump](pr-6877/rules/windows/process_creation/proc_creation_win_sysinternals_procdump_lsass.kql) | update to existing rule | high |
| [Psexec Execution](pr-6877/rules/windows/process_creation/proc_creation_win_sysinternals_psexec_execution.kql) | update to existing rule | medium |
| [Sysinternals PsService Execution](pr-6877/rules/windows/process_creation/proc_creation_win_sysinternals_psservice.kql) | update to existing rule | medium |
| [Sysinternals PsSuspend Execution](pr-6877/rules/windows/process_creation/proc_creation_win_sysinternals_pssuspend_execution.kql) | update to existing rule | medium |
| [Potential Binary Impersonating Sysinternals Tools](pr-6877/rules/windows/process_creation/proc_creation_win_sysinternals_tools_masquerading.kql) | update to existing rule | medium |
| [Loaded Module Enumeration Via Tasklist.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_tasklist_module_enumeration.kql) | update to existing rule | medium |
| [Suspicious RDP Redirect Using TSCON](pr-6877/rules/windows/process_creation/proc_creation_win_tscon_rdp_redirect.kql) | update to existing rule | high |
| [Bypass UAC via CMSTP](pr-6877/rules/windows/process_creation/proc_creation_win_uac_bypass_cmstp.kql) | update to existing rule | high |
| [CMSTP UAC Bypass via COM Object Access](pr-6877/rules/windows/process_creation/proc_creation_win_uac_bypass_cmstp_com_object_access.kql) | update to existing rule | high |
| [Suspicious UltraVNC Execution](pr-6877/rules/windows/process_creation/proc_creation_win_ultravnc_susp_execution.kql) | update to existing rule | high |
| [User Shell Folders Registry Modification via CommandLine](pr-6877/rules/windows/process_creation/proc_creation_win_user_shell_folders_registry_modification.kql) | update to existing rule | high |
| [Uncommon Userinit Child Process](pr-6877/rules/windows/process_creation/proc_creation_win_userinit_uncommon_child_processes.kql) | update to existing rule | high |
| [Registry Modification Attempt Via VBScript](pr-6877/rules/windows/process_creation/proc_creation_win_vbscript_registry_modification.kql) | update to existing rule | medium |
| [Suspicious VBoxDrvInst.exe Parameters](pr-6877/rules/windows/process_creation/proc_creation_win_virtualbox_vboxdrvinst_execution.kql) | update to existing rule | medium |
| [Potentially Suspicious Child Process Of VsCode](pr-6877/rules/windows/process_creation/proc_creation_win_vscode_child_processes_anomalies.kql) | update to existing rule | medium |
| [Chopper Webshell Process Pattern](pr-6877/rules/windows/process_creation/proc_creation_win_webshell_chopper.kql) | update to existing rule | high |
| [PPL Tampering Via WerFaultSecure](pr-6877/rules/windows/process_creation/proc_creation_win_werfaultsecure_abuse.kql) | update to existing rule | high |
| [Suspicious Child Process Of Wermgr.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_wermgr_susp_child_process.kql) | update to existing rule | high |
| [Whoami.EXE Execution From Privileged Process](pr-6877/rules/windows/process_creation/proc_creation_win_whoami_execution_from_high_priv_process.kql) | update to existing rule | high |
| [Security Privileges Enumeration Via Whoami.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_whoami_priv_discovery.kql) | update to existing rule | high |
| [Remote PowerShell Session Host Process (WinRM)](pr-6877/rules/windows/process_creation/proc_creation_win_winrm_remote_powershell_session_process.kql) | update to existing rule | medium |
| [Suspicious Processes Spawned by WinRM](pr-6877/rules/windows/process_creation/proc_creation_win_winrm_susp_child_process.kql) | update to existing rule | high |
| [WMI Backdoor Exchange Transport Agent](pr-6877/rules/windows/process_creation/proc_creation_win_wmi_backdoor_exchange_transport_agent.kql) | update to existing rule | critical |
| [Password Set to Never Expire via WMI](pr-6877/rules/windows/process_creation/proc_creation_win_wmi_password_never_expire.kql) | update to existing rule | medium |
| [NewActiveScriptEventConsumer Creation Attempt via Wmic.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_wmic_eventconsumer_creation.kql) | update to existing rule | high |
| [Potential Windows Defender Tampering Via Wmic.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_wmic_namespace_defender.kql) | update to existing rule | high |
| [Potential Process Reconnaissance via Wmic.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_wmic_recon_process.kql) | update to existing rule | medium |
| [Potential Product Class Reconnaissance Via Wmic.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_wmic_recon_product_class.kql) | update to existing rule | medium |
| [System Disk And Volume Reconnaissance Via Wmic.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_wmic_recon_volume.kql) | update to existing rule | medium |
| [Service Startup Type Change Via Wmic.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_wmic_service_startup_change.kql) | update to existing rule | medium |
| [Registry Enumeration via WMI Stdregprov](pr-6877/rules/windows/process_creation/proc_creation_win_wmic_stdregprov_reg_enumeration.kql) | update to existing rule | medium |
| [Registry Manipulation via WMI Stdregprov](pr-6877/rules/windows/process_creation/proc_creation_win_wmic_stdregprov_reg_modification.kql) | update to existing rule | medium |
| [Suspicious WMIC Execution Via Office Process](pr-6877/rules/windows/process_creation/proc_creation_win_wmic_susp_execution_via_office_process.kql) | update to existing rule | high |
| [WSL Child Process Anomaly](pr-6877/rules/windows/process_creation/proc_creation_win_wsl_child_processes_anomalies.kql) | update to existing rule | medium |
| [Suspicious WSL InstallLocation Registry Key Modification Via CommandLine](pr-6877/rules/windows/process_creation/proc_creation_win_wsl_installlocation_modification_via_cmdline.kql) | update to existing rule | high |
| [Proxy Execution Via Wuauclt.EXE](pr-6877/rules/windows/process_creation/proc_creation_win_wuauclt_dll_loading.kql) | update to existing rule | high |
| [Xwizard.EXE Execution From Non-Default Location](pr-6877/rules/windows/process_creation/proc_creation_win_xwizard_execution_non_default_location.kql) | update to existing rule | high |
| [Terminal Server Client Connection History Cleared - Registry](pr-6877/rules/windows/registry/registry_delete/registry_delete_mstsc_history_cleared.kql) | update to existing rule | high |
| [Removal of Potential COM Hijacking Registry Keys](pr-6877/rules/windows/registry/registry_delete/registry_delete_removal_com_hijacking_registry_key.kql) | update to existing rule | medium |
| [CMSTP App Paths Registry Key Modification](pr-6877/rules/windows/registry/registry_event/registry_event_cmstp_execution_by_registry.kql) | update to existing rule | high |
| [Wdigest CredGuard Registry Modification](pr-6877/rules/windows/registry/registry_event/registry_event_disable_wdigest_credential_guard.kql) | update to existing rule | high |
| [Windows Credential Editor Registry](pr-6877/rules/windows/registry/registry_event/registry_event_hack_wce_reg.kql) | update to existing rule | critical |
| [Registry Entries For Azorult Malware](pr-6877/rules/windows/registry/registry_event/registry_event_mal_azorult.kql) | update to existing rule | critical |
| [Potential Qakbot Registry Activity](pr-6877/rules/windows/registry/registry_event/registry_event_malware_qakbot_registry.kql) | update to existing rule | high |
| [Narrator's Feedback-Hub Persistence](pr-6877/rules/windows/registry/registry_event/registry_event_narrator_feedback_persistance.kql) | update to existing rule | high |
| [NetNTLM Downgrade Attack - Registry](pr-6877/rules/windows/registry/registry_event/registry_event_net_ntlm_downgrade.kql) | update to existing rule | high |
| [New PortProxy Registry Entry Added](pr-6877/rules/windows/registry/registry_event/registry_event_portproxy_registry_key.kql) | update to existing rule | medium |
| [RedMimicry Winnti Playbook Registry Manipulation](pr-6877/rules/windows/registry/registry_event/registry_event_redmimicry_winnti_reg.kql) | update to existing rule | high |
| [WINEKEY Registry Modification](pr-6877/rules/windows/registry/registry_event/registry_event_runkey_winekey.kql) | update to existing rule | high |
| [Run Once Task Configuration in Registry](pr-6877/rules/windows/registry/registry_event/registry_event_runonce_persistence.kql) | update to existing rule | medium |
| [Shell Open Registry Keys Manipulation](pr-6877/rules/windows/registry/registry_event/registry_event_shell_open_keys_manipulation.kql) | update to existing rule | high |
| [Security Support Provider (SSP) Added to LSA Configuration](pr-6877/rules/windows/registry/registry_event/registry_event_ssp_added_lsa_config.kql) | update to existing rule | high |
| [Sticky Key Like Backdoor Usage - Registry](pr-6877/rules/windows/registry/registry_event/registry_event_stickykey_like_backdoor.kql) | update to existing rule | critical |
| [Atbroker Registry Change](pr-6877/rules/windows/registry/registry_event/registry_event_susp_atbroker_change.kql) | update to existing rule | medium |
| [Suspicious Run Key from Download](pr-6877/rules/windows/registry/registry_event/registry_event_susp_download_run_key.kql) | update to existing rule | high |
| [DLL Load via LSASS](pr-6877/rules/windows/registry/registry_event/registry_event_susp_lsass_dll_load.kql) | update to existing rule | high |
| [Suspicious Camera and Microphone Access](pr-6877/rules/windows/registry/registry_event/registry_event_susp_mic_cam_access.kql) | update to existing rule | high |
| [Registry Tampering by Potentially Suspicious Processes](pr-6877/rules/windows/registry/registry_event/registry_event_susp_process_registry_modification.kql) | update to existing rule | medium |
| [Add Port Monitor Persistence in Registry](pr-6877/rules/windows/registry/registry_set/registry_set_add_port_monitor.kql) | update to existing rule | medium |
| [Allow RDP Remote Assistance Feature](pr-6877/rules/windows/registry/registry_set/registry_set_allow_rdp_remote_assistance_feature.kql) | update to existing rule | medium |
| [Classes Autorun Keys Modification](pr-6877/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_classes.kql) | update to existing rule | medium |
| [Common Autorun Keys Modification](pr-6877/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_common.kql) | update to existing rule | medium |
| [CurrentControlSet Autorun Keys Modification](pr-6877/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_currentcontrolset.kql) | update to existing rule | medium |
| [CurrentVersion Autorun Keys Modification](pr-6877/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_currentversion.kql) | update to existing rule | medium |
| [CurrentVersion NT Autorun Keys Modification](pr-6877/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_currentversion_nt.kql) | update to existing rule | medium |
| [Internet Explorer Autorun Keys Modification](pr-6877/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_internet_explorer.kql) | update to existing rule | medium |
| [Office Autorun Keys Modification](pr-6877/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_office.kql) | update to existing rule | medium |
| [Session Manager Autorun Keys Modification](pr-6877/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_session_manager.kql) | update to existing rule | medium |
| [System Scripts Autorun Keys Modification](pr-6877/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_system_scripts.kql) | update to existing rule | medium |
| [WinSock2 Autorun Keys Modification](pr-6877/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_winsock2.kql) | update to existing rule | medium |
| [Wow6432Node CurrentVersion Autorun Keys Modification](pr-6877/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_wow6432node.kql) | update to existing rule | medium |
| [Wow6432Node Classes Autorun Keys Modification](pr-6877/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_wow6432node_classes.kql) | update to existing rule | medium |
| [Wow6432Node Windows NT CurrentVersion Autorun Keys Modification](pr-6877/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_wow6432node_currentversion.kql) | update to existing rule | medium |
| [New BgInfo.EXE Custom DB Path Registry Configuration](pr-6877/rules/windows/registry/registry_set/registry_set_bginfo_custom_db.kql) | update to existing rule | medium |
| [New BgInfo.EXE Custom VBScript Registry Configuration](pr-6877/rules/windows/registry/registry_set/registry_set_bginfo_custom_vbscript.kql) | update to existing rule | medium |
| [New BgInfo.EXE Custom WMI Query Registry Configuration](pr-6877/rules/windows/registry/registry_set/registry_set_bginfo_custom_wmi_query.kql) | update to existing rule | medium |
| [Bypass UAC Using Event Viewer](pr-6877/rules/windows/registry/registry_set/registry_set_bypass_uac_using_eventviewer.kql) | update to existing rule | high |
| [Default RDP Port Changed to Non Standard Port](pr-6877/rules/windows/registry/registry_set/registry_set_change_rdp_port.kql) | update to existing rule | high |
| [ClickOnce Trust Prompt Tampering](pr-6877/rules/windows/registry/registry_set/registry_set_clickonce_trust_prompt.kql) | update to existing rule | medium |
| [Potential CobaltStrike Service Installations - Registry](pr-6877/rules/windows/registry/registry_set/registry_set_cobaltstrike_service_installs.kql) | update to existing rule | high |
| [CrashControl CrashDump Disabled](pr-6877/rules/windows/registry/registry_set/registry_set_crashdump_disabled.kql) | update to existing rule | medium |
| [Security Event Logging Disabled via MiniNt Registry Key - Registry Set](pr-6877/rules/windows/registry/registry_set/registry_set_create_minint_key.kql) | update to existing rule | high |
| [Service Binary in Suspicious Folder](pr-6877/rules/windows/registry/registry_set/registry_set_creation_service_susp_folder.kql) | update to existing rule | high |
| [Potential Registry Persistence Attempt Via DbgManagedDebugger](pr-6877/rules/windows/registry/registry_set/registry_set_dbgmanageddebugger_persistence.kql) | update to existing rule | medium |
| [Potentially Suspicious Desktop Background Change Via Registry](pr-6877/rules/windows/registry/registry_set/registry_set_desktop_background_change.kql) | update to existing rule | medium |
| [DHCP Callout DLL Installation](pr-6877/rules/windows/registry/registry_set/registry_set_dhcp_calloutdll.kql) | update to existing rule | high |
| [Disable Internal Tools or Feature in Registry](pr-6877/rules/windows/registry/registry_set/registry_set_disable_function_user.kql) | update to existing rule | medium |
| [Disable Windows Security Center Notifications](pr-6877/rules/windows/registry/registry_set/registry_set_disable_security_center_notifications.kql) | update to existing rule | medium |
| [Windows Event Log Access Tampering Via Registry](pr-6877/rules/windows/registry/registry_set/registry_set_disable_windows_event_log_access.kql) | update to existing rule | high |
| [Add DisallowRun Execution to Registry](pr-6877/rules/windows/registry/registry_set/registry_set_disallowrun_execution.kql) | update to existing rule | medium |
| [DNS-over-HTTPS Enabled by Registry](pr-6877/rules/windows/registry/registry_set/registry_set_dns_over_https_enabled.kql) | update to existing rule | medium |
| [New DNS ServerLevelPluginDll Installed](pr-6877/rules/windows/registry/registry_set/registry_set_dns_server_level_plugin_dll.kql) | update to existing rule | high |
| [ETW Logging Disabled In .NET Processes - Sysmon Registry](pr-6877/rules/windows/registry/registry_set/registry_set_dot_net_etw_tamper.kql) | update to existing rule | high |
| [Directory Service Restore Mode(DSRM) Registry Value Tampering](pr-6877/rules/windows/registry/registry_set/registry_set_dsrm_tampering.kql) | update to existing rule | high |
| [Enabling COR Profiler Environment Variables](pr-6877/rules/windows/registry/registry_set/registry_set_enabling_cor_profiler_env_variables.kql) | update to existing rule | medium |
| [Change User Account Associated with the FAX Service](pr-6877/rules/windows/registry/registry_set/registry_set_fax_change_service_user.kql) | update to existing rule | high |
| [Change the Fax Dll](pr-6877/rules/windows/registry/registry_set/registry_set_fax_dll_persistance.kql) | update to existing rule | high |
| [Registry Hide Function from User](pr-6877/rules/windows/registry/registry_set/registry_set_hide_function_user.kql) | update to existing rule | medium |
| [RestrictedAdminMode Registry Value Tampering](pr-6877/rules/windows/registry/registry_set/registry_set_lsa_disablerestrictedadmin.kql) | update to existing rule | high |
| [NET NGenAssemblyUsageLog Registry Key Tamper](pr-6877/rules/windows/registry/registry_set/registry_set_net_cli_ngenassemblyusagelog.kql) | update to existing rule | high |
| [New Netsh Helper DLL Registered From A Suspicious Location](pr-6877/rules/windows/registry/registry_set/registry_set_netsh_help_dll_persistence_susp_location.kql) | update to existing rule | high |
| [Potential Persistence Via Netsh Helper DLL - Registry](pr-6877/rules/windows/registry/registry_set/registry_set_netsh_helper_dll_potential_persistence.kql) | update to existing rule | medium |
| [Trust Access Disable For VBApplications](pr-6877/rules/windows/registry/registry_set/registry_set_office_access_vbom_tamper.kql) | update to existing rule | high |
| [Potential Persistence Via Outlook LoadMacroProviderOnBoot Setting](pr-6877/rules/windows/registry/registry_set/registry_set_office_outlook_enable_load_macro_provider_on_boot.kql) | update to existing rule | high |
| [Outlook Macro Execution Without Warning Setting Enabled](pr-6877/rules/windows/registry/registry_set/registry_set_office_outlook_enable_macro_execution.kql) | update to existing rule | high |
| [Outlook EnableUnsafeClientMailRules Setting Enabled - Registry](pr-6877/rules/windows/registry/registry_set/registry_set_office_outlook_enable_unsafe_client_mail_rules.kql) | update to existing rule | high |
| [Macro Enabled In A Potentially Suspicious Document](pr-6877/rules/windows/registry/registry_set/registry_set_office_trust_record_susp_location.kql) | update to existing rule | high |
| [Uncommon Microsoft Office Trusted Location Added](pr-6877/rules/windows/registry/registry_set/registry_set_office_trusted_location_uncommon.kql) | update to existing rule | high |
| [Office Macros Warning Disabled](pr-6877/rules/windows/registry/registry_set/registry_set_office_vba_warnings_tamper.kql) | update to existing rule | high |
| [Potential Persistence Via AppCompat RegisterAppRestart Layer](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_app_cpmpat_layer_registerapprestart.kql) | update to existing rule | medium |
| [Potential Persistence Via App Paths Default Property](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_app_paths.kql) | update to existing rule | high |
| [Potential Persistence Using DebugPath](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_appx_debugger.kql) | update to existing rule | medium |
| [COM Object Hijacking Via Modification Of Default System CLSID Default Value](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_com_hijacking_builtin.kql) | update to existing rule | high |
| [Potential COM Object Hijacking Via TreatAs Subkey - Registry](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_com_key_linking.kql) | update to existing rule | medium |
| [Potential PSFactoryBuffer COM Hijacking](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_comhijack_psfactorybuffer.kql) | update to existing rule | high |
| [Potential Persistence Via Custom Protocol Handler](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_custom_protocol_handler.kql) | update to existing rule | medium |
| [Potential Persistence Via Event Viewer Events.asp](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_event_viewer_events_asp.kql) | update to existing rule | medium |
| [Potential Persistence Via GlobalFlags](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_globalflags.kql) | update to existing rule | high |
| [Potential Persistence Via Logon Scripts - Registry](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_logon_scripts_userinitmprlogonscript.kql) | update to existing rule | medium |
| [Potential Persistence Via Visual Studio Tools for Office](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_office_vsto.kql) | update to existing rule | medium |
| [Potential Persistence Via Outlook Home Page](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_outlook_homepage.kql) | update to existing rule | high |
| [Potential Persistence Via Outlook Today Page](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_outlook_todaypage.kql) | update to existing rule | high |
| [Potential Persistence Via Scrobj.dll COM Hijacking](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_scrobj_dll.kql) | update to existing rule | medium |
| [Potential Persistence Via Shim Database Modification](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_shim_database.kql) | update to existing rule | medium |
| [Suspicious Shim Database Patching Activity](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_shim_database_susp_application.kql) | update to existing rule | high |
| [Potential Persistence Via Shim Database In Uncommon Location](pr-6877/rules/windows/registry/registry_set/registry_set_persistence_shim_database_uncommon_location.kql) | update to existing rule | high |
| [Registry Modification for OCI DLL Redirection](pr-6877/rules/windows/registry/registry_set/registry_set_potential_oci_dll_redirection.kql) | update to existing rule | high |
| [Suspicious PowerShell In Registry Run Keys](pr-6877/rules/windows/registry/registry_set/registry_set_powershell_in_run_keys.kql) | update to existing rule | medium |
| [PowerShell Logging Disabled Via Registry Key Tampering](pr-6877/rules/windows/registry/registry_set/registry_set_powershell_logging_disabled.kql) | update to existing rule | high |
| [Persistence Via New SIP Provider](pr-6877/rules/windows/registry/registry_set/registry_set_sip_persistence.kql) | update to existing rule | medium |
| [Activate Suppression of Windows Security Center Notifications](pr-6877/rules/windows/registry/registry_set/registry_set_suppress_defender_notifications.kql) | update to existing rule | medium |
| [Suspicious Printer Driver Empty Manufacturer](pr-6877/rules/windows/registry/registry_set/registry_set_susp_printer_driver.kql) | update to existing rule | high |
| [Registry Persistence via Explorer Run Key](pr-6877/rules/windows/registry/registry_set/registry_set_susp_reg_persist_explorer_run.kql) | update to existing rule | high |
| [New RUN Key Pointing to Suspicious Folder](pr-6877/rules/windows/registry/registry_set/registry_set_susp_run_key_img_folder.kql) | update to existing rule | high |
| [Suspicious Space Characters in RunMRU Registry Path - ClickFix](pr-6877/rules/windows/registry/registry_set/registry_set_susp_runmru_space_character.kql) | update to existing rule | high |
| [Suspicious Shell Open Command Registry Modification](pr-6877/rules/windows/registry/registry_set/registry_set_susp_shell_open_keys_modification_patterns.kql) | update to existing rule | medium |
| [Suspicious Space Characters in TypedPaths Registry Path - FileFix](pr-6877/rules/windows/registry/registry_set/registry_set_susp_typedpaths_space_characters.kql) | update to existing rule | high |
| [WFP Filter Added via Registry](pr-6877/rules/windows/registry/registry_set/registry_set_susp_wfp_filter_added.kql) | update to existing rule | medium |
| [Enable LM Hash Storage](pr-6877/rules/windows/registry/registry_set/registry_set_system_lsa_nolmhash.kql) | update to existing rule | high |
| [Scheduled TaskCache Change by Uncommon Program](pr-6877/rules/windows/registry/registry_set/registry_set_taskcache_entry.kql) | update to existing rule | high |
| [Potential Registry Persistence Attempt Via Windows Telemetry](pr-6877/rules/windows/registry/registry_set/registry_set_telemetry_persistence.kql) | update to existing rule | high |
| [RDP Sensitive Settings Changed to Zero](pr-6877/rules/windows/registry/registry_set/registry_set_terminal_server_suspicious.kql) | update to existing rule | medium |
| [RDP Sensitive Settings Changed](pr-6877/rules/windows/registry/registry_set/registry_set_terminal_server_tampering.kql) | update to existing rule | high |
| [COM Hijacking via TreatAs](pr-6877/rules/windows/registry/registry_set/registry_set_treatas_persistence.kql) | update to existing rule | medium |
| [VBScript Payload Stored in Registry](pr-6877/rules/windows/registry/registry_set/registry_set_vbs_payload_stored.kql) | update to existing rule | high |
| [Wdigest Enable UseLogonCredential](pr-6877/rules/windows/registry/registry_set/registry_set_wdigest_enable_uselogoncredential.kql) | update to existing rule | high |
| [Winlogon AllowMultipleTSSessions Enable](pr-6877/rules/windows/registry/registry_set/registry_set_winlogon_allow_multiple_tssessions.kql) | update to existing rule | medium |
| [Winlogon Notify Key Logon Persistence](pr-6877/rules/windows/registry/registry_set/registry_set_winlogon_notify_key.kql) | update to existing rule | high |
| [Potential WSL InstallLocation Registry Key Modification](pr-6877/rules/windows/registry/registry_set/registry_set_wsl_installlocation_registry_key_modification.kql) | update to existing rule | medium |

## [#6875](https://github.com/SigmaHQ/sigma/pull/6875) feat: add rules for Movable Type Data API code injection CVE-2026-139968

| Rule | Change | Level |
|---|---|---|
| [Suspicious Child Process Of Perl Running As Web Server User](pr-6875/rules/linux/process_creation/proc_creation_lnx_susp_perl_web_user_child_process.kql) | new rule | medium |

## [#6873](https://github.com/SigmaHQ/sigma/pull/6873) New rule: SELinux Context Change or Relabel Applied to a File in a Temporary Directory

| Rule | Change | Level |
|---|---|---|
| [SELinux Context Change or Relabel Applied to a File in a Temporary Directory](pr-6873/rules/linux/process_creation/proc_creation_lnx_selinux_context_change_on_temp_path.kql) | new rule | medium |

## [#6866](https://github.com/SigmaHQ/sigma/pull/6866) new: NemesIIS (CVE-2026-142748) rules from lab reproduction with regression tests

| Rule | Change | Level |
|---|---|---|
| [Windows Script Host Runtime Loaded by IIS Worker Process](pr-6866/rules/windows/image_load/image_load_win_iis_worker_wshom.kql) | new rule | medium |

## [#6865](https://github.com/SigmaHQ/sigma/pull/6865) new: Shell Authenticity Check By SSH Honeypot Filter Script

| Rule | Change | Level |
|---|---|---|
| [Hidden File Made Executable](pr-6865/rules/linux/process_creation/proc_creation_lnx_susp_hidden_file_made_executable.kql) | new rule | medium |
| [Password Piped From Echo Into Sudo Reading Its Password From Stdin](pr-6865/rules/linux/process_creation/proc_creation_lnx_susp_password_piped_to_sudo.kql) | new rule | high |
| [Shell Authenticity Check By SSH Honeypot Filter Script](pr-6865/rules/linux/process_creation/proc_creation_lnx_susp_ssh_honeypot_filter_script.kql) | new rule | high |

## [#6864](https://github.com/SigmaHQ/sigma/pull/6864) fix: Add Debugger Entry To AeDebug For Persistence - match the debugger command line

| Rule | Change | Level |
|---|---|---|
| [Add Debugger Entry To AeDebug For Persistence](pr-6864/rules/windows/registry/registry_set/registry_set_aedebug_persistence.kql) | update to existing rule | medium |

## [#6863](https://github.com/SigmaHQ/sigma/pull/6863) new: Ollama Configured To Listen On All Network Interfaces

| Rule | Change | Level |
|---|---|---|
| [Ollama Configured To Listen On All Network Interfaces Via Launchctl](pr-6863/rules/macos/process_creation/proc_creation_macos_launchctl_ollama_host_all_interfaces.kql) | new rule | medium |
| [Ollama Configured To Listen On All Network Interfaces](pr-6863/rules/windows/registry/registry_set/registry_set_ollama_host_all_interfaces.kql) | new rule | medium |

## [#6862](https://github.com/SigmaHQ/sigma/pull/6862) fix: 14 rules - match the doubled percent sign that Sysmon writes

| Rule | Change | Level |
|---|---|---|
| [Potential Devil Bait Malware Reconnaissance](pr-6862/rules-emerging-threats/2021/Malware/Devil-Bait/proc_creation_win_malware_devil_bait_output_redirect.kql) | update to existing rule | high |
| [Potential Goofy Guineapig Backdoor Activity](pr-6862/rules-emerging-threats/2021/Malware/Goofy-Guineapig/proc_creation_win_malware_goofy_guineapig_broken_cmd.kql) | update to existing rule | high |
| [NtdllPipe Like Activity Execution](pr-6862/rules/windows/process_creation/proc_creation_win_cmd_ntdllpipe_redirect.kql) | update to existing rule | high |
| [Potentially Suspicious CMD Shell Output Redirect](pr-6862/rules/windows/process_creation/proc_creation_win_cmd_redirection_susp_folder.kql) | update to existing rule | medium |
| [Bypass UAC Using SilentCleanup Task](pr-6862/rules/windows/registry/registry_set/registry_set_bypass_uac_using_silentcleanup_task.kql) | update to existing rule | high |
| [Potential Registry Persistence Attempt Via DbgManagedDebugger](pr-6862/rules/windows/registry/registry_set/registry_set_dbgmanageddebugger_persistence.kql) | update to existing rule | medium |
| [Change the Fax Dll](pr-6862/rules/windows/registry/registry_set/registry_set_fax_dll_persistance.kql) | update to existing rule | high |
| [Registry Modification for OCI DLL Redirection](pr-6862/rules/windows/registry/registry_set/registry_set_potential_oci_dll_redirection.kql) | update to existing rule | high |
| [Modify User Shell Folders Startup Value](pr-6862/rules/windows/registry/registry_set/registry_set_susp_user_shell_folders.kql) | update to existing rule | high |
| [New TimeProviders Registered With Uncommon DLL Name](pr-6862/rules/windows/registry/registry_set/registry_set_timeproviders_dllname.kql) | update to existing rule | high |
| [Execution DLL of Choice Using WAB.EXE](pr-6862/rules/windows/registry/registry_set/registry_set_wab_dllpath_reg_change.kql) | update to existing rule | high |
| [Potential WSL InstallLocation Registry Key Modification](pr-6862/rules/windows/registry/registry_set/registry_set_wsl_installlocation_registry_key_modification.kql) | update to existing rule | medium |

## [#6859](https://github.com/SigmaHQ/sigma/pull/6859) Add Linux process_creation rules for kernel hardening, process hiding, kernel modules, SSH tunnels, sudoers, account files, capabilities, lo

| Rule | Change | Level |
|---|---|---|
| [Direct Write To Passwd Shadow Or Group File Via Command Line](pr-6859/rules/linux/process_creation/proc_creation_lnx_account_file_direct_write.kql) | new rule | medium |
| [Linux Audit Daemon Or Kernel Auditing Disabled](pr-6859/rules/linux/process_creation/proc_creation_lnx_auditd_disabled.kql) | new rule | high |
| [Shell History File Emptied Or Linked To Dev Null](pr-6859/rules/linux/process_creation/proc_creation_lnx_history_file_truncated.kql) | new rule | high |
| [Suspicious Kernel Module Load Via Insmod Or From Temporary Path](pr-6859/rules/linux/process_creation/proc_creation_lnx_kernel_module_load_insmod_tmp.kql) | new rule | medium |
| [Linker Preload File Written Via Command Line](pr-6859/rules/linux/process_creation/proc_creation_lnx_ld_so_preload_write.kql) | new rule | high |
| [Potential Process Hiding Via Mount Over Proc PID Directory](pr-6859/rules/linux/process_creation/proc_creation_lnx_mount_over_proc_pid_hiding.kql) | new rule | high |
| [Linux Authentication Or Audit Log Truncated](pr-6859/rules/linux/process_creation/proc_creation_lnx_security_log_truncation.kql) | new rule | high |
| [Dangerous Linux Capability Set On A Binary Via Setcap](pr-6859/rules/linux/process_creation/proc_creation_lnx_setcap_dangerous_capability.kql) | new rule | medium |
| [SSH Remote Or Dynamic Port Forwarding Via Command Line](pr-6859/rules/linux/process_creation/proc_creation_lnx_ssh_remote_dynamic_port_forwarding.kql) | new rule | medium |
| [Sudoers File Modified Via Command Line](pr-6859/rules/linux/process_creation/proc_creation_lnx_sudoers_modification.kql) | new rule | medium |
| [Kernel Hardening Setting Disabled Via Sysctl Or Procfs](pr-6859/rules/linux/process_creation/proc_creation_lnx_sysctl_kernel_hardening_disabled.kql) | new rule | high |

## [#6856](https://github.com/SigmaHQ/sigma/pull/6856) update: New Connection Initiated To Potential Dead Drop Resolver Domain - add telegra.ph

| Rule | Change | Level |
|---|---|---|
| [New Connection Initiated To Potential Dead Drop Resolver Domain](pr-6856/rules/windows/network_connection/net_connection_win_domain_dead_drop_resolvers.kql) | update to existing rule | high |

## [#6855](https://github.com/SigmaHQ/sigma/pull/6855) new: HackTool - Ligolo-ng Tunneling Tool Execution - Linux

| Rule | Change | Level |
|---|---|---|
| [HackTool - Ligolo-ng Tunneling Tool Execution - Linux](pr-6855/rules/linux/process_creation/proc_creation_lnx_hktl_ligolo_ng.kql) | new rule | high |

## [#6854](https://github.com/SigmaHQ/sigma/pull/6854) New rule: Linux VMware ESXi Version Check Through a Shell (Akira-Style Host Discovery)

| Rule | Change | Level |
|---|---|---|
| [Linux VMware ESXi Version Check Through a Shell (Akira-Style Host Discovery)](pr-6854/rules/linux/process_creation/proc_creation_lnx_shell_vmware_esxi_version_check.kql) | new rule | medium |

## [#6853](https://github.com/SigmaHQ/sigma/pull/6853) fix: Vim and GCC shell rules - match the image on Debian and Ubuntu

| Rule | Change | Level |
|---|---|---|
| [Shell Execution GCC  - Linux](pr-6853/rules/linux/process_creation/proc_creation_lnx_gcc_shell_execution.kql) | update to existing rule | high |
| [Vim GTFOBin Abuse - Linux](pr-6853/rules/linux/process_creation/proc_creation_lnx_vim_shell_execution.kql) | update to existing rule | high |

## [#6851](https://github.com/SigmaHQ/sigma/pull/6851) fix: wrong cve references in seven rules

| Rule | Change | Level |
|---|---|---|
| [CVE-2023-38831 Exploitation Attempt - Suspicious Double Extension File](pr-6851/rules-emerging-threats/2023/Exploits/CVE-2023-38831/file_event_win_exploit_cve_2023_38831_winrar_susp_double_ext.kql) | new rule | high |
| [CVE-2023-38831 Exploitation Attempt - Suspicious WinRAR Child Process](pr-6851/rules-emerging-threats/2023/Exploits/CVE-2023-38831/proc_creation_win_exploit_cve_2023_38831_winrar_child_proc.kql) | update to existing rule | high |

## [#6850](https://github.com/SigmaHQ/sigma/pull/6850) fix: map ParentImage in Windows process creation regression tests

| Rule | Change | Level |
|---|---|---|
| [Suspicious Processes Spawned by WinRM](pr-6850/rules/windows/process_creation/proc_creation_win_winrm_susp_child_process.kql) | update to existing rule | high |

## [#6849](https://github.com/SigmaHQ/sigma/pull/6849) Add rules for Atomic Red Team tests and Splunk Attack Data datasets without detection coverage

| Rule | Change | Level |
|---|---|---|
| [Remcos Control Panel Or Agent Execution](pr-6849/rules-emerging-threats/2017/Malware/Remcos/proc_creation_win_malware_remcos_control_panel.kql) | new rule | high |
| [Turla Mosquito Backdoor OneDriveUpdate Registry Key](pr-6849/rules-emerging-threats/2018/TA/Turla/registry_set_apt_turla_mosquito_onedriveupdate_key.kql) | new rule | high |
| [Potential PwnKit Exploitation - Pkexec Started Without Arguments](pr-6849/rules-emerging-threats/2021/Exploits/CVE-2021-4034/proc_creation_lnx_exploit_cve_2021_4034_pkexec_empty_cmdline.kql) | new rule | high |
| [Potential GoldFinder Log File Creation](pr-6849/rules-emerging-threats/2021/Malware/GoldFinder/file_event_win_malware_goldfinder_log_file.kql) | new rule | medium |
| [Potential Nimbuspwn Exploitation Via Directory Traversal](pr-6849/rules-emerging-threats/2022/Exploits/CVE-2022-29799/proc_creation_lnx_exploit_cve_2022_29799_nimbuspwn.kql) | new rule | high |
| [BPFDoor Runtime File Creation](pr-6849/rules-emerging-threats/2022/Malware/BPFDoor/file_event_lnx_malware_bpfdoor_files.kql) | new rule | critical |
| [Medusa Rootkit File Creation](pr-6849/rules-emerging-threats/2022/Malware/Medusa-Rootkit/file_event_lnx_malware_medusa_rootkit_files.kql) | new rule | critical |
| [SNAKE Malware Queue File Creation](pr-6849/rules-emerging-threats/2023/Malware/SNAKE/file_event_win_malware_snake_queue_file.kql) | new rule | high |
| [Potential Encrypted Registry Blob Related To SNAKE Malware](pr-6849/rules-emerging-threats/2023/Malware/SNAKE/registry_set_malware_snake_encrypted_key.kql) | update to existing rule | medium |
| [Potential Sapphire Stealer Staging Directory](pr-6849/rules-emerging-threats/2023/Malware/SapphireStealer/file_event_win_malware_sapphire_stealer_staging.kql) | new rule | medium |
| [Potential Exploitation of CVE-2024-8260 - OPA Bundle Loaded From UNC Path](pr-6849/rules-emerging-threats/2024/Exploits/CVE-2024-8260/proc_creation_win_exploit_cve_2024_8260_opa_unc_path.kql) | new rule | medium |
| [Potential SnappyBee Malware Registry Key](pr-6849/rules-emerging-threats/2024/Malware/SnappyBee/registry_set_malware_snappybee_test_key.kql) | new rule | medium |
| [Potential ValleyRAT Configuration In Registry](pr-6849/rules-emerging-threats/2024/Malware/ValleyRAT/registry_set_malware_valleyrat_c2_config.kql) | new rule | high |
| [Shai-Hulud NPM Worm Workflow And Exfiltration Files](pr-6849/rules-emerging-threats/2025/Malware/Shai-Hulud/file_event_win_mal_shai_hulud_workflow.kql) | new rule | high |
| [Telnetd Authentication Bypass Exploitation Attempt - CVE-2026-24061](pr-6849/rules-emerging-threats/2026/Exploits/CVE-2026-24061/proc_creation_lnx_exploit_cve_2026_24061_telnetd_auth_bypass.kql) | new rule | critical |
| [ShieldCrash Exploit Artifact Directory](pr-6849/rules-emerging-threats/2026/Exploits/ShieldCrash/file_event_win_exploit_shieldcrash_artifact.kql) | new rule | high |
| [Python Path Configuration File Creation - Windows](pr-6849/rules-threat-hunting/windows/file/file_event/file_event_win_python_path_configuration_files.kql) | update to existing rule | medium |
| [File or Folder Permissions Modifications](pr-6849/rules-threat-hunting/windows/process_creation/proc_creation_win_susp_file_permission_modifications.kql) | update to existing rule | medium |
| [EFI Bootloader File Deleted](pr-6849/rules/linux/file_delete/file_delete_lnx_efi_bootloader.kql) | new rule | high |
| [MOTD Script Created](pr-6849/rules/linux/file_event/file_event_lnx_motd_script_created.kql) | new rule | medium |
| [Shared Object With Python Standard Library Package Name Created](pr-6849/rules/linux/file_event/file_event_lnx_python_stdlib_shadow_shared_object.kql) | new rule | high |
| [SSH Authorized Keys File Written](pr-6849/rules/linux/file_event/file_event_lnx_ssh_authorized_keys_modified.kql) | new rule | medium |
| [Alternate System Configuration File Staged In Temporary Directory](pr-6849/rules/linux/file_event/file_event_lnx_staged_system_config_in_tmp.kql) | new rule | high |
| [System Binary Written By Shell Process](pr-6849/rules/linux/file_event/file_event_lnx_system_binary_written_by_shell.kql) | new rule | medium |
| [Systemd Generator Created](pr-6849/rules/linux/file_event/file_event_lnx_systemd_generator_created.kql) | new rule | medium |
| [Udev Rule Created](pr-6849/rules/linux/file_event/file_event_lnx_udev_rule_created.kql) | new rule | medium |
| [XDG Autostart Entry Created](pr-6849/rules/linux/file_event/file_event_lnx_xdg_autostart_created.kql) | new rule | medium |
| [Outbound Network Connection By Netcat](pr-6849/rules/linux/network_connection/net_connection_lnx_netcat_outbound.kql) | new rule | medium |
| [Network Connection By Ngrok Binary - Linux](pr-6849/rules/linux/network_connection/net_connection_lnx_ngrok_binary.kql) | new rule | medium |
| [AppArmor Profile Switch Via Aa-exec](pr-6849/rules/linux/process_creation/proc_creation_lnx_aa_exec_profile_switch.kql) | new rule | medium |
| [Auditd Disabled Via Auditctl](pr-6849/rules/linux/process_creation/proc_creation_lnx_auditctl_disable_auditing.kql) | new rule | high |
| [Shell Redirection To Network Pseudo Device](pr-6849/rules/linux/process_creation/proc_creation_lnx_bash_dev_tcp_reverse_shell.kql) | new rule | medium |
| [DNS Query With Base64 Encoded Subdomain Via CLI Tool](pr-6849/rules/linux/process_creation/proc_creation_lnx_dns_exfil_base64_subdomain.kql) | new rule | medium |
| [Docker Image Built From Dockerfile In Temporary Directory](pr-6849/rules/linux/process_creation/proc_creation_lnx_docker_build_tmp_dockerfile.kql) | new rule | medium |
| [Privileged Container Started With Host Namespace](pr-6849/rules/linux/process_creation/proc_creation_lnx_docker_run_privileged_host_namespace.kql) | new rule | medium |
| [Shared Object Built With Custom Init Function](pr-6849/rules/linux/process_creation/proc_creation_lnx_gcc_shared_object_init.kql) | new rule | medium |
| [Shell Execution GCC  - Linux](pr-6849/rules/linux/process_creation/proc_creation_lnx_gcc_shell_execution.kql) | update to existing rule | high |
| [Google Drive CLI Client Execution](pr-6849/rules/linux/process_creation/proc_creation_lnx_gdrive_cli.kql) | new rule | medium |
| [Shell Spawned By Ghostscript](pr-6849/rules/linux/process_creation/proc_creation_lnx_ghostscript_shell_child.kql) | new rule | high |
| [Shell History Disabled Via Environment Variables Or Shell Options](pr-6849/rules/linux/process_creation/proc_creation_lnx_history_disabled_via_env.kql) | new rule | medium |
| [Shell History File Cleared Or Redirected To Null](pr-6849/rules/linux/process_creation/proc_creation_lnx_history_file_cleared.kql) | new rule | medium |
| [Log Or Mail Spool File Emptied Via Command Line](pr-6849/rules/linux/process_creation/proc_creation_lnx_log_overwrite_via_redirection.kql) | new rule | medium |
| [Audit Or Syslog Configuration Modified Via Redirection](pr-6849/rules/linux/process_creation/proc_creation_lnx_logging_config_append.kql) | new rule | medium |
| [Potential Exploit Cleanup Via N_gsm Kernel Module Removal](pr-6849/rules/linux/process_creation/proc_creation_lnx_n_gsm_module_exploit_cleanup.kql) | new rule | medium |
| [PAM Authentication Bypass Rule Added Via Command Line](pr-6849/rules/linux/process_creation/proc_creation_lnx_pam_auth_bypass_rule.kql) | new rule | high |
| [PAM Configuration Modified Via Command Line](pr-6849/rules/linux/process_creation/proc_creation_lnx_pam_config_modification.kql) | new rule | medium |
| [Ping Sweep Via Shell Loop](pr-6849/rules/linux/process_creation/proc_creation_lnx_ping_sweep.kql) | new rule | medium |
| [Interactive Shell Started By Postgres User](pr-6849/rules/linux/process_creation/proc_creation_lnx_postgres_interactive_shell.kql) | new rule | medium |
| [Shell Command Logging Via PROMPT_COMMAND](pr-6849/rules/linux/process_creation/proc_creation_lnx_prompt_command_history_logging.kql) | new rule | medium |
| [PUA - Ngrok Execution - Linux](pr-6849/rules/linux/process_creation/proc_creation_lnx_pua_ngrok.kql) | new rule | medium |
| [Shell Spawned By Redis Server](pr-6849/rules/linux/process_creation/proc_creation_lnx_redis_shell_child.kql) | new rule | high |
| [Root Shell Spawned By Binary In User Writable Directory](pr-6849/rules/linux/process_creation/proc_creation_lnx_root_shell_from_user_writable_parent.kql) | new rule | medium |
| [Shell Startup File Modified Via Redirection](pr-6849/rules/linux/process_creation/proc_creation_lnx_shell_profile_append.kql) | new rule | medium |
| [SSH Authorized Keys File Written Via Shell Redirection](pr-6849/rules/linux/process_creation/proc_creation_lnx_ssh_authorized_keys_write.kql) | new rule | medium |
| [Non-Interactive SSH Session With Disabled Host Key Check And Script Download](pr-6849/rules/linux/process_creation/proc_creation_lnx_ssh_batch_remote_script.kql) | new rule | medium |
| [Sudo Credential Caching Weakened Via tty_tickets](pr-6849/rules/linux/process_creation/proc_creation_lnx_sudoers_tty_tickets_disabled.kql) | new rule | high |
| [Potential Shell Escape Via GTFOBins Binaries - Linux](pr-6849/rules/linux/process_creation/proc_creation_lnx_susp_gtfobins_shell_escape.kql) | new rule | medium |
| [User ID Changed To Zero Via Usermod](pr-6849/rules/linux/process_creation/proc_creation_lnx_usermod_uid_zero.kql) | new rule | high |
| [WireGuard Configuration Dump Via CLI](pr-6849/rules/linux/process_creation/proc_creation_lnx_wireguard_showconf.kql) | new rule | medium |
| [BitLocker COM Class Registered In User Classes](pr-6849/rules/windows/builtin/security/win_security_bitlocker_com_hijack_clsid.kql) | new rule | high |
| [Browser Cache Accessed By Script Interpreter](pr-6849/rules/windows/builtin/security/win_security_browser_cache_access_non_browser.kql) | new rule | medium |
| [Cloud Credential File Accessed By Process In Suspicious Location](pr-6849/rules/windows/builtin/security/win_security_cloud_credential_files_susp_process.kql) | new rule | high |
| [FileZilla Configuration Accessed By Other Process](pr-6849/rules/windows/builtin/security/win_security_filezilla_config_access.kql) | new rule | medium |
| [Internet Explorer IntelliForms Storage Accessed By Other Process](pr-6849/rules/windows/builtin/security/win_security_intelliforms_storage_access.kql) | new rule | medium |
| [Windows Recall Data Accessed By Uncommon Process](pr-6849/rules/windows/builtin/security/win_security_recall_directory_access.kql) | new rule | high |
| [Browser List Or Extension Data Accessed By Process In Suspicious Location](pr-6849/rules/windows/builtin/security/win_security_recon_registry_browser_extension_susp_process.kql) | new rule | medium |
| [SAM Hive Object Access Audited](pr-6849/rules/windows/builtin/security/win_security_sam_hive_object_access.kql) | new rule | medium |
| [WinSCP Session Configuration Accessed By Other Process](pr-6849/rules/windows/builtin/security/win_security_winscp_config_access.kql) | new rule | medium |
| [EFI Boot File Deleted By Uncommon Process](pr-6849/rules/windows/file/file_delete/file_delete_win_efi_boot_file.kql) | new rule | high |
| [Jump List Files Deleted By Command Line Tool](pr-6849/rules/windows/file/file_delete/file_delete_win_jumplist_shell.kql) | new rule | medium |
| [MSI Rollback Script Deleted By Non-Msiexec Process](pr-6849/rules/windows/file/file_delete/file_delete_win_msi_rollback_script_non_msiexec.kql) | new rule | high |
| [RDP Client Artifacts Deleted By Uncommon Process](pr-6849/rules/windows/file/file_delete/file_delete_win_rdp_client_artifacts.kql) | new rule | medium |
| [Browser Credential Store Copied To Temp Folder](pr-6849/rules/windows/file/file_event/file_event_win_browser_credential_files_in_temp.kql) | new rule | medium |
| [Creation Of Non-Existent System DLL](pr-6849/rules/windows/file/file_event/file_event_win_create_non_existent_dlls.kql) | update to existing rule | medium |
| [File Written To EFI System Partition By Uncommon Process](pr-6849/rules/windows/file/file_event/file_event_win_efi_boot_file_modification.kql) | new rule | high |
| [GitHub Workflow File Created By Script Runtime](pr-6849/rules/windows/file/file_event/file_event_win_github_workflow_created_by_script_runtime.kql) | new rule | medium |
| [HackTool - Gogo Scanner Lock File Creation](pr-6849/rules/windows/file/file_event/file_event_win_hktl_gogo_scanner_lock_file.kql) | new rule | medium |
| [Key File Created In Root Of Drive](pr-6849/rules/windows/file/file_event/file_event_win_key_file_in_root_directory.kql) | new rule | medium |
| [Shortcut File Created In Root Of Non-System Drive](pr-6849/rules/windows/file/file_event/file_event_win_lnk_in_drive_root.kql) | new rule | medium |
| [Shortcut File Created In Temp Directory By Script Interpreter](pr-6849/rules/windows/file/file_event/file_event_win_lnk_in_temp_by_script.kql) | new rule | medium |
| [File Created In Mock Trusted Windows Directory](pr-6849/rules/windows/file/file_event/file_event_win_mock_trusted_directory.kql) | new rule | high |
| [Potential NjRAT Admin Check File Creation](pr-6849/rules/windows/file/file_event/file_event_win_njrat_admin_check_win_dat.kql) | new rule | medium |
| [NTDS Snapshot Mount Point Created By Ntdsutil](pr-6849/rules/windows/file/file_event/file_event_win_ntdsutil_snapshot_mount.kql) | new rule | medium |
| [Shortcut File Created By Office Application](pr-6849/rules/windows/file/file_event/file_event_win_office_lnk_creation.kql) | new rule | high |
| [Outlook Data File Created Outside Of Outlook Directories](pr-6849/rules/windows/file/file_event/file_event_win_outlook_data_file_uncommon_location.kql) | new rule | medium |
| [PUA - DefenderController Tool File Activity](pr-6849/rules/windows/file/file_event/file_event_win_pua_defender_controller.kql) | new rule | high |
| [PUA - NirSoft Tool Archive Created](pr-6849/rules/windows/file/file_event/file_event_win_pua_nirsoft_tool_archives.kql) | new rule | medium |
| [Python Site Customization Hook Created](pr-6849/rules/windows/file/file_event/file_event_win_python_site_hooks.kql) | new rule | medium |
| [File With Known Ransomware Extension Created](pr-6849/rules/windows/file/file_event/file_event_win_ransomware_file_extensions.kql) | new rule | medium |
| [Potential Ransom Note File Creation](pr-6849/rules/windows/file/file_event/file_event_win_ransomware_note_filenames.kql) | new rule | medium |
| [SCCM Adsource DLL Created In Configuration Manager Binary Directory](pr-6849/rules/windows/file/file_event/file_event_win_sccm_adsource_dll_planted.kql) | new rule | high |
| [Screenshot File Created In Temp Folder By Script Interpreter](pr-6849/rules/windows/file/file_event/file_event_win_screenshot_in_temp.kql) | new rule | medium |
| [TeamCity Plugin Archive Created](pr-6849/rules/windows/file/file_event/file_event_win_teamcity_plugin_zip.kql) | new rule | medium |
| [Error Report Created In WER Report Queue By Uncommon Process](pr-6849/rules/windows/file/file_event/file_event_win_wer_report_queue_manual_creation.kql) | new rule | medium |
| [Executable File Created By Wermgr.EXE](pr-6849/rules/windows/file/file_event/file_event_win_wermgr_executable_drop.kql) | new rule | high |
| [MSYS2 Runtime DLL Loaded From Uncommon Location](pr-6849/rules/windows/image_load/image_load_dll_msys2_uncommon_location.kql) | new rule | medium |
| [Mozilla NSS Library Loaded By LOLBin Or Script Host](pr-6849/rules/windows/image_load/image_load_mozilla_nss_by_lolbin.kql) | new rule | high |
| [NetSupport Manager DLL Loaded From Uncommon Location](pr-6849/rules/windows/image_load/image_load_remote_access_tools_netsupport_uncommon_location.kql) | new rule | high |
| [Archive Creation With Administrative Share Path](pr-6849/rules/windows/process_creation/proc_creation_win_archiver_admin_share_path.kql) | new rule | medium |
| [RDP Client Artifacts Unhidden Via Attrib.EXE](pr-6849/rules/windows/process_creation/proc_creation_win_attrib_rdp_artifacts_unhide.kql) | new rule | medium |
| [Audit Policy Tampering Via Auditpol](pr-6849/rules/windows/process_creation/proc_creation_win_auditpol_susp_execution.kql) | update to existing rule | high |
| [Entra ID User Or Credential Management Via Azure CLI](pr-6849/rules/windows/process_creation/proc_creation_win_az_cli_ad_user_management.kql) | new rule | medium |
| [Chromium Browser Started With Off-Screen Or Tiny Window](pr-6849/rules/windows/process_creation/proc_creation_win_browser_chromium_offscreen_window.kql) | new rule | medium |
| [Chromium Browser Session Restored With Suppressed Crash Bubble](pr-6849/rules/windows/process_creation/proc_creation_win_browser_chromium_restore_session_hide_bubble.kql) | new rule | medium |
| [Chromium Browser Started With Security Reducing Flags By Shell](pr-6849/rules/windows/process_creation/proc_creation_win_browser_chromium_susp_flags_shell_parent.kql) | new rule | medium |
| [File Access Removed Or Reduced Via Cacls](pr-6849/rules/windows/process_creation/proc_creation_win_cacls_deny_or_readonly.kql) | new rule | medium |
| [Cisco Secure Endpoint Tampering Via Sfc.EXE](pr-6849/rules/windows/process_creation/proc_creation_win_cisco_amp_sfc_tampering.kql) | new rule | high |
| [File Type Open Command Changed Via Ftype](pr-6849/rules/windows/process_creation/proc_creation_win_cmd_ftype_change.kql) | new rule | medium |
| [Control Panel Item Loaded From User Writable Directory](pr-6849/rules/windows/process_creation/proc_creation_win_control_cpl_user_writable.kql) | new rule | high |
| [Debugger Executed From Uncommon Location](pr-6849/rules/windows/process_creation/proc_creation_win_debugger_uncommon_location.kql) | new rule | medium |
| [Dev Tunnels CLI Execution](pr-6849/rules/windows/process_creation/proc_creation_win_devtunnel_execution.kql) | new rule | medium |
| [Dllhost.EXE Execution Anomaly](pr-6849/rules/windows/process_creation/proc_creation_win_dllhost_no_cli_execution.kql) | update to existing rule | high |
| [Webcam Or Audio Device Access Via FFmpeg](pr-6849/rules/windows/process_creation/proc_creation_win_ffmpeg_dshow_capture.kql) | new rule | medium |
| [Potentially Suspicious NTFS Symlink Behavior Modification](pr-6849/rules/windows/process_creation/proc_creation_win_fsutil_symlinkevaluation.kql) | update to existing rule | medium |
| [Assembly Installed To Global Assembly Cache Via Gacutil](pr-6849/rules/windows/process_creation/proc_creation_win_gacutil_install.kql) | new rule | medium |
| [Get-Variable.EXE Execution From WindowsApps Folder](pr-6849/rules/windows/process_creation/proc_creation_win_get_variable_windowsapps_hijack.kql) | new rule | high |
| [HackTool - Fgdump Or Cachedump Execution](pr-6849/rules/windows/process_creation/proc_creation_win_hktl_fgdump_cachedump.kql) | new rule | high |
| [HackTool - Kerbrute Execution](pr-6849/rules/windows/process_creation/proc_creation_win_hktl_kerbrute.kql) | new rule | high |
| [HackTool - Netspy Network Scanner Execution](pr-6849/rules/windows/process_creation/proc_creation_win_hktl_netspy.kql) | new rule | high |
| [HackTool - PVEFindADUser Execution](pr-6849/rules/windows/process_creation/proc_creation_win_hktl_pvefindaduser.kql) | new rule | high |
| [HackTool - SharpChrome Execution](pr-6849/rules/windows/process_creation/proc_creation_win_hktl_sharpchrome.kql) | new rule | high |
| [HackTool - SharpDecryptPwd Execution](pr-6849/rules/windows/process_creation/proc_creation_win_hktl_sharpdecryptpwd.kql) | new rule | high |
| [HackTool - Symboliclink-Testing-Tools Execution](pr-6849/rules/windows/process_creation/proc_creation_win_hktl_symboliclink_testing_tools.kql) | new rule | high |
| [Internet Explorer Started With Disabled Add-Ons](pr-6849/rules/windows/process_creation/proc_creation_win_iexplore_extoff.kql) | new rule | medium |
| [Disable Windows IIS HTTP Logging](pr-6849/rules/windows/process_creation/proc_creation_win_iis_appcmd_http_logging.kql) | update to existing rule | high |
| [Potentially Suspicious InstallUtil.EXE Execution](pr-6849/rules/windows/process_creation/proc_creation_win_installutil_susp_execution.kql) | new rule | medium |
| [Sensitive File Compression Via Makecab.EXE](pr-6849/rules/windows/process_creation/proc_creation_win_makecab_sensitive_file_compression.kql) | new rule | medium |
| [BitLocker Protection Tampering Via Manage-Bde](pr-6849/rules/windows/process_creation/proc_creation_win_manage_bde_protection_tamper.kql) | new rule | medium |
| [BitLocker Key Protectors Deleted Via Manage-Bde](pr-6849/rules/windows/process_creation/proc_creation_win_manage_bde_protectors_delete.kql) | new rule | high |
| [Executable Started From Metasploit Style Temp Directory](pr-6849/rules/windows/process_creation/proc_creation_win_metasploit_rad_tmp_exe.kql) | new rule | high |
| [MMC Loading Console File From Suspicious Location](pr-6849/rules/windows/process_creation/proc_creation_win_mmc_msc_file_susp_location.kql) | new rule | medium |
| [Windows Backup Deletion Attempt Via Wbadmin.MSC](pr-6849/rules/windows/process_creation/proc_creation_win_mmc_wbadmin_msc_backup_deletion.kql) | new rule | medium |
| [Mock Trusted Windows Directory In Command Line](pr-6849/rules/windows/process_creation/proc_creation_win_mock_trusted_directory_cli.kql) | new rule | high |
| [EFI System Partition Mounted Via Mountvol](pr-6849/rules/windows/process_creation/proc_creation_win_mountvol_efi_partition.kql) | new rule | high |
| [Windows Defender Exclusions Enumerated Via MpCmdRun.EXE](pr-6849/rules/windows/process_creation/proc_creation_win_mpcmdrun_exclusion_enumeration.kql) | new rule | high |
| [MSBuild Project File With Uncommon Extension In Staging Directory](pr-6849/rules/windows/process_creation/proc_creation_win_msbuild_project_uncommon_extension.kql) | new rule | high |
| [Msdtc.EXE Execution With Uncommon Parameter](pr-6849/rules/windows/process_creation/proc_creation_win_msdtc_susp_parameter.kql) | new rule | high |
| [Rundll32 Started Hidden Via MSI Temporary File](pr-6849/rules/windows/process_creation/proc_creation_win_msi_tmp_hidewindow_rundll32.kql) | new rule | high |
| [Potential Process Injection Via Msra.EXE](pr-6849/rules/windows/process_creation/proc_creation_win_msra_process_injection.kql) | update to existing rule | high |
| [Execution Delay Via Ping To Address Zero](pr-6849/rules/windows/process_creation/proc_creation_win_ping_delay_zero_address.kql) | new rule | medium |
| [Suspicious Powercfg Execution To Change Lock Screen Timeout](pr-6849/rules/windows/process_creation/proc_creation_win_powercfg_execution.kql) | update to existing rule | medium |
| [PUA - AzCopy Execution](pr-6849/rules/windows/process_creation/proc_creation_win_pua_azcopy.kql) | new rule | medium |
| [PUA - DiskCryptor Execution](pr-6849/rules/windows/process_creation/proc_creation_win_pua_diskcryptor.kql) | new rule | medium |
| [PUA - Gdrive CLI Execution](pr-6849/rules/windows/process_creation/proc_creation_win_pua_gdrive_cli.kql) | new rule | medium |
| [PUA - IObit Unlocker Execution](pr-6849/rules/windows/process_creation/proc_creation_win_pua_iobit_unlocker.kql) | new rule | medium |
| [PUA - Non-Interactive File Transfer Via PSCP.EXE](pr-6849/rules/windows/process_creation/proc_creation_win_pua_pscp_file_transfer.kql) | new rule | medium |
| [PUA - RemCom Execution](pr-6849/rules/windows/process_creation/proc_creation_win_pua_remcom.kql) | new rule | high |
| [PUA - RustScan Port Scanner Execution](pr-6849/rules/windows/process_creation/proc_creation_win_pua_rustscan.kql) | new rule | medium |
| [PUA - SQLULDR2 Oracle Data Export Tool Execution](pr-6849/rules/windows/process_creation/proc_creation_win_pua_sqluldr_export.kql) | new rule | medium |
| [PuTTY Suite Tool Executed From Suspicious Location](pr-6849/rules/windows/process_creation/proc_creation_win_putty_suite_susp_location.kql) | new rule | medium |
| [AppCertDlls Value Added Via Reg.EXE](pr-6849/rules/windows/process_creation/proc_creation_win_reg_appcertdlls.kql) | new rule | high |
| [COM Class InprocServer32 Registered In User Hive Via Reg.EXE](pr-6849/rules/windows/process_creation/proc_creation_win_reg_com_inprocserver_hkcu.kql) | new rule | medium |
| [AlwaysInstallElevated Policy Query Via Reg.EXE](pr-6849/rules/windows/process_creation/proc_creation_win_reg_query_alwaysinstallelevated.kql) | new rule | medium |
| [LSA Protection Settings Queried Via Reg.EXE](pr-6849/rules/windows/process_creation/proc_creation_win_reg_query_lsa_protection.kql) | new rule | medium |
| [Remote Access Tool - Splashtop Execution](pr-6849/rules/windows/process_creation/proc_creation_win_remote_access_tools_splashtop.kql) | new rule | medium |
| [Remote Access Tool - TeamViewer Executed From Temp Folder](pr-6849/rules/windows/process_creation/proc_creation_win_remote_access_tools_teamviewer_temp.kql) | new rule | medium |
| [Renamed ApacheBench Execution](pr-6849/rules/windows/process_creation/proc_creation_win_renamed_apache_benchmark.kql) | new rule | high |
| [Renamed Cabinet Utility Execution](pr-6849/rules/windows/process_creation/proc_creation_win_renamed_makecab.kql) | new rule | medium |
| [Renamed Python Interpreter Execution](pr-6849/rules/windows/process_creation/proc_creation_win_renamed_python.kql) | new rule | medium |
| [Child Process Of Rundll32 Opening A Theme File](pr-6849/rules/windows/process_creation/proc_creation_win_rundll32_themecpl_child_process.kql) | new rule | high |
| [User Settings Reloaded Via Rundll32](pr-6849/rules/windows/process_creation/proc_creation_win_rundll32_update_per_user_system_parameters.kql) | new rule | medium |
| [Process Started Via Special Administration Console](pr-6849/rules/windows/process_creation/proc_creation_win_sacsess_child_process.kql) | new rule | medium |
| [Service Started Or Created On Remote Host Via Sc.EXE](pr-6849/rules/windows/process_creation/proc_creation_win_sc_remote_service_control.kql) | new rule | medium |
| [Potentially Suspicious Child Process Of SCCM Smsexec.EXE](pr-6849/rules/windows/process_creation/proc_creation_win_sccm_smsexec_susp_child.kql) | new rule | medium |
| [SearchIndexer.EXE Started By Uncommon Parent](pr-6849/rules/windows/process_creation/proc_creation_win_searchindexer_uncommon_parent.kql) | new rule | high |
| [Suspicious SearchProtocolHost.EXE Execution Without Arguments](pr-6849/rules/windows/process_creation/proc_creation_win_searchprotocolhost_no_cli_execution.kql) | new rule | high |
| [Service Binary With Random Name In Windows Directory](pr-6849/rules/windows/process_creation/proc_creation_win_services_random_name_windows_root.kql) | new rule | high |
| [File Download Via Sqlcmd.EXE](pr-6849/rules/windows/process_creation/proc_creation_win_sqlcmd_file_download.kql) | new rule | medium |
| [SubInAcl Execution](pr-6849/rules/windows/process_creation/proc_creation_win_subinacl_execution.kql) | new rule | medium |
| [Command Line With Long Sequence Of Decimal Character Codes](pr-6849/rules/windows/process_creation/proc_creation_win_susp_decimal_char_code_sequence.kql) | new rule | medium |
| [Process Execution From User Media Folder](pr-6849/rules/windows/process_creation/proc_creation_win_susp_exec_user_media_folder.kql) | new rule | medium |
| [Process Started From Public User Profile](pr-6849/rules/windows/process_creation/proc_creation_win_susp_execution_from_public_folder.kql) | new rule | medium |
| [Process Started By Executable In Users Public Folder](pr-6849/rules/windows/process_creation/proc_creation_win_susp_parent_users_public.kql) | new rule | medium |
| [Recycle Bin Content Deleted Via Command Line](pr-6849/rules/windows/process_creation/proc_creation_win_susp_recycle_bin_content_deletion.kql) | new rule | medium |
| [Unattended Installation File Access Via Command Line](pr-6849/rules/windows/process_creation/proc_creation_win_susp_unattend_file_access.kql) | new rule | medium |
| [Executable With System Binary Name Started From Temp Or Public Directory](pr-6849/rules/windows/process_creation/proc_creation_win_system_binary_name_in_temp_or_public.kql) | new rule | medium |
| [Suspicious Child Process Of Wermgr.EXE](pr-6849/rules/windows/process_creation/proc_creation_win_wermgr_susp_child_process.kql) | update to existing rule | high |
| [AutoIt Interpreter Started By Debugger](pr-6849/rules/windows/process_creation/proc_creation_win_windbg_spawns_autoit.kql) | new rule | high |
| [Potential Document Collection Via Xcopy Or Robocopy With Wildcards](pr-6849/rules/windows/process_creation/proc_creation_win_xcopy_document_collection.kql) | new rule | medium |
| [Microsoft Defender ASR Rules Removed From Registry](pr-6849/rules/windows/registry/registry_delete/registry_delete_defender_asr_rules_removed.kql) | new rule | high |
| [LSA Protection Registry Value Deleted](pr-6849/rules/windows/registry/registry_delete/registry_delete_lsa_runasppl.kql) | new rule | high |
| [Boot Configuration Recovery Elements Modified In BCD Hive](pr-6849/rules/windows/registry/registry_event/registry_event_bcd_boot_policy_elements.kql) | new rule | medium |
| [LogonUI Session Data Registry Key Accessed By Uncommon Process](pr-6849/rules/windows/registry/registry_event/registry_event_logonui_sessiondata_uncommon_process.kql) | new rule | medium |
| [BitLocker Startup Policy Tampering Via Registry](pr-6849/rules/windows/registry/registry_set/registry_set_bitlocker_policy_tampering.kql) | new rule | medium |
| [Browser Native Messaging Host Registered From Suspicious Location](pr-6849/rules/windows/registry/registry_set/registry_set_browser_native_messaging_host_susp_location.kql) | new rule | medium |
| [Browser Extension Allowed Or Force Installed Via Registry](pr-6849/rules/windows/registry/registry_set/registry_set_chrome_extension_install_allowlist.kql) | new rule | medium |
| [Google Chrome Automatic Update Disabled Via Registry](pr-6849/rules/windows/registry/registry_set/registry_set_chrome_update_disabled.kql) | new rule | medium |
| [Disable Privacy Settings Experience in Registry](pr-6849/rules/windows/registry/registry_set/registry_set_disable_privacy_settings_experience.kql) | update to existing rule | medium |
| [Driver Service ImagePath Written By Uncommon Process](pr-6849/rules/windows/registry/registry_set/registry_set_driver_service_imagepath_direct_write.kql) | new rule | medium |
| [Legacy AT Scheduled Jobs Enabled Via Registry](pr-6849/rules/windows/registry/registry_set/registry_set_enable_at_scheduled_job.kql) | new rule | medium |
| [Event Log Channel Security Descriptor Modified](pr-6849/rules/windows/registry/registry_set/registry_set_eventlog_channel_security_descriptor.kql) | new rule | medium |
| [Kingsoft Antivirus Settings Tampering Via Registry](pr-6849/rules/windows/registry/registry_set/registry_set_kingsoft_av_tampering.kql) | new rule | medium |
| [Network Profile Category Changed By Uncommon Process](pr-6849/rules/windows/registry/registry_set/registry_set_network_profile_category_change.kql) | new rule | medium |
| [Registry Value With MD5 Like Name Below MD5 Like Software Key](pr-6849/rules/windows/registry/registry_set/registry_set_njrat_md5_key_name.kql) | new rule | high |
| [Microsoft Word Startup Folder Changed Via Registry](pr-6849/rules/windows/registry/registry_set/registry_set_office_word_startup_path.kql) | new rule | medium |
| [Outlook Warning Dialogs Disabled By Uncommon Process](pr-6849/rules/windows/registry/registry_set/registry_set_outlook_dialogs_disabled.kql) | new rule | high |
| [Potential Persistence Via Mstsc ClxDllPath Registry Value](pr-6849/rules/windows/registry/registry_set/registry_set_persistence_mstsc_clxdllpath.kql) | new rule | high |
| [RDP Virtual Channel Add-In DLL Registered Via Registry](pr-6849/rules/windows/registry/registry_set/registry_set_persistence_rdp_virtual_channel_addin.kql) | new rule | medium |
| [Windows Prefetcher Disabled Via Registry](pr-6849/rules/windows/registry/registry_set/registry_set_prefetch_disabled.kql) | new rule | medium |
| [New Print Processor Registered Via Registry](pr-6849/rules/windows/registry/registry_set/registry_set_print_processor_driver_path.kql) | new rule | medium |
| [Process Creation Command Line Auditing Disabled Via Registry](pr-6849/rules/windows/registry/registry_set/registry_set_process_creation_cmdline_audit_disabled.kql) | new rule | high |
| [RDP Client Server Authentication Disabled Via Registry](pr-6849/rules/windows/registry/registry_set/registry_set_rdp_client_authentication_level_override.kql) | new rule | medium |
| [Recycle Bin Disabled Via Registry By Uncommon Process](pr-6849/rules/windows/registry/registry_set/registry_set_recycle_bin_nukeondelete.kql) | new rule | medium |
| [Routing And Remote Access Router Manager DLL Changed](pr-6849/rules/windows/registry/registry_set/registry_set_remoteaccess_router_manager_dll.kql) | new rule | high |
| [Windows Security Center Settings Modified By Uncommon Process](pr-6849/rules/windows/registry/registry_set/registry_set_security_center_settings_tamper.kql) | new rule | medium |
| [Service Performance Library Changed To Uncommon Location](pr-6849/rules/windows/registry/registry_set/registry_set_service_performance_library_uncommon.kql) | new rule | medium |
| [Smart Card Logon Enforced Via Registry](pr-6849/rules/windows/registry/registry_set/registry_set_smart_card_logon_enforced.kql) | new rule | medium |
| [Remote Symbolic Link Evaluation Enabled Via Registry](pr-6849/rules/windows/registry/registry_set/registry_set_symlink_remote_evaluation_enabled.kql) | new rule | medium |
| [Disable Windows Defender Functionalities Via Registry Keys](pr-6849/rules/windows/registry/registry_set/registry_set_windows_defender_tamper.kql) | update to existing rule | high |
| [Windows Update Policy Tampering Via Registry](pr-6849/rules/windows/registry/registry_set/registry_set_windows_update_policy_tampering.kql) | new rule | medium |

## [#6847](https://github.com/SigmaHQ/sigma/pull/6847) Update Potential Crypto Mining Activity

| Rule | Change | Level |
|---|---|---|
| [Potential Crypto Mining Activity](pr-6847/rules/windows/process_creation/proc_creation_win_susp_crypto_mining_monero.kql) | update to existing rule | high |

## [#6846](https://github.com/SigmaHQ/sigma/pull/6846) New rule: Python Running an Extensionless Hidden Script From a Home Directory

| Rule | Change | Level |
|---|---|---|
| [Python Running an Extensionless Hidden Script From a Home Directory](pr-6846/rules/linux/process_creation/proc_creation_lnx_python_hidden_extensionless_script.kql) | new rule | medium |

## [#6845](https://github.com/SigmaHQ/sigma/pull/6845) New rule: Competing Cryptominer Purge on Linux

| Rule | Change | Level |
|---|---|---|
| [Competing Cryptominer Purge on Linux](pr-6845/rules/linux/process_creation/proc_creation_lnx_competing_cryptominer_purge.kql) | new rule | high |

## [#6841](https://github.com/SigmaHQ/sigma/pull/6841) fix: Hidden User Creation - only match a UniqueID below 500

| Rule | Change | Level |
|---|---|---|
| [Hidden User Creation](pr-6841/rules/macos/process_creation/proc_creation_macos_create_hidden_account.kql) | update to existing rule | medium |

## [#6836](https://github.com/SigmaHQ/sigma/pull/6836) fix: scope React2Shell Linux command-line list to sh -c children

| Rule | Change | Level |
|---|---|---|
| [Linux Suspicious Child Process from Node.js - React2Shell](pr-6836/rules-emerging-threats/2025/Exploits/CVE-2025-55182/proc_creation_lnx_exploit_cve_2025_55182_susp_nodejs_server_child_process.kql) | update to existing rule | high |

## [#6834](https://github.com/SigmaHQ/sigma/pull/6834) Update Linux Crypto Mining Indicators

| Rule | Change | Level |
|---|---|---|
| [Linux Crypto Mining Indicators](pr-6834/rules/linux/process_creation/proc_creation_lnx_crypto_mining.kql) | update to existing rule | high |

## [#6831](https://github.com/SigmaHQ/sigma/pull/6831) Add Evasive Panda (MgBot) DLL Sideloading and Plugin Staging Rules

| Rule | Change | Level |
|---|---|---|
| [Evasive Panda MgBot Plugin Staging and PStatus Heartbeat Files](pr-6831/rules/windows/file/file_event/file_event_win_apt_evasive_panda_mgbot_plugin_staging.kql) | new rule | critical |

## [#6829](https://github.com/SigmaHQ/sigma/pull/6829) update: add missing ATT&CK technique tags to two Linux rules

| Rule | Change | Level |
|---|---|---|
| [Python Reverse Shell Execution Via PTY And Socket Modules](pr-6829/rules/linux/process_creation/proc_creation_lnx_python_reverse_shell.kql) | update to existing rule | high |

## [#6827](https://github.com/SigmaHQ/sigma/pull/6827) new: ScreenConnect Credential Provider and FAC-FATURA campaign rules

| Rule | Change | Level |
|---|---|---|
| [ScreenConnect Client Service Of FAC-FATURA Phishing Campaign](pr-6827/rules-emerging-threats/2026/Malware/ScreenConnect-FAC-FATURA/proc_creation_win_screenconnect_fac_fatura_campaign.kql) | new rule | high |
| [ScreenConnect Credential Provider Registration](pr-6827/rules-threat-hunting/windows/registry/registry_set/registry_set_screenconnect_credential_provider.kql) | new rule | medium |

## [#6826](https://github.com/SigmaHQ/sigma/pull/6826) new: add NODE_OPTIONS module preloading detection rules (Windows & Linux)

| Rule | Change | Level |
|---|---|---|
| [Suspicious NODE_OPTIONS Module Preloading - Linux](pr-6826/rules/linux/process_creation/proc_creation_lnx_susp_node_options_preload.kql) | new rule | medium |
| [Suspicious NODE_OPTIONS Module Preloading - Windows](pr-6826/rules/windows/process_creation/proc_creation_win_susp_node_options_preload.kql) | new rule | medium |

## [#6825](https://github.com/SigmaHQ/sigma/pull/6825) new: add git config command execution persistence rules (Windows & Linux)

| Rule | Change | Level |
|---|---|---|
| [Suspicious Git Configuration Command Execution Keys - Linux](pr-6825/rules/linux/process_creation/proc_creation_lnx_git_config_exec_persistence.kql) | new rule | medium |
| [Suspicious Git Configuration Command Execution Keys - Windows](pr-6825/rules/windows/process_creation/proc_creation_win_git_config_exec_persistence.kql) | new rule | medium |

## [#6824](https://github.com/SigmaHQ/sigma/pull/6824) new: add ELECTRON_RUN_AS_NODE abuse detection rules (Windows & Linux)

| Rule | Change | Level |
|---|---|---|
| [Suspicious Electron Binary Execution Via ELECTRON_RUN_AS_NODE - Linux](pr-6824/rules/linux/process_creation/proc_creation_lnx_susp_electron_run_as_node.kql) | new rule | medium |
| [Suspicious Electron Binary Execution Via ELECTRON_RUN_AS_NODE](pr-6824/rules/windows/process_creation/proc_creation_win_susp_electron_run_as_node.kql) | new rule | medium |

## [#6821](https://github.com/SigmaHQ/sigma/pull/6821) new: Potential Telnet Reverse Shell Execution

| Rule | Change | Level |
|---|---|---|
| [Potential Telnet Reverse Shell Execution](pr-6821/rules/linux/process_creation/proc_creation_lnx_telnet_reverse_shell.kql) | new rule | high |

## [#6820](https://github.com/SigmaHQ/sigma/pull/6820) new: Potential Privilege Escalation Via Unshare User Namespace Root Mapping

| Rule | Change | Level |
|---|---|---|
| [Potential Privilege Escalation Via Unshare User Namespace Root Mapping](pr-6820/rules/linux/process_creation/proc_creation_lnx_unshare_user_namespace_root_shell.kql) | new rule | medium |

## [#6815](https://github.com/SigmaHQ/sigma/pull/6815) new: Active Directory Snapshot Created Or Mounted Via Dsdbutil

| Rule | Change | Level |
|---|---|---|
| [Active Directory Snapshot Created Or Mounted Via Dsdbutil](pr-6815/rules/windows/process_creation/proc_creation_win_dsdbutil_ntds_snapshot.kql) | new rule | medium |

## [#6812](https://github.com/SigmaHQ/sigma/pull/6812) Fix the encoded filter value in `HackTool - SharpEvtMute Execution`

| Rule | Change | Level |
|---|---|---|
| [HackTool - SharpEvtMute Execution](pr-6812/rules/windows/process_creation/proc_creation_win_hktl_sharpevtmute.kql) | update to existing rule | high |

## [#6806](https://github.com/SigmaHQ/sigma/pull/6806) fix: Suspicious Execution of Powershell with Base64 - add windash modifier to catch slash/Unicode-dash flag variants

| Rule | Change | Level |
|---|---|---|
| [Suspicious Execution of Powershell with Base64](pr-6806/rules/windows/process_creation/proc_creation_win_powershell_encode.kql) | update to existing rule | medium |

## [#6798](https://github.com/SigmaHQ/sigma/pull/6798) new: Bindfltapi.DLL Loaded By Uncommon Process

| Rule | Change | Level |
|---|---|---|
| [Bindfltapi.DLL Loaded By Uncommon Process](pr-6798/rules/windows/image_load/image_load_bindfltapi_susp_load.kql) | new rule | medium |

## [#6797](https://github.com/SigmaHQ/sigma/pull/6797) new: PUA - Chisel Tunneling Tool Execution - Linux

| Rule | Change | Level |
|---|---|---|
| [PUA - Chisel Tunneling Tool Execution - Linux](pr-6797/rules/linux/process_creation/proc_creation_lnx_pua_chisel.kql) | new rule | high |

## [#6793](https://github.com/SigmaHQ/sigma/pull/6793) Add Windows detection rules for APT17 ZxShell execution and Ryuk ransomware file artifacts

| Rule | Change | Level |
|---|---|---|
| [Ryuk Ransomware Ransom Note and Encrypted Extension Creation](pr-6793/rules/windows/file/file_event/file_event_win_malware_ryuk_ransomware_indicators.kql) | new rule | critical |
| [APT17 ZxShell Backdoor Process Execution](pr-6793/rules/windows/process_creation/proc_creation_win_malware_zxshell_execution.kql) | new rule | high |

## [#6792](https://github.com/SigmaHQ/sigma/pull/6792) Add image_load DLL sideloading detection rules for Canon CNMFSUT6.EXE (PhantomScan) and Xunlei sccs.exe (FatalRAT)

| Rule | Change | Level |
|---|---|---|
| [Potential DLL Sideloading Via Canon MF Network Scan Utility](pr-6792/rules/windows/image_load/image_load_side_load_canon_cnmfsut6.kql) | new rule | high |
| [Potential DLL Sideloading Via Xunlei Browser Support Module (sccs.exe)](pr-6792/rules/windows/image_load/image_load_side_load_xunlei_sccs_libpng13.kql) | new rule | high |

## [#6791](https://github.com/SigmaHQ/sigma/pull/6791) Add Silent Oracle SQL*Plus SYSDBA Execution Via Cmd Pipe Rule

| Rule | Change | Level |
|---|---|---|
| [Silent Oracle SQL*Plus Execution As SYSDBA Via Cmd Pipe](pr-6791/rules/windows/process_creation/proc_creation_win_cmd_sqlplus_sysdba_piped_execution.kql) | new rule | medium |

## [#6790](https://github.com/SigmaHQ/sigma/pull/6790) Add 'about:' protocol handler to MSHTA suspicious execution rule

| Rule | Change | Level |
|---|---|---|
| [MSHTA Execution with Suspicious File Extensions](pr-6790/rules/windows/process_creation/proc_creation_win_mshta_susp_execution.kql) | update to existing rule | high |

## [#6789](https://github.com/SigmaHQ/sigma/pull/6789) new: Binary Execution Via Dynamic Linker

| Rule | Change | Level |
|---|---|---|
| [Binary Execution Via Dynamic Linker](pr-6789/rules/linux/process_creation/proc_creation_lnx_binary_execution_via_dynamic_linker.kql) | new rule | high |

## [#6788](https://github.com/SigmaHQ/sigma/pull/6788) new: Process Hidden Via Proc Bind Mount

| Rule | Change | Level |
|---|---|---|
| [Process Hidden Via Proc Bind Mount](pr-6788/rules/linux/process_creation/proc_creation_lnx_process_hiding_proc_bind_mount.kql) | new rule | high |

## [#6784](https://github.com/SigmaHQ/sigma/pull/6784) new: Potential CVE-2026-53787 Exploitation - PHP File in Amasty Upload Directory

| Rule | Change | Level |
|---|---|---|
| [Potential CVE-2026-53787 Exploitation - PHP File in Amasty Upload Directory](pr-6784/rules-emerging-threats/2026/Exploits/CVE-2026-53787/file_event_lnx_exploit_cve_2026_53787_amasty_file_upload.kql) | new rule | high |

## [#6782](https://github.com/SigmaHQ/sigma/pull/6782) update: add missing leading backslash to Windows path field endswith values in 19 rules

| Rule | Change | Level |
|---|---|---|
| [CVE-2021-26858 Exchange Exploitation](pr-6782/rules-emerging-threats/2021/Exploits/CVE-2021-26858/file_event_win_cve_2021_26858_msexchange.kql) | update to existing rule | high |
| [Pingback Backdoor File Indicators](pr-6782/rules-emerging-threats/2021/Malware/Pingback/file_event_win_malware_pingback_backdoor.kql) | update to existing rule | high |
| [HAFNIUM Exchange Exploitation Activity](pr-6782/rules-emerging-threats/2021/TA/HAFNIUM/proc_creation_win_apt_hafnium.kql) | update to existing rule | critical |
| [Suspicious PROCEXP152.sys File Created In TMP](pr-6782/rules/windows/file/file_event/file_event_win_susp_procexplorer_driver_created_in_tmp_folder.kql) | update to existing rule | medium |
| [UAC Bypass Using IEInstal - File](pr-6782/rules/windows/file/file_event/file_event_win_uac_bypass_ieinstal.kql) | update to existing rule | high |
| [Fax Service DLL Search Order Hijack](pr-6782/rules/windows/image_load/image_load_side_load_ualapi.kql) | update to existing rule | high |
| [DriverQuery.EXE Execution](pr-6782/rules/windows/process_creation/proc_creation_win_driverquery_usage.kql) | update to existing rule | medium |
| [Remote File Download Via Findstr.EXE](pr-6782/rules/windows/process_creation/proc_creation_win_findstr_download.kql) | update to existing rule | medium |
| [HackTool - SecurityXploded Execution](pr-6782/rules/windows/process_creation/proc_creation_win_hktl_secutyxploded.kql) | update to existing rule | critical |
| [Use of TTDInject.exe](pr-6782/rules/windows/process_creation/proc_creation_win_lolbin_ttdinject.kql) | update to existing rule | medium |
| [PUA - Ngrok Execution](pr-6782/rules/windows/process_creation/proc_creation_win_pua_ngrok.kql) | update to existing rule | high |
| [Suspicious RASdial Activity](pr-6782/rules/windows/process_creation/proc_creation_win_rasdial_execution.kql) | update to existing rule | medium |
| [SafeBoot Registry Key Deleted Via Reg.EXE](pr-6782/rules/windows/process_creation/proc_creation_win_reg_delete_safeboot.kql) | update to existing rule | high |
| [Service Registry Key Deleted Via Reg.EXE](pr-6782/rules/windows/process_creation/proc_creation_win_reg_delete_services.kql) | update to existing rule | high |
| [UAC Bypass Using IEInstal - Process](pr-6782/rules/windows/process_creation/proc_creation_win_uac_bypass_ieinstal.kql) | update to existing rule | high |
| [Potential UAC Bypass Via Sdclt.EXE](pr-6782/rules/windows/process_creation/proc_creation_win_uac_bypass_sdclt.kql) | update to existing rule | medium |
| [Esentutl Volume Shadow Copy Service Keys](pr-6782/rules/windows/registry/registry_event/registry_event_esentutl_volume_shadow_copy_service_keys.kql) | update to existing rule | high |

## [#6777](https://github.com/SigmaHQ/sigma/pull/6777) new: Potential Disk Exhaustion From Large File Operation Via Fsutil.EXE

| Rule | Change | Level |
|---|---|---|
| [Potential Disk Exhaustion From Large File Operation Via Fsutil.EXE](pr-6777/rules/windows/process_creation/proc_creation_win_fsutil_createnew_large_file.kql) | new rule | high |

## [#6776](https://github.com/SigmaHQ/sigma/pull/6776) Add Linux process_creation rules for container escape, IMDS credential theft, SSH persistence, root-UID accounts and timestomping

| Rule | Change | Level |
|---|---|---|
| [Potential Container Escape Preparation Via Privileged Container Run](pr-6776/rules/linux/process_creation/proc_creation_lnx_docker_privileged_container_run.kql) | new rule | medium |
| [Suspicious Credential Request To Cloud Instance Metadata Service](pr-6776/rules/linux/process_creation/proc_creation_lnx_imds_credential_request.kql) | new rule | high |
| [Suspicious Nsenter Execution Targeting Host PID 1 Namespaces](pr-6776/rules/linux/process_creation/proc_creation_lnx_nsenter_host_namespace_escape.kql) | new rule | high |
| [Potential SSH Authorized Keys File Modification](pr-6776/rules/linux/process_creation/proc_creation_lnx_ssh_authorized_keys_modification.kql) | new rule | medium |
| [Suspicious SSHD Configuration Change Enabling Root Or Password Login](pr-6776/rules/linux/process_creation/proc_creation_lnx_sshd_config_weakening.kql) | new rule | high |
| [Suspicious User Account Created Or Modified With Root UID Or GID](pr-6776/rules/linux/process_creation/proc_creation_lnx_user_account_root_uid_gid.kql) | new rule | high |

## [#6775](https://github.com/SigmaHQ/sigma/pull/6775) rules: add macOS SQLite Chromium profile data DB access detection

| Rule | Change | Level |
|---|---|---|
| [SQLite Chromium Profile Data DB Access - MacOS](pr-6775/rules/macos/process_creation/proc_creation_macos_sqlite_chromium_profile_data.kql) | new rule | high |

## [#6772](https://github.com/SigmaHQ/sigma/pull/6772) Add mailbox forwarding and risky sign-in rules, curl webshell child

| Rule | Change | Level |
|---|---|---|
| [Suspicious Process By Web Server Process](pr-6772/rules/windows/process_creation/proc_creation_win_webshell_susp_process_spawned_from_webserver.kql) | update to existing rule | high |

## [#6771](https://github.com/SigmaHQ/sigma/pull/6771) new: SMB Signing Requirement Disabled Via Registry

| Rule | Change | Level |
|---|---|---|
| [SMB Signing Requirement Disabled Via Registry](pr-6771/rules/windows/registry/registry_set/registry_set_smb_signing_requirement_disabled.kql) | new rule | medium |

## [#6770](https://github.com/SigmaHQ/sigma/pull/6770) new: Plaintext Autologon Password Stored In Winlogon Registry Key

| Rule | Change | Level |
|---|---|---|
| [Plaintext Autologon Password Stored In Winlogon Registry Key](pr-6770/rules/windows/registry/registry_set/registry_set_winlogon_default_password.kql) | new rule | medium |

## [#6768](https://github.com/SigmaHQ/sigma/pull/6768) update: anchor name-only filters on system binaries to their install path

| Rule | Change | Level |
|---|---|---|
| [Potential SolidPDFCreator.DLL Sideloading](pr-6768/rules/windows/image_load/image_load_side_load_solidpdfcreator.kql) | update to existing rule | medium |
| [Suspicious WSMAN Provider Image Loads](pr-6768/rules/windows/image_load/image_load_wsman_provider_image_load.kql) | update to existing rule | medium |
| [Suspicious ArcSOC.exe Child Process](pr-6768/rules/windows/process_creation/proc_creation_win_arcsoc_susp_child_process.kql) | update to existing rule | high |
| [Unusual Child Process of dns.exe](pr-6768/rules/windows/process_creation/proc_creation_win_dns_susp_child_process.kql) | update to existing rule | high |
| [Suspicious Child Process Of Manage Engine ServiceDesk](pr-6768/rules/windows/process_creation/proc_creation_win_java_manageengine_susp_child_process.kql) | update to existing rule | high |
| [Potential Manage-bde.wsf Abuse To Proxy Execution](pr-6768/rules/windows/process_creation/proc_creation_win_lolbin_manage_bde.kql) | update to existing rule | high |
| [Potentially Suspicious Child Process Of Regsvr32](pr-6768/rules/windows/process_creation/proc_creation_win_regsvr32_susp_child_process.kql) | update to existing rule | high |
| [Suspicious Schtasks Execution AppData Folder](pr-6768/rules/windows/process_creation/proc_creation_win_schtasks_appdata_local_system.kql) | update to existing rule | high |
| [Schtasks Creation Or Modification With SYSTEM Privileges](pr-6768/rules/windows/process_creation/proc_creation_win_schtasks_system.kql) | update to existing rule | high |
| [Sdiagnhost Calling Suspicious Child Process](pr-6768/rules/windows/process_creation/proc_creation_win_sdiagnhost_susp_child.kql) | update to existing rule | high |
| [Uncommon Child Processes Of SndVol.exe](pr-6768/rules/windows/process_creation/proc_creation_win_sndvol_susp_child_processes.kql) | update to existing rule | medium |
| [Bad Opsec Defaults Sacrificial Processes With Improper Arguments](pr-6768/rules/windows/process_creation/proc_creation_win_susp_bad_opsec_sacrificial_processes.kql) | update to existing rule | high |
| [Suspicious Child Process Created as System](pr-6768/rules/windows/process_creation/proc_creation_win_susp_child_process_as_system_.kql) | update to existing rule | high |
| [Suspicious Copy From or To System Directory](pr-6768/rules/windows/process_creation/proc_creation_win_susp_copy_system_dir.kql) | update to existing rule | medium |
| [Suspicious Electron Application Child Processes](pr-6768/rules/windows/process_creation/proc_creation_win_susp_electron_app_children.kql) | update to existing rule | medium |
| [Suspicious Process Parents](pr-6768/rules/windows/process_creation/proc_creation_win_susp_parents.kql) | update to existing rule | high |
| [Suspicious SYSTEM User Process Creation](pr-6768/rules/windows/process_creation/proc_creation_win_susp_system_user_anomaly.kql) | update to existing rule | high |
| [Terminal Service Process Spawn](pr-6768/rules/windows/process_creation/proc_creation_win_svchost_termserv_proc_spawn.kql) | update to existing rule | high |
| [UAC Bypass via Windows Firewall Snap-In Hijack](pr-6768/rules/windows/process_creation/proc_creation_win_uac_bypass_hijacking_firwall_snap_in.kql) | update to existing rule | medium |
| [VMToolsd Suspicious Child Process](pr-6768/rules/windows/process_creation/proc_creation_win_vmware_vmtoolsd_susp_child_process.kql) | update to existing rule | high |
| [Suspicious Child Process Of Wermgr.EXE](pr-6768/rules/windows/process_creation/proc_creation_win_wermgr_susp_child_process.kql) | update to existing rule | high |
| [Suspicious WmiPrvSE Child Process](pr-6768/rules/windows/process_creation/proc_creation_win_wmiprvse_susp_child_processes.kql) | update to existing rule | high |
| [Cscript/Wscript Potentially Suspicious Child Process](pr-6768/rules/windows/process_creation/proc_creation_win_wscript_cscript_susp_child_processes.kql) | update to existing rule | medium |

## [#6766](https://github.com/SigmaHQ/sigma/pull/6766) fix: pair metadata and file name per binary in renamed binary rules

| Rule | Change | Level |
|---|---|---|
| [Potential Defense Evasion Via Binary Rename](pr-6766/rules/windows/process_creation/proc_creation_win_renamed_binary.kql) | update to existing rule | medium |
| [Potential Defense Evasion Via Rename Of Highly Relevant Binaries](pr-6766/rules/windows/process_creation/proc_creation_win_renamed_binary_highly_relevant.kql) | update to existing rule | high |

## [#6765](https://github.com/SigmaHQ/sigma/pull/6765) new: Vite CVE-2026-140097 exploitation indicators

| Rule | Change | Level |
|---|---|---|
| [Suspicious Child Process Of Vite Dev Server - CVE-2026-140097](pr-6765/rules-emerging-threats/2026/Exploits/CVE-2026-140097/proc_creation_win_exploit_cve_2026_140097_vite_susp_child_process.kql) | new rule | high |

## [#6759](https://github.com/SigmaHQ/sigma/pull/6759) new: Git filter scripts inside .git directory (Linux, macOS)

| Rule | Change | Level |
|---|---|---|
| [Download Utility Executed By Script Inside Git Directory - Linux](pr-6759/rules/linux/process_creation/proc_creation_lnx_git_dir_script_download.kql) | new rule | high |
| [Git Executes Shell Script Stored Inside Git Directory - Linux](pr-6759/rules/linux/process_creation/proc_creation_lnx_git_spawn_shell_script_in_git_dir.kql) | new rule | medium |
| [Download Utility Executed By Script Inside Git Directory - macOS](pr-6759/rules/macos/process_creation/proc_creation_macos_git_dir_script_download.kql) | new rule | high |
| [Git Executes Shell Script Stored Inside Git Directory - macOS](pr-6759/rules/macos/process_creation/proc_creation_macos_git_spawn_shell_script_in_git_dir.kql) | new rule | medium |

## [#6750](https://github.com/SigmaHQ/sigma/pull/6750) Add ASP.NET machine key discovery and registry-access detections

| Rule | Change | Level |
|---|---|---|
| [Potential ASP.NET Machine Key Registry Access](pr-6750/rules/windows/builtin/security/win_security_aspnet_machine_key_registry_access.kql) | new rule | medium |
| [ASP.NET Machine Key Discovery Via Appcmd](pr-6750/rules/windows/process_creation/proc_creation_win_appcmd_aspnet_machine_key_discovery.kql) | new rule | high |
| [Potential ASP.NET Machine Key Discovery Via Config File Search](pr-6750/rules/windows/process_creation/proc_creation_win_aspnet_machine_key_config_file_search.kql) | new rule | medium |
| [Potential ASP.NET Machine Key Registry Query Via Reg Or PowerShell](pr-6750/rules/windows/process_creation/proc_creation_win_aspnet_machine_key_registry_query.kql) | new rule | medium |
| [ASP.NET Machine Key Discovery Via Aspnet_Regiis](pr-6750/rules/windows/process_creation/proc_creation_win_aspnet_regiis_machine_key_discovery.kql) | new rule | high |

## [#6749](https://github.com/SigmaHQ/sigma/pull/6749) Add Windows detection rules for credential access and lateral movement

| Rule | Change | Level |
|---|---|---|
| [LSA Secrets Registry Key Access](pr-6749/rules/windows/builtin/security/win_security_lsa_secrets_registry_access.kql) | new rule | high |
| [NTDS.dit Database Accessed Locally](pr-6749/rules/windows/builtin/security/win_security_ntds_dit_local_access.kql) | new rule | high |

## [#6748](https://github.com/SigmaHQ/sigma/pull/6748) new: NemesIIS CVE-2026-142748 exploitation indicators

| Rule | Change | Level |
|---|---|---|
| [Potential NemesIIS CVE-2026-142748 Exploitation Indicators](pr-6748/rules-emerging-threats/2026/Exploits/CVE-2026-142748/proc_creation_win_exploit_cve_2026_142748_nemesiis_indicators.kql) | new rule | high |

## [#6746](https://github.com/SigmaHQ/sigma/pull/6746) fix: Potentially Suspicious Child Process Of VsCode - Invoke-Expressions typo never matches

| Rule | Change | Level |
|---|---|---|
| [Potentially Suspicious Child Process Of VsCode](pr-6746/rules/windows/process_creation/proc_creation_win_vscode_child_processes_anomalies.kql) | update to existing rule | medium |

## [#6744](https://github.com/SigmaHQ/sigma/pull/6744) new: NemesIIS (CVE-2026-142748) detection rules for IIS

| Rule | Change | Level |
|---|---|---|
| [VBC.EXE Spawned by IIS Worker Process](pr-6744/rules-emerging-threats/2026/Exploits/CVE-2026-142748/proc_creation_win_exploit_cve_2026_142748_w3wp_spawn_vbc.kql) | new rule | medium |

## [#6735](https://github.com/SigmaHQ/sigma/pull/6735) new: Potential ClickFix Payload Fetch Via Curl Piped To Cmd

| Rule | Change | Level |
|---|---|---|
| [Potential ClickFix Payload Fetch Via Curl Piped To Cmd](pr-6735/rules/windows/process_creation/proc_creation_win_cmd_clickfix_curl_piped_to_cmd.kql) | new rule | high |

## [#6723](https://github.com/SigmaHQ/sigma/pull/6723) new: Curl or Wget Spawned by a Python Package Build Hook - Linux

| Rule | Change | Level |
|---|---|---|
| [Curl or Wget Spawned by a Python Package Build Hook - Linux](pr-6723/rules/linux/process_creation/proc_creation_lnx_python_package_build_hook_download.kql) | new rule | medium |

## [#6721](https://github.com/SigmaHQ/sigma/pull/6721) new: Contagious Interview OtterCandy wallet module rules

| Rule | Change | Level |
|---|---|---|
| [Contagious Interview Wallet Module Backup Files In Browser Profile - MacOS](pr-6721/rules-emerging-threats/2026/TA/Contagious-Interview/file_event_macos_mal_contagious_interview_mmc_wallet_patch_backup.kql) | new rule | high |
| [Contagious Interview Wallet Module Backup Files In Browser Profile - Windows](pr-6721/rules-emerging-threats/2026/TA/Contagious-Interview/file_event_win_mal_contagious_interview_mmc_wallet_patch_backup.kql) | new rule | high |
| [Contagious Interview Wallet Module Headless Browser Bridge - MacOS](pr-6721/rules-emerging-threats/2026/TA/Contagious-Interview/proc_creation_macos_mal_contagious_interview_mmc_cdp_bridge.kql) | new rule | high |
| [Contagious Interview Wallet Module Browser Relaunch By Node.js](pr-6721/rules-emerging-threats/2026/TA/Contagious-Interview/proc_creation_win_mal_contagious_interview_mmc_browser_relaunch.kql) | new rule | high |

## [#6707](https://github.com/SigmaHQ/sigma/pull/6707) PowerShell Logging Policy Weakened Via Invalid Registry Value Or Redirect

| Rule | Change | Level |
|---|---|---|
| [PowerShell Logging Policy Weakened Via Invalid Registry Value Or Redirect](pr-6707/rules/windows/registry/registry_set/registry_set_powershell_logging_policy_weakened.kql) | new rule | high |

## [#6696](https://github.com/SigmaHQ/sigma/pull/6696) Fix '-Encoding' filter evasion in proc_creation_win_powershell_encode

| Rule | Change | Level |
|---|---|---|
| [Suspicious Execution of Powershell with Base64](pr-6696/rules/windows/process_creation/proc_creation_win_powershell_encode.kql) | update to existing rule | medium |

## [#6693](https://github.com/SigmaHQ/sigma/pull/6693) new: zimbra CVE-2026-73570 exploit rules

| Rule | Change | Level |
|---|---|---|
| [Zimbra CVE-2026-73570 Swatchdog SNMP Service Field Command Injection](pr-6693/rules-emerging-threats/2026/Exploits/CVE-2026-73570/proc_creation_lnx_exploit_cve_2026_73570_zimbra_swatchdog_command_injection.kql) | new rule | critical |
| [Zimbra CVE-2026-73570 Payload Execution via Swatchdog Shell](pr-6693/rules-emerging-threats/2026/Exploits/CVE-2026-73570/proc_creation_lnx_exploit_cve_2026_73570_zimbra_swatchdog_non_snmptrap_child.kql) | new rule | high |

## [#6691](https://github.com/SigmaHQ/sigma/pull/6691) new: Potential Kerberos Credential Cache File Access Or Theft

| Rule | Change | Level |
|---|---|---|
| [Potential Kerberos Credential Cache File Access Or Theft](pr-6691/rules/linux/process_creation/proc_creation_lnx_kerberos_ccache_file_access.kql) | new rule | medium |

## [#6688](https://github.com/SigmaHQ/sigma/pull/6688) Add SquidDoor renamed-cdb detection rule (experimental, with regression tests)

| Rule | Change | Level |
|---|---|---|
| [SquidDoor - Renamed CDB (fontdrvhost.exe) Executing config.ini Script](pr-6688/rules/windows/process_creation/proc_creation_win_squidoor_cdb_script_execution.kql) | new rule | medium |

## [#6687](https://github.com/SigmaHQ/sigma/pull/6687) chore: fix typos in two rule texts

| Rule | Change | Level |
|---|---|---|
| [Network Connection Initiated From Users\Public Folder](pr-6687/rules-threat-hunting/windows/network_connection/net_connection_win_susp_initaited_public_folder.kql) | update to existing rule | medium |

## [#6674](https://github.com/SigmaHQ/sigma/pull/6674) new: Potential Proxy Execution Via Change.EXE

| Rule | Change | Level |
|---|---|---|
| [Potential Proxy Execution Via Change.EXE](pr-6674/rules/windows/process_creation/proc_creation_win_change_proxy_execution.kql) | new rule | high |

## [#6669](https://github.com/SigmaHQ/sigma/pull/6669) fix: catastrophic backtracking in three Invoke-Obfuscation VAR+ Launcher rules

| Rule | Change | Level |
|---|---|---|
| [Invoke-Obfuscation VAR+ Launcher](pr-6669/rules/windows/process_creation/proc_creation_win_hktl_invoke_obfuscation_var.kql) | update to existing rule | high |

## [#6667](https://github.com/SigmaHQ/sigma/pull/6667) new: DRV File Created In User AppData Folder

| Rule | Change | Level |
|---|---|---|
| [DRV File Created In User AppData Folder](pr-6667/rules/windows/file/file_event/file_event_win_susp_drv_file_creation_appdata.kql) | new rule | medium |

## [#6666](https://github.com/SigmaHQ/sigma/pull/6666) new: Inno Setup Uninstaller Created In Windows Root Folder

| Rule | Change | Level |
|---|---|---|
| [Inno Setup Uninstaller Created In Windows Root Folder](pr-6666/rules/windows/file/file_event/file_event_win_susp_inno_setup_uninstaller_windows_root.kql) | new rule | medium |

## [#6659](https://github.com/SigmaHQ/sigma/pull/6659) new: Transparent Tribe (APT36) PcDirvs loader, public core HTA and Crimson RAT runner

| Rule | Change | Level |
|---|---|---|
| [Transparent Tribe PcDirvs Loader File Creation](pr-6659/rules-emerging-threats/2025/TA/Transparent-Tribe/file_event_win_apt_transparent_tribe_pcdirvs_loader.kql) | new rule | high |
| [Transparent Tribe HTA Dropped In Public Core Folder](pr-6659/rules-emerging-threats/2025/TA/Transparent-Tribe/file_event_win_apt_transparent_tribe_public_core_hta.kql) | new rule | high |
| [Transparent Tribe Crimson RAT Batch Runner Execution](pr-6659/rules-emerging-threats/2026/TA/Transparent-Tribe/proc_creation_win_apt_transparent_tribe_crimson_rat_runner.kql) | new rule | high |

## [#6650](https://github.com/SigmaHQ/sigma/pull/6650) Real firas patch 2

| Rule | Change | Level |
|---|---|---|
| [Potential Binary Proxy Execution Via DbgSrv.EXE](pr-6650/rules/windows/process_creation/proc_creation_win_lolbin_dbgsrv.kql) | new rule | medium |

## [#6648](https://github.com/SigmaHQ/sigma/pull/6648) new: Potential Python Startup Hook Customize File Created - Linux

| Rule | Change | Level |
|---|---|---|
| [Potential Python Startup Hook Customize File Created - Linux](pr-6648/rules/linux/file_event/file_event_lnx_python_startup_hook_customize_file.kql) | new rule | medium |

## [#6647](https://github.com/SigmaHQ/sigma/pull/6647) new: Potential Cloud Access Token Or Secret Retrieval Via Cloud CLI

| Rule | Change | Level |
|---|---|---|
| [Potential Cloud Access Token Or Secret Retrieval Via Cloud CLI](pr-6647/rules-threat-hunting/windows/process_creation/proc_creation_win_cloud_cli_token_and_secret_retrieval.kql) | new rule | medium |

## [#6646](https://github.com/SigmaHQ/sigma/pull/6646) update: Python Path Configuration File Creation - Windows - match .pth in any site-packages directory

| Rule | Change | Level |
|---|---|---|
| [Python Path Configuration File Creation - Windows](pr-6646/rules-threat-hunting/windows/file/file_event/file_event_win_python_path_configuration_files.kql) | update to existing rule | medium |

## [#6643](https://github.com/SigmaHQ/sigma/pull/6643) new: Potential Cloud Instance Metadata Credential Or Token Request Via CLI - Linux

| Rule | Change | Level |
|---|---|---|
| [Potential Cloud Instance Metadata Credential Or Token Request Via CLI - Linux](pr-6643/rules/linux/process_creation/proc_creation_lnx_cloud_imds_credential_request.kql) | new rule | medium |

## [#6641](https://github.com/SigmaHQ/sigma/pull/6641) chore: use en-us Microsoft Learn links in rule references

| Rule | Change | Level |
|---|---|---|
| [Potential Secure Deletion with SDelete](pr-6641/rules/windows/builtin/security/win_security_sdelete_potential_secure_deletion.kql) | update to existing rule | medium |
| [ADExplorer Writing Complete AD Snapshot Into .dat File](pr-6641/rules/windows/file/file_event/file_event_win_sysinternals_adexplorer_dump_written.kql) | update to existing rule | medium |
| [Potentially Suspicious NTFS Symlink Behavior Modification](pr-6641/rules/windows/process_creation/proc_creation_win_fsutil_symlinkevaluation.kql) | update to existing rule | medium |
| [Computer Password Change Via Ksetup.EXE](pr-6641/rules/windows/process_creation/proc_creation_win_ksetup_password_change_computer.kql) | update to existing rule | medium |
| [Logged-On User Password Change Via Ksetup.EXE](pr-6641/rules/windows/process_creation/proc_creation_win_ksetup_password_change_user.kql) | update to existing rule | medium |
| [Suspicious Service DACL Modification Via Set-Service Cmdlet](pr-6641/rules/windows/process_creation/proc_creation_win_powershell_service_dacl_modification_set_service.kql) | update to existing rule | high |
| [Potential PowerShell Execution Policy Tampering - ProcCreation](pr-6641/rules/windows/process_creation/proc_creation_win_registry_set_unsecure_powershell_policy.kql) | update to existing rule | high |
| [Active Directory Database Snapshot Via ADExplorer](pr-6641/rules/windows/process_creation/proc_creation_win_sysinternals_adexplorer_execution.kql) | update to existing rule | medium |
| [Suspicious Active Directory Database Snapshot Via ADExplorer](pr-6641/rules/windows/process_creation/proc_creation_win_sysinternals_adexplorer_susp_execution.kql) | update to existing rule | high |

## [#6638](https://github.com/SigmaHQ/sigma/pull/6638) New Rule: Uncommon Child Process Of WFMFormat.EXE

| Rule | Change | Level |
|---|---|---|
| [Uncommon Child Process Of WFMFormat.EXE](pr-6638/rules/windows/process_creation/proc_creation_win_wfmformat_uncommon_child_process.kql) | new rule | medium |

## [#6637](https://github.com/SigmaHQ/sigma/pull/6637) New Rule: Arbitrary File Copy Via Dtutil.EXE

| Rule | Change | Level |
|---|---|---|
| [Arbitrary File Copy Via Dtutil.EXE](pr-6637/rules/windows/process_creation/proc_creation_win_dtutil_file_copy.kql) | new rule | medium |

## [#6632](https://github.com/SigmaHQ/sigma/pull/6632) new: Cloud Instance Metadata API Query for Credential Theft (T1552.005)

| Rule | Change | Level |
|---|---|---|
| [Cloud Instance Metadata API Query for Credential Theft](pr-6632/rules/linux/process_creation/proc_creation_lnx_cloud_imds_credential_theft.kql) | new rule | medium |

## [#6631](https://github.com/SigmaHQ/sigma/pull/6631) fix(rules): replace unreachable Lab52 reference URL in proc_creation_win_powershell_download_patterns.yml

| Rule | Change | Level |
|---|---|---|
| [PowerShell Download Pattern](pr-6631/rules/windows/process_creation/proc_creation_win_powershell_download_patterns.kql) | update to existing rule | medium |

## [#6629](https://github.com/SigmaHQ/sigma/pull/6629) new: Suspicious QoS Policy Throttling Security Product Network Traffic

| Rule | Change | Level |
|---|---|---|
| [Suspicious QoS Policy Throttling Security Product Network Traffic](pr-6629/rules/windows/process_creation/proc_creation_win_powershell_netqospolicy_throttle_security_product.kql) | new rule | high |

## [#6627](https://github.com/SigmaHQ/sigma/pull/6627) new: Suspicious Svchost Lookalike Process Name Execution

| Rule | Change | Level |
|---|---|---|
| [Suspicious Svchost Lookalike Process Name Execution](pr-6627/rules/windows/process_creation/proc_creation_win_susp_svchost_lookalike_name.kql) | new rule | high |

## [#6626](https://github.com/SigmaHQ/sigma/pull/6626) new: Suspicious Renamed MSBuild Execution

| Rule | Change | Level |
|---|---|---|
| [Suspicious Renamed MSBuild Execution](pr-6626/rules/windows/process_creation/proc_creation_win_renamed_msbuild.kql) | new rule | high |

## [#6624](https://github.com/SigmaHQ/sigma/pull/6624) new: Suspicious LSA Protection Downgrade Via RunAsPPL Registry Value

| Rule | Change | Level |
|---|---|---|
| [Suspicious LSA Protection Downgrade Via RunAsPPL Registry Value](pr-6624/rules/windows/registry/registry_set/registry_set_lsa_ppl_protection_disabled.kql) | new rule | high |

## [#6620](https://github.com/SigmaHQ/sigma/pull/6620) fix: restore the missing ProgramData quote in two autorun rules

| Rule | Change | Level |
|---|---|---|
| [Suspicious Autorun Registry Modified via WMI](pr-6620/rules/windows/process_creation/proc_creation_win_autorun_registry_modified_via_wmic.kql) | update to existing rule | high |
| [New RUN Key Pointing to Suspicious Folder](pr-6620/rules/windows/registry/registry_set/registry_set_susp_run_key_img_folder.kql) | update to existing rule | high |

## [#6617](https://github.com/SigmaHQ/sigma/pull/6617) fix: UAC Bypass via Sdclt - also match the user classes hive written as <SID>_Classes

| Rule | Change | Level |
|---|---|---|
| [UAC Bypass via Sdclt](pr-6617/rules/windows/registry/registry_set/registry_set_uac_bypass_sdclt.kql) | update to existing rule | high |

## [#6615](https://github.com/SigmaHQ/sigma/pull/6615) New: ScreenConnect Client Spawns Script Host / Run Key Set To Launch VBScript

| Rule | Change | Level |
|---|---|---|
| [Remote Access Tool - ScreenConnect Client Spawns Script Host](pr-6615/rules/windows/process_creation/proc_creation_win_remote_access_tools_screenconnect_susp_child_script_host.kql) | new rule | high |
| [Run Key Set To Launch VBScript Via Script Host](pr-6615/rules/windows/registry/registry_set/registry_set_persistence_run_key_vbscript.kql) | new rule | medium |

## [#6608](https://github.com/SigmaHQ/sigma/pull/6608) new: HackTool - GodPotato Execution

| Rule | Change | Level |
|---|---|---|
| [HackTool - GodPotato Execution](pr-6608/rules/windows/process_creation/proc_creation_win_hktl_godpotato.kql) | new rule | high |

## [#6605](https://github.com/SigmaHQ/sigma/pull/6605) New rule: Potential Systemd Credential Exposure Via Temporary Directory

| Rule | Change | Level |
|---|---|---|
| [Potential Systemd Credential Exposure Via Temporary Directory](pr-6605/rules/linux/process_creation/proc_creation_lnx_systemd_creds_decrypt_tmp.kql) | new rule | medium |

## [#6600](https://github.com/SigmaHQ/sigma/pull/6600) fix: dead values in LiveKD, dead drop resolver and malicious cmdlet rules

| Rule | Change | Level |
|---|---|---|
| [LiveKD Driver Creation](pr-6600/rules/windows/file/file_event/file_event_win_sysinternals_livekd_driver.kql) | update to existing rule | medium |
| [LiveKD Driver Creation By Uncommon Process](pr-6600/rules/windows/file/file_event/file_event_win_sysinternals_livekd_driver_susp_creation.kql) | update to existing rule | high |
| [New Connection Initiated To Potential Dead Drop Resolver Domain](pr-6600/rules/windows/network_connection/net_connection_win_domain_dead_drop_resolvers.kql) | update to existing rule | high |
| [Malicious PowerShell Commandlets - ProcessCreation](pr-6600/rules/windows/process_creation/proc_creation_win_powershell_malicious_cmdlets.kql) | update to existing rule | high |

## [#6597](https://github.com/SigmaHQ/sigma/pull/6597) fix: Potentially Suspicious PowerShell Child Processes - remove dead wmic filter value

| Rule | Change | Level |
|---|---|---|
| [Potentially Suspicious PowerShell Child Processes](pr-6597/rules-threat-hunting/windows/process_creation/proc_creation_win_powershell_susp_child_processes.kql) | update to existing rule | medium |

## [#6595](https://github.com/SigmaHQ/sigma/pull/6595) Add detection rules for T1564.007 VBA Stomping

| Rule | Change | Level |
|---|---|---|
| [Suspicious VbaProject.Bin File Creation](pr-6595/rules/windows/file/file_event/file_event_win_susp_vba_project_creation.kql) | new rule | medium |
| [HackTool - EvilClippy Execution](pr-6595/rules/windows/process_creation/proc_creation_win_hktl_evilclippy.kql) | new rule | high |

## [#6592](https://github.com/SigmaHQ/sigma/pull/6592) New rule: Potential Data Exfiltration To Chat Service Webhook Via CommandLine

| Rule | Change | Level |
|---|---|---|
| [Potential Data Exfiltration To Chat Service Webhook Via CommandLine](pr-6592/rules/windows/process_creation/proc_creation_win_susp_chat_webhook_exfiltration.kql) | new rule | medium |

## [#6589](https://github.com/SigmaHQ/sigma/pull/6589) New rule: Potential Process Masquerading via Invisible Zero-Width Unicode in Image Path

| Rule | Change | Level |
|---|---|---|
| [Potential Process Masquerading via Invisible Zero-Width Unicode in Image Path](pr-6589/rules/windows/process_creation/proc_creation_win_susp_image_zero_width_unicode.kql) | new rule | medium |

## [#6588](https://github.com/SigmaHQ/sigma/pull/6588) New rule: Potential Driver Signature Enforcement Weakening Via Bcdedit.EXE

| Rule | Change | Level |
|---|---|---|
| [Potential Driver Signature Enforcement Weakening Via Bcdedit.EXE](pr-6588/rules/windows/process_creation/proc_creation_win_bcdedit_disable_driver_signature_enforcement.kql) | new rule | medium |

## [#6587](https://github.com/SigmaHQ/sigma/pull/6587) New rule: Potential Print Processor DLL Registration Via Registry

| Rule | Change | Level |
|---|---|---|
| [Potential Print Processor DLL Registration Via Registry](pr-6587/rules/windows/registry/registry_set/registry_set_persistence_print_processor.kql) | new rule | medium |

## [#6586](https://github.com/SigmaHQ/sigma/pull/6586) new: Ntprint.EXE Execution From Non-Default Location

| Rule | Change | Level |
|---|---|---|
| [Ntprint.EXE Execution From Non-Default Location](pr-6586/rules/windows/process_creation/proc_creation_win_ntprint_execution_non_default_location.kql) | new rule | high |

## [#6584](https://github.com/SigmaHQ/sigma/pull/6584) new: Fake Plugin Catalogue Campaign Indicators (PluginDex, AnyPlugins)

| Rule | Change | Level |
|---|---|---|
| [Fake Plugin Catalogue - AutoIt3 Interpreter Started By gVim](pr-6584/rules-emerging-threats/2026/Malware/Fake-Plugin-Catalogues/proc_creation_win_malware_fake_plugin_autoit3_spawned_by_gvim.kql) | new rule | high |
| [Fake Plugin Catalogue - AutoIt3 Interpreter Starting Itself Without Script](pr-6584/rules-emerging-threats/2026/Malware/Fake-Plugin-Catalogues/proc_creation_win_malware_fake_plugin_autoit3_spawns_autoit3_no_args.kql) | new rule | medium |
| [Fake Plugin Catalogue - Chrome Started By AutoIt3 Interpreter](pr-6584/rules-emerging-threats/2026/Malware/Fake-Plugin-Catalogues/proc_creation_win_malware_fake_plugin_autoit3_spawns_chrome.kql) | new rule | medium |
| [Fake Plugin Catalogue - Defender Exclusion On Fake ProgramData Windows Folder](pr-6584/rules-emerging-threats/2026/Malware/Fake-Plugin-Catalogues/proc_creation_win_malware_fake_plugin_defender_exclusion_fake_programdata.kql) | new rule | high |
| [Fake Plugin Catalogue - Deno Evaluating Base64 Decoded Code](pr-6584/rules-emerging-threats/2026/Malware/Fake-Plugin-Catalogues/proc_creation_win_malware_fake_plugin_deno_eval_atob.kql) | new rule | medium |
| [Fake Plugin Catalogue - WinGup Updater Spawning PowerShell Defender Exclusion](pr-6584/rules-emerging-threats/2026/Malware/Fake-Plugin-Catalogues/proc_creation_win_malware_fake_plugin_wingup_defender_exclusion.kql) | new rule | high |
| [Fake Plugin Catalogue - Value System Set Under HKCU EventSystem Key](pr-6584/rules-emerging-threats/2026/Malware/Fake-Plugin-Catalogues/registry_set_malware_fake_plugin_eventsystem_system_value.kql) | new rule | medium |
| [Fake Plugin Catalogue - Run Key Value Launching Deno Eval](pr-6584/rules-emerging-threats/2026/Malware/Fake-Plugin-Catalogues/registry_set_malware_fake_plugin_run_key_deno_eval.kql) | new rule | high |

## [#6581](https://github.com/SigmaHQ/sigma/pull/6581) Add AD CS / ESC coverage-gap detections (14 rules)

| Rule | Change | Level |
|---|---|---|
| [Suspicious ADCS CA Configuration Weakened Via Certutil.EXE](pr-6581/rules/windows/process_creation/proc_creation_win_certutil_adcs_insecure_ca_config.kql) | new rule | high |
| [Potential ADCS CA Security Configuration Tampering](pr-6581/rules/windows/registry/registry_set/registry_set_adcs_ca_policy_flags_modified.kql) | new rule | medium |
| [Suspicious Weak Certificate Mapping Enabled On Domain Controller](pr-6581/rules/windows/registry/registry_set/registry_set_dc_weak_certificate_mapping.kql) | new rule | high |

## [#6578](https://github.com/SigmaHQ/sigma/pull/6578) chore: workflow - update pySigma-validators-sigmahq to 0.30

| Rule | Change | Level |
|---|---|---|
| [TanStack Supply-Chain Attack Execution Indicators - Linux](pr-6578/rules-emerging-threats/2026/Malware/TanStack-Supply-Chain/proc_creation_lnx_malware_tanstack_supply_chain.kql) | update to existing rule | high |
| [TanStack Supply-Chain Attack Execution Indicators - Windows](pr-6578/rules-emerging-threats/2026/Malware/TanStack-Supply-Chain/proc_creation_win_malware_tanstack_supply_chain.kql) | update to existing rule | high |
| [Terminate Linux Process Via Kill](pr-6578/rules-threat-hunting/linux/process_creation/proc_creation_lnx_susp_process_termination_via_kill.kql) | update to existing rule | medium |
| [Group Has Been Deleted Via Groupdel](pr-6578/rules/linux/process_creation/proc_creation_lnx_groupdel.kql) | update to existing rule | medium |
| [HackTool - Mimikatz Kirbi File Creation](pr-6578/rules/windows/file/file_event/file_event_win_hktl_mimikatz_files.kql) | update to existing rule | critical |
| [Suspicious Non-Browser Network Communication With Google API](pr-6578/rules/windows/network_connection/net_connection_win_domain_google_api_non_browser_access.kql) | update to existing rule | medium |
| [Uncommon  Assistive Technology Applications Execution Via AtBroker.EXE](pr-6578/rules/windows/process_creation/proc_creation_win_atbroker_uncommon_ats_execution.kql) | update to existing rule | medium |
| [Audit Policy Tampering Via NT Resource Kit Auditpol](pr-6578/rules/windows/process_creation/proc_creation_win_auditpol_nt_resource_kit_usage.kql) | update to existing rule | high |
| [Audit Policy Tampering Via Auditpol](pr-6578/rules/windows/process_creation/proc_creation_win_auditpol_susp_execution.kql) | update to existing rule | high |
| [Cmd Launched with Hidden Start Flags to Suspicious Targets](pr-6578/rules/windows/process_creation/proc_creation_win_cmd_launched_with_hidden_start_flag.kql) | update to existing rule | medium |
| [Suspicious Ping/Del Command Combination](pr-6578/rules/windows/process_creation/proc_creation_win_cmd_ping_del_combined_execution.kql) | update to existing rule | high |
| [HackTool - Hydra Password Bruteforce Execution](pr-6578/rules/windows/process_creation/proc_creation_win_hktl_hydra.kql) | update to existing rule | high |
| [Invoke-Obfuscation CLIP+ Launcher](pr-6578/rules/windows/process_creation/proc_creation_win_hktl_invoke_obfuscation_clip.kql) | update to existing rule | high |
| [Invoke-Obfuscation STDIN+ Launcher](pr-6578/rules/windows/process_creation/proc_creation_win_hktl_invoke_obfuscation_stdin.kql) | update to existing rule | high |
| [Attempts of Kerberos Coercion Via DNS SPN Spoofing](pr-6578/rules/windows/process_creation/proc_creation_win_kerberos_coercion_via_dns_spn_spoofing.kql) | update to existing rule | high |
| [Obfuscated PowerShell MSI Install via WindowsInstaller COM](pr-6578/rules/windows/process_creation/proc_creation_win_powershell_comobject_msi.kql) | update to existing rule | high |
| [Disable Windows Defender AV Security Monitoring](pr-6578/rules/windows/process_creation/proc_creation_win_powershell_disable_defender_av_security_monitoring.kql) | update to existing rule | high |
| [PUA - Suspicious ActiveDirectory Enumeration Via AdFind.EXE](pr-6578/rules/windows/process_creation/proc_creation_win_pua_adfind_enumeration.kql) | update to existing rule | high |
| [PUA - AdFind Suspicious Execution](pr-6578/rules/windows/process_creation/proc_creation_win_pua_adfind_susp_usage.kql) | update to existing rule | high |
| [PUA - Memory Dump Mount Via MemProcFS](pr-6578/rules/windows/process_creation/proc_creation_win_pua_memprocfs.kql) | update to existing rule | high |
| [Disabling Windows Defender WMI Autologger Session via Reg.exe](pr-6578/rules/windows/process_creation/proc_creation_win_reg_disable_defender_wmi_autologger.kql) | update to existing rule | high |
| [Bad Opsec Defaults Sacrificial Processes With Improper Arguments](pr-6578/rules/windows/process_creation/proc_creation_win_susp_bad_opsec_sacrificial_processes.kql) | update to existing rule | high |
| [Suspicious Explorer Process with Whitespace Padding - ClickFix/FileFix](pr-6578/rules/windows/process_creation/proc_creation_win_susp_clickfix_filefix_whitespace_padding.kql) | update to existing rule | high |
| [Taskkill Symantec Endpoint Protection](pr-6578/rules/windows/process_creation/proc_creation_win_taskkill_sep.kql) | update to existing rule | high |
| [Suspicious Vsls-Agent Command With AgentExtensionPath Load](pr-6578/rules/windows/process_creation/proc_creation_win_vslsagent_agentextensionpath_load.kql) | update to existing rule | medium |
| [Suspicious Space Characters in RunMRU Registry Path - ClickFix](pr-6578/rules/windows/registry/registry_set/registry_set_susp_runmru_space_character.kql) | update to existing rule | high |
| [Suspicious Shell Open Command Registry Modification](pr-6578/rules/windows/registry/registry_set/registry_set_susp_shell_open_keys_modification_patterns.kql) | update to existing rule | medium |
| [Suspicious Space Characters in TypedPaths Registry Path - FileFix](pr-6578/rules/windows/registry/registry_set/registry_set_susp_typedpaths_space_characters.kql) | update to existing rule | high |

## [#6574](https://github.com/SigmaHQ/sigma/pull/6574) chore: add regression test for Suspicious Eventlog Clearing or Configuration Change Activity

| Rule | Change | Level |
|---|---|---|
| [Suspicious Eventlog Clearing or Configuration Change Activity](pr-6574/rules/windows/process_creation/proc_creation_win_susp_eventlog_clear.kql) | update to existing rule | high |

## [#6568](https://github.com/SigmaHQ/sigma/pull/6568) Add Contagious Interview TCP Backdoor Rules

| Rule | Change | Level |
|---|---|---|
| [Contagious Interview TCP Backdoor Lock File Creation](pr-6568/rules-emerging-threats/2026/TA/Contagious-Interview/file_event_win_mal_contagious_interview_tcp_backdoor_lock_file.kql) | new rule | high |
| [Contagious Interview TCP Backdoor Detached Command Execution](pr-6568/rules-emerging-threats/2026/TA/Contagious-Interview/proc_creation_win_mal_contagious_interview_tcp_backdoor_exec.kql) | new rule | medium |

## [#6564](https://github.com/SigmaHQ/sigma/pull/6564) New rules for AI coding agent CLI abuse (Claude Code, Codex CLI)

| Rule | Change | Level |
|---|---|---|
| [AI Coding Agent Settings File Created By Uncommon Process](pr-6564/rules/windows/file/file_event/file_event_win_ai_agent_config_created_by_uncommon_process.kql) | new rule | medium |
| [AI Coding Agent CLI Execution With Permission or Sandbox Bypass](pr-6564/rules/windows/process_creation/proc_creation_win_ai_agent_cli_permission_bypass.kql) | new rule | medium |
| [Scheduled Task Creation Running AI Coding Agent CLI](pr-6564/rules/windows/process_creation/proc_creation_win_schtasks_create_ai_agent_cli.kql) | new rule | medium |

## [#6557](https://github.com/SigmaHQ/sigma/pull/6557) Add Entroprism AIP self-built detection rules (6 rules)

| Rule | Change | Level |
|---|---|---|
| [AMSI Bypass (patch amsi.dll AmsiScanBuffer / reflection unload)](pr-6557/rules/windows/process_creation/amsi_bypass_patch_amsi.dll_amsiscanbuffer__reflection_unload.kql) | new rule | high |
| [ETW Tampering (disable event tracing / unhook ntdll)](pr-6557/rules/windows/process_creation/etw_tampering_disable_event_tracing__unhook_ntdll.kql) | new rule | high |
| [Sandbox / Virtualization Environment Detection](pr-6557/rules/windows/process_creation/sandbox__virtualization_environment_detection.kql) | new rule | medium |

## [#6543](https://github.com/SigmaHQ/sigma/pull/6543) Update macOS launchctl rule to cover the bootstrap verb

| Rule | Change | Level |
|---|---|---|
| [Launch Agent/Daemon Execution Via Launchctl](pr-6543/rules/macos/process_creation/proc_creation_macos_launchctl_execution.kql) | update to existing rule | medium |

## [#6542](https://github.com/SigmaHQ/sigma/pull/6542) Add Linux rule: Potential Shell Or Command Execution Via Tar

| Rule | Change | Level |
|---|---|---|
| [Suspicious Child Process Spawned By Tar](pr-6542/rules/linux/process_creation/proc_creation_lnx_susp_tar_children.kql) | new rule | high |
| [Command Execution Attempt via Tar - Linux](pr-6542/rules/linux/process_creation/proc_creation_lnx_tar_cmd_execution.kql) | new rule | medium |

## [#6540](https://github.com/SigmaHQ/sigma/pull/6540) Sigma: PavinLoader fake-driver MSI campaign (MSBuild from %LOCALAPPDATA%, MSBUILDENABLEALLPROPERTYFUNCTIONS, fake dllhost/taskhostw tasks, m

| Rule | Change | Level |
|---|---|---|
| [Scheduled Task Files Masquerading as System Binaries (dllhost/taskhostw)](pr-6540/rules/windows/file_event/file_event_win_schtask_files_dllhost_taskhostw.kql) | new rule | high |
| [cmd.exe Command Line Referencing the MSBuild Property-Function Escape Variable](pr-6540/rules/windows/process_creation/proc_creation_win_cmd_msbuildenableallpropertyfunctions.kql) | new rule | high |
| [MSBuild.exe Execution from User-Writable Directory via cmd.exe](pr-6540/rules/windows/process_creation/proc_creation_win_msbuild_user_writable_path_cmd_parent.kql) | new rule | medium |
| [msiexec.exe Spawning cmd.exe to Start an LNK File](pr-6540/rules/windows/process_creation/proc_creation_win_msiexec_spawns_cmd_start_lnk.kql) | new rule | high |

## [#6538](https://github.com/SigmaHQ/sigma/pull/6538) New Rule: Potential Ingress Tool Transfer Via ECMangen.EXE

| Rule | Change | Level |
|---|---|---|
| [Potential Ingress Tool Transfer Via ECMangen.EXE](pr-6538/rules/windows/process_creation/proc_creation_win_ecmangen_ingress_tool_transfer.kql) | new rule | medium |

## [#6537](https://github.com/SigmaHQ/sigma/pull/6537) new: Potential Child Process from Node.js or Bun - Node2Shell (CVE-2026-111497)

| Rule | Change | Level |
|---|---|---|
| [Potential Child Process from Node.js or Bun - Node2Shell - Linux](pr-6537/rules-emerging-threats/2026/Exploits/CVE-2026-111497/proc_creation_lnx_exploit_cve_2026_111497_node2shell_child_process.kql) | new rule | medium |
| [Potential Child Process from Node.js or Bun - Node2Shell - Windows](pr-6537/rules-emerging-threats/2026/Exploits/CVE-2026-111497/proc_creation_win_exploit_cve_2026_111497_node2shell_child_process.kql) | new rule | medium |

## [#6535](https://github.com/SigmaHQ/sigma/pull/6535) Add Fax service configuration detection and regression tests

| Rule | Change | Level |
|---|---|---|
| [Fax Service Binary Path Modified via Sc.exe](pr-6535/rules/windows/process_creation/proc_creation_win_fax_service_config_sc.kql) | new rule | high |
| [Fax Service ImagePath Modified to PowerShell](pr-6535/rules/windows/registry/registry_set/registry_set_win_fax_service_imagepath_powershell.kql) | new rule | high |

## [#6531](https://github.com/SigmaHQ/sigma/pull/6531) Detect yootheme pro CVE 2026 102785

| Rule | Change | Level |
|---|---|---|
| [YOOtheme Pro Suspicious Webshell Creation](pr-6531/rules/linux/file_event/file_event_lnx_yootheme_pro_webshell_creation.kql) | new rule | high |
| [YOOtheme Pro Webshell Suspicious Command Execution](pr-6531/rules/windows/process_creation/proc_creation_win_webshell_command_execution_yootheme.kql) | new rule | high |

## [#6530](https://github.com/SigmaHQ/sigma/pull/6530) Add rules for proxy execution via Ntsd, PIX and UE-V AppLauncher

| Rule | Change | Level |
|---|---|---|
| [Suspicious Child Process Of Ntsd.EXE](pr-6530/rules/windows/process_creation/proc_creation_win_ntsd_susp_child_process.kql) | new rule | medium |
| [Suspicious Child Process Of PIX Engine Host](pr-6530/rules/windows/process_creation/proc_creation_win_pix_enginehost_susp_child_process.kql) | new rule | medium |
| [Suspicious Child Process Of UE-V AppLauncher](pr-6530/rules/windows/process_creation/proc_creation_win_uev_applauncher_susp_child_process.kql) | new rule | medium |

## [#6529](https://github.com/SigmaHQ/sigma/pull/6529) new: Chmod Recursive World-Writable Mode on System Directories

| Rule | Change | Level |
|---|---|---|
| [Chmod Recursive World-Writable Mode on System Directories](pr-6529/rules/linux/process_creation/proc_creation_lnx_chmod_recursive_world_writable_system_dirs.kql) | new rule | high |

## [#6526](https://github.com/SigmaHQ/sigma/pull/6526) fix: Suspicious Rundll32 Execution With Image Extension - filter the WebDAV client (davclnt.dll,DavSetCookie)

| Rule | Change | Level |
|---|---|---|
| [Suspicious Rundll32 Execution With Image Extension](pr-6526/rules/windows/process_creation/proc_creation_win_rundll32_susp_execution_with_image_extension.kql) | update to existing rule | high |

## [#6525](https://github.com/SigmaHQ/sigma/pull/6525) Add detection rules for LiteLLM 1.107.0 cook.pth supply-chain compromise

| Rule | Change | Level |
|---|---|---|
| [Suspicious LiteLLM Python Startup Hook File Creation](pr-6525/rules/windows/file/file_event/file_event_win_litellm_cook_pth_creation.kql) | new rule | high |
| [Python Process Spawning Windows Discovery Utilities](pr-6525/rules/windows/process_creation/proc_creation_win_litellm_python_discovery_utils.kql) | new rule | medium |

## [#6521](https://github.com/SigmaHQ/sigma/pull/6521) fix: Suspicious Run Key from Download - filter installers registering their Program Files app, and key create/delete events

| Rule | Change | Level |
|---|---|---|
| [Suspicious Run Key from Download](pr-6521/rules/windows/registry/registry_event/registry_event_susp_download_run_key.kql) | update to existing rule | high |

## [#6519](https://github.com/SigmaHQ/sigma/pull/6519) new: Systemd Generator Created

| Rule | Change | Level |
|---|---|---|
| [Systemd Generator Created](pr-6519/rules/linux/file_event/file_event_lnx_persistence_systemd_generator_created.kql) | new rule | medium |

## [#6508](https://github.com/SigmaHQ/sigma/pull/6508) Add Windows rules for T1547.012 Print Processors persistence

| Rule | Change | Level |
|---|---|---|
| [Drop Binaries Into Print Processor Directory](pr-6508/rules/windows/file/file_event/file_event_win_susp_print_processor_folder_drop.kql) | new rule | high |
| [Potential Print Processor Persistence Via Registry](pr-6508/rules/windows/registry/registry_set/registry_set_win_print_processor_persistence.kql) | new rule | high |

## [#6503](https://github.com/SigmaHQ/sigma/pull/6503) new: LiteLLM PyPI Compromise Indicators (1.107.0)

| Rule | Change | Level |
|---|---|---|
| [LiteLLM PyPI Compromise File Creation Indicators - Linux](pr-6503/rules-emerging-threats/2026/Malware/LiteLLM-PyPI-Compromise/file_event_lnx_malware_litellm_pypi_compromise.kql) | new rule | high |
| [LiteLLM PyPI Compromise File Creation Indicators - MacOS](pr-6503/rules-emerging-threats/2026/Malware/LiteLLM-PyPI-Compromise/file_event_macos_malware_litellm_pypi_compromise.kql) | new rule | high |
| [LiteLLM PyPI Compromise File Creation Indicators - Windows](pr-6503/rules-emerging-threats/2026/Malware/LiteLLM-PyPI-Compromise/file_event_win_malware_litellm_pypi_compromise.kql) | new rule | high |

## [#6502](https://github.com/SigmaHQ/sigma/pull/6502) Add Radmin DLL sideloading detection rule

| Rule | Change | Level |
|---|---|---|
| [Potential Radmin DLL Sideloading From User AppData](pr-6502/rules/windows/image_load/image_load_side_load_radmin_dll.kql) | new rule | high |

## [#6495](https://github.com/SigmaHQ/sigma/pull/6495) Fix `Apache Spark Shell Command Injection` rules - bash Image filter and CVE number

| Rule | Change | Level |
|---|---|---|
| [Apache Spark Shell Command Injection - ProcessCreation](pr-6495/rules-emerging-threats/2022/Exploits/CVE-2022-33891/proc_creation_lnx_exploit_cve_2022_33891_spark_shell_command_injection.kql) | update to existing rule | high |

## [#6494](https://github.com/SigmaHQ/sigma/pull/6494) fix: CMSTP App Paths Registry Key Modification and Uncommon Svchost Parent Process FPs

| Rule | Change | Level |
|---|---|---|
| [Uncommon Svchost Parent Process](pr-6494/rules/windows/process_creation/proc_creation_win_svchost_uncommon_parent_process.kql) | update to existing rule | medium |
| [CMSTP App Paths Registry Key Modification](pr-6494/rules/windows/registry/registry_event/registry_event_cmstp_execution_by_registry.kql) | update to existing rule | high |

## [#6484](https://github.com/SigmaHQ/sigma/pull/6484) new: ClickFix Operation String in Registry

| Rule | Change | Level |
|---|---|---|
| [ClickFix File Operation](pr-6484/rules/windows/registry/registry_set/registry_set_clickfix_op.kql) | new rule | medium |

## [#6479](https://github.com/SigmaHQ/sigma/pull/6479) new: Nsenter Escape to Host Namespace (T1611)

| Rule | Change | Level |
|---|---|---|
| [Nsenter Escape to Host Namespace](pr-6479/rules/linux/process_creation/proc_creation_lnx_nsenter_container_escape.kql) | new rule | high |

## [#6476](https://github.com/SigmaHQ/sigma/pull/6476) Add SLAPSHOT/WHIPSHOT implant detection rules for CVE-2026-88771/88772

| Rule | Change | Level |
|---|---|---|
| [SLAPSHOT/WHIPSHOT Implant File Creation](pr-6476/rules-emerging-threats/2026/Exploits/SLAPSHOT-WHIPSHOT/lnx_file_slapshot_whipshot_implant_file_creation.kql) | new rule | critical |
| [SLAPSHOT Agent and Bridge Component Execution](pr-6476/rules-emerging-threats/2026/Exploits/SLAPSHOT-WHIPSHOT/lnx_proc_slapshot_whipshot_agent_execution.kql) | new rule | high |

## [#6474](https://github.com/SigmaHQ/sigma/pull/6474) new: AOMEI Backupper supply chain compromise rules

| Rule | Change | Level |
|---|---|---|
| [Suspicious Executable Created In AOMEI Backupper Tmphtml Directory](pr-6474/rules/windows/file/file_event/file_event_win_aomei_backupper_susp_exe_in_tmphtml.kql) | new rule | high |
| [Suspicious AOMEI ABNotify Child Process From Html Directory](pr-6474/rules/windows/process_creation/proc_creation_win_aomei_abnotify_susp_child_from_html_dir.kql) | new rule | high |

## [#6471](https://github.com/SigmaHQ/sigma/pull/6471) Sigma Regression Testing Update

| Rule | Change | Level |
|---|---|---|
| [Operation Wocao Activity](pr-6471/rules-emerging-threats/2019/TA/Operation-Wocao/proc_creation_win_apt_wocao.kql) | update to existing rule | high |
| [Potential BlackByte Ransomware Activity](pr-6471/rules-emerging-threats/2021/Malware/BlackByte/proc_creation_win_malware_blackbyte_ransomware.kql) | update to existing rule | high |
| [Blackbyte Ransomware Registry](pr-6471/rules-emerging-threats/2021/Malware/BlackByte/registry_set_win_malware_blackbyte_privesc_registry.kql) | update to existing rule | high |
| [Potential Qakbot Rundll32 Execution](pr-6471/rules-emerging-threats/2023/Malware/Qakbot/proc_creation_win_malware_qakbot_rundll32_execution.kql) | update to existing rule | high |
| [ScreenConnect - SlashAndGrab Exploitation Indicators](pr-6471/rules-emerging-threats/2024/TA/SlashAndGrab-Exploitation-In-Wild/file_event_win_apt_unknown_exploitation_indicators.kql) | update to existing rule | high |
| [Windows Suspicious Child Process from Node.js - React2Shell](pr-6471/rules-emerging-threats/2025/Exploits/CVE-2025-55182/proc_creation_win_exploit_cve_2025_55182_susp_nodejs_server_child_process.kql) | update to existing rule | high |
| [Grixba Malware Reconnaissance Activity](pr-6471/rules-emerging-threats/2025/Malware/Grixba/proc_creation_win_malware_grixba_recon.kql) | update to existing rule | high |
| [Shai-Hulud Malware Indicators - Windows](pr-6471/rules-emerging-threats/2025/Malware/Shai-Hulud/proc_creation_win_mal_shai_hulud_indicator.kql) | update to existing rule | high |
| [Shai-Hulud Malicious Bun Execution](pr-6471/rules-emerging-threats/2025/Malware/Shai-Hulud/proc_creation_win_mal_shai_hulud_malicious_node_bun_execution.kql) | update to existing rule | high |
| [Shai-Hulud 2.0 Malicious NPM Package Installation](pr-6471/rules-emerging-threats/2025/Malware/Shai-Hulud/proc_creation_win_mal_shai_hulud_malicious_npm_package_installation.kql) | update to existing rule | high |
| [Potential CVE-2026-33829 Exploitation - Windows Snipping Tool Remote File Path URI](pr-6471/rules-emerging-threats/2026/Exploits/CVE-2026-33829/proc_creation_win_exploit_cve_2026_33829.kql) | update to existing rule | high |
| [RedSun - TieringEngineService.exe Staged in RS-Prefixed Temp Dir](pr-6471/rules-emerging-threats/2026/Exploits/RedSun/file_event_win_exploit_redsun_indicators.kql) | update to existing rule | critical |
| [Suspicious Creation TXT File in User Desktop](pr-6471/rules-threat-hunting/windows/file/file_event/file_event_win_susp_desktop_txt.kql) | update to existing rule | medium |
| [WerFaultSecure Loading DbgCore or DbgHelp - EDR-Freeze](pr-6471/rules-threat-hunting/windows/image_load/image_load_win_werfaultsecure_dbgcore_dbghelp_load.kql) | update to existing rule | medium |
| [Dynamic .NET Compilation Via Csc.EXE - Hunting](pr-6471/rules-threat-hunting/windows/process_creation/proc_creation_win_csc_compilation.kql) | update to existing rule | medium |
| [Curl.EXE Execution With Custom UserAgent](pr-6471/rules-threat-hunting/windows/process_creation/proc_creation_win_curl_useragent.kql) | update to existing rule | medium |
| [Microsoft Workflow Compiler Execution](pr-6471/rules-threat-hunting/windows/process_creation/proc_creation_win_microsoft_workflow_compiler_execution.kql) | update to existing rule | medium |
| [Potentially Suspicious PowerShell Child Processes](pr-6471/rules-threat-hunting/windows/process_creation/proc_creation_win_powershell_susp_child_processes.kql) | update to existing rule | medium |
| [EventLog Query Requests By Builtin Utilities](pr-6471/rules-threat-hunting/windows/process_creation/proc_creation_win_susp_event_log_query.kql) | update to existing rule | medium |
| [Use Short Name Path in Command Line](pr-6471/rules-threat-hunting/windows/process_creation/proc_creation_win_susp_ntfs_short_name_path_use_cli.kql) | update to existing rule | medium |
| [Service Binary in User Controlled Folder](pr-6471/rules-threat-hunting/windows/registry/registry_set/registry_set_service_image_path_user_controlled_folder.kql) | update to existing rule | medium |
| [Advanced IP Scanner - File Event](pr-6471/rules/windows/file/file_event/file_event_win_advanced_ip_scanner.kql) | update to existing rule | medium |
| [Anydesk Temporary Artefact](pr-6471/rules/windows/file/file_event/file_event_win_anydesk_artefact.kql) | update to existing rule | medium |
| [EVTX Created In Uncommon Location](pr-6471/rules/windows/file/file_event/file_event_win_create_evtx_non_common_locations.kql) | update to existing rule | medium |
| [Creation Of Non-Existent System DLL](pr-6471/rules/windows/file/file_event/file_event_win_create_non_existent_dlls.kql) | update to existing rule | medium |
| [New Custom Shim Database Created](pr-6471/rules/windows/file/file_event/file_event_win_creation_new_shim_database.kql) | update to existing rule | medium |
| [Files With System DLL Name In Unsuspected Locations](pr-6471/rules/windows/file/file_event/file_event_win_creation_system_dll_files.kql) | update to existing rule | medium |
| [Files With System Process Name In Unsuspected Locations](pr-6471/rules/windows/file/file_event/file_event_win_creation_system_file.kql) | update to existing rule | medium |
| [Cred Dump Tools Dropped Files](pr-6471/rules/windows/file/file_event/file_event_win_cred_dump_tools_dropped_files.kql) | update to existing rule | high |
| [Potentially Suspicious DMP/HDMP File Creation](pr-6471/rules/windows/file/file_event/file_event_win_dump_file_susp_creation.kql) | update to existing rule | medium |
| [GoToAssist Temporary Installation Artefact](pr-6471/rules/windows/file/file_event/file_event_win_gotoopener_artefact.kql) | update to existing rule | medium |
| [HackTool - NetExec File Indicators](pr-6471/rules/windows/file/file_event/file_event_win_hktl_netexec_file_indicators.kql) | update to existing rule | high |
| [HackTool - Powerup Write Hijack DLL](pr-6471/rules/windows/file/file_event/file_event_win_hktl_powerup_dllhijacking.kql) | update to existing rule | high |
| [Installation of TeamViewer Desktop](pr-6471/rules/windows/file/file_event/file_event_win_install_teamviewer_desktop.kql) | update to existing rule | medium |
| [Potential Binary Or Script Dropper Via PowerShell](pr-6471/rules/windows/file/file_event/file_event_win_powershell_drop_binary_or_script.kql) | update to existing rule | medium |
| [Windows Shell/Scripting Application File Write to Suspicious Folder](pr-6471/rules/windows/file/file_event/file_event_win_shell_write_susp_directory.kql) | update to existing rule | high |
| [Windows Binaries Write Suspicious Extensions](pr-6471/rules/windows/file/file_event/file_event_win_shell_write_susp_files_extensions.kql) | update to existing rule | high |
| [Suspicious Double Extension Files](pr-6471/rules/windows/file/file_event/file_event_win_susp_double_extension.kql) | update to existing rule | high |
| [Legitimate Application Dropped Executable](pr-6471/rules/windows/file/file_event/file_event_win_susp_legitimate_app_dropping_exe.kql) | update to existing rule | high |
| [Legitimate Application Writing Files In Uncommon Location](pr-6471/rules/windows/file/file_event/file_event_win_susp_legitimate_app_dropping_in_uncommon_location.kql) | update to existing rule | high |
| [Legitimate Application Dropped Script](pr-6471/rules/windows/file/file_event/file_event_win_susp_legitimate_app_dropping_script.kql) | update to existing rule | high |
| [Suspicious LNK Double Extension File Created](pr-6471/rules/windows/file/file_event/file_event_win_susp_lnk_double_extension.kql) | update to existing rule | medium |
| [Suspicious Binaries and Scripts in Public Folder](pr-6471/rules/windows/file/file_event/file_event_win_susp_public_folder_extension.kql) | update to existing rule | high |
| [Suspicious File Creation Activity From Fake Recycle.Bin Folder](pr-6471/rules/windows/file/file_event/file_event_win_susp_recycle_bin_fake_exec.kql) | update to existing rule | high |
| [Registry Hive File Staged Outside Standard User Profile Path](pr-6471/rules/windows/file/file_event/file_event_win_susp_registry_hive_file_creation.kql) | update to existing rule | high |
| [Potential File Extension Spoofing Using Right-to-Left Override](pr-6471/rules/windows/file/file_event/file_event_win_susp_right_to_left_override_extension_spoofing.kql) | update to existing rule | high |
| [PSEXEC Remote Execution File Artefact](pr-6471/rules/windows/file/file_event/file_event_win_sysinternals_psexec_service_key.kql) | update to existing rule | high |
| [LSASS Process Memory Dump Creation Via Taskmgr.EXE](pr-6471/rules/windows/file/file_event/file_event_win_taskmgr_lsass_dump.kql) | update to existing rule | high |
| [Potential WSL Binary Modification from Installed Location](pr-6471/rules/windows/file/file_event/file_event_win_wsl_binary_modification.kql) | update to existing rule | medium |
| [Microsoft Office Application Loading Task Scheduler DLL](pr-6471/rules/windows/image_load/image_load_office_taskschd_dll_load.kql) | update to existing rule | medium |
| [System Control Panel Item Loaded From Uncommon Location](pr-6471/rules/windows/image_load/image_load_side_load_cpl_from_non_system_location.kql) | update to existing rule | high |
| [Potentially Suspicious Image Load of Offreg.dll](pr-6471/rules/windows/image_load/image_load_susp_offreg_dll_load.kql) | update to existing rule | medium |
| [Suspicious Loading of Dbgcore/Dbghelp DLLs from Uncommon Location](pr-6471/rules/windows/image_load/image_load_win_susp_dbgcore_dbghelp_load.kql) | update to existing rule | high |
| [Outbound RDP Connections Over Non-Standard Tools](pr-6471/rules/windows/network_connection/net_connection_win_rdp_outbound_over_non_standard_tools.kql) | update to existing rule | high |
| [Local Network Connection Initiated By Script Interpreter](pr-6471/rules/windows/network_connection/net_connection_win_wscript_cscript_local_connection.kql) | update to existing rule | medium |
| [Outbound Network Connection Initiated By Script Interpreter](pr-6471/rules/windows/network_connection/net_connection_win_wscript_cscript_outbound_connection.kql) | update to existing rule | high |
| [Windows AMSI Related Registry Tampering Via CommandLine](pr-6471/rules/windows/process_creation/proc_creation_win_amsi_registry_tampering.kql) | update to existing rule | high |
| [Interactive AT Job](pr-6471/rules/windows/process_creation/proc_creation_win_at_interactive_execution.kql) | update to existing rule | high |
| [Windows EventLog Autologger Session Registry Modification Via CommandLine](pr-6471/rules/windows/process_creation/proc_creation_win_autologger_session_registry_modification.kql) | update to existing rule | high |
| [File Download Via Bitsadmin](pr-6471/rules/windows/process_creation/proc_creation_win_bitsadmin_download.kql) | update to existing rule | medium |
| [Suspicious Download From Direct IP Via Bitsadmin](pr-6471/rules/windows/process_creation/proc_creation_win_bitsadmin_download_direct_ip.kql) | update to existing rule | high |
| [Suspicious Download From File-Sharing Website Via Bitsadmin](pr-6471/rules/windows/process_creation/proc_creation_win_bitsadmin_download_file_sharing_domains.kql) | update to existing rule | high |
| [File With Suspicious Extension Downloaded Via Bitsadmin](pr-6471/rules/windows/process_creation/proc_creation_win_bitsadmin_download_susp_extensions.kql) | update to existing rule | high |
| [File Download Via Bitsadmin To A Suspicious Target Folder](pr-6471/rules/windows/process_creation/proc_creation_win_bitsadmin_download_susp_targetfolder.kql) | update to existing rule | high |
| [File Download with Headless Browser](pr-6471/rules/windows/process_creation/proc_creation_win_browsers_chromium_headless_file_download.kql) | update to existing rule | high |
| [Chromium Browser Instance Executed With Custom Extension](pr-6471/rules/windows/process_creation/proc_creation_win_browsers_chromium_load_extension.kql) | update to existing rule | medium |
| [Chromium Browser Headless Execution To Mockbin Like Site](pr-6471/rules/windows/process_creation/proc_creation_win_browsers_chromium_mockbin_abuse.kql) | update to existing rule | high |
| [Suspicious Chromium Browser Instance Executed With Custom Extension](pr-6471/rules/windows/process_creation/proc_creation_win_browsers_chromium_susp_load_extension.kql) | update to existing rule | high |
| [File Download From Browser Process Via Inline URL](pr-6471/rules/windows/process_creation/proc_creation_win_browsers_inline_file_download.kql) | update to existing rule | medium |
| [Tor Client/Browser Execution](pr-6471/rules/windows/process_creation/proc_creation_win_browsers_tor_execution.kql) | update to existing rule | high |
| [Suspicious Calculator Usage](pr-6471/rules/windows/process_creation/proc_creation_win_calc_uncommon_exec.kql) | update to existing rule | high |
| [New Root Certificate Installed Via Certutil.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_certutil_certificate_installation.kql) | update to existing rule | medium |
| [File Decoded From Base64/Hex Via Certutil.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_certutil_decode.kql) | update to existing rule | high |
| [Suspicious Download Via Certutil.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_certutil_download.kql) | update to existing rule | medium |
| [Suspicious File Downloaded From Direct IP Via Certutil.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_certutil_download_direct_ip.kql) | update to existing rule | high |
| [Suspicious File Downloaded From File-Sharing Website Via Certutil.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_certutil_download_file_sharing_domains.kql) | update to existing rule | high |
| [File Encoded To Base64 Via Certutil.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_certutil_encode.kql) | update to existing rule | medium |
| [Suspicious File Encoded To Base64 Via Certutil.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_certutil_encode_susp_extensions.kql) | update to existing rule | high |
| [File In Suspicious Location Encoded To Base64 Via Certutil.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_certutil_encode_susp_location.kql) | update to existing rule | high |
| [Certificate Exported Via Certutil.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_certutil_export_pfx.kql) | update to existing rule | medium |
| [Potential NTLM Coercion Via Certutil.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_certutil_ntlm_coercion.kql) | update to existing rule | high |
| [Console CodePage Lookup Via CHCP](pr-6471/rules/windows/process_creation/proc_creation_win_chcp_codepage_lookup.kql) | update to existing rule | medium |
| [Suspicious CodePage Switch Via CHCP](pr-6471/rules/windows/process_creation/proc_creation_win_chcp_codepage_switch.kql) | update to existing rule | medium |
| [Deleted Data Overwritten Via Cipher.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_cipher_overwrite_deleted_data.kql) | update to existing rule | medium |
| [Cmd Launched with Hidden Start Flags to Suspicious Targets](pr-6471/rules/windows/process_creation/proc_creation_win_cmd_launched_with_hidden_start_flag.kql) | update to existing rule | medium |
| [Potential Privilege Escalation Using Symlink Between Osk and Cmd](pr-6471/rules/windows/process_creation/proc_creation_win_cmd_mklink_osk_cmd.kql) | update to existing rule | high |
| [VolumeShadowCopy Symlink Creation Via Mklink](pr-6471/rules/windows/process_creation/proc_creation_win_cmd_mklink_shadow_copies_access_symlink.kql) | update to existing rule | high |
| [Copy From VolumeShadowCopy Via Cmd.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_cmd_shadowcopy_access.kql) | update to existing rule | high |
| [Read Contents From Stdin Via Cmd.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_cmd_stdin_redirect.kql) | update to existing rule | medium |
| [New Generic Credentials Added Via Cmdkey.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_cmdkey_adding_generic_creds.kql) | update to existing rule | medium |
| [Potential Reconnaissance For Cached Credentials Via Cmdkey.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_cmdkey_recon.kql) | update to existing rule | high |
| [Powershell Executed From Headless ConHost Process](pr-6471/rules/windows/process_creation/proc_creation_win_conhost_headless_powershell.kql) | update to existing rule | medium |
| [CreateDump Process Dump](pr-6471/rules/windows/process_creation/proc_creation_win_createdump_lolbin_execution.kql) | update to existing rule | high |
| [Windows Credential Guard Registry Tampering Via CommandLine](pr-6471/rules/windows/process_creation/proc_creation_win_credential_guard_registry_tampering.kql) | update to existing rule | high |
| [Dynamic .NET Compilation Via Csc.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_csc_susp_dynamic_compilation.kql) | update to existing rule | medium |
| [Csc.EXE Execution Form Potentially Suspicious Parent](pr-6471/rules/windows/process_creation/proc_creation_win_csc_susp_parent.kql) | update to existing rule | high |
| [Potential Cookies Session Hijacking](pr-6471/rules/windows/process_creation/proc_creation_win_curl_cookie_hijacking.kql) | update to existing rule | medium |
| [Curl Web Request With Potential Custom User-Agent](pr-6471/rules/windows/process_creation/proc_creation_win_curl_custom_user_agent.kql) | update to existing rule | medium |
| [File Download From IP URL Via Curl.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_curl_download_direct_ip_exec.kql) | update to existing rule | medium |
| [Suspicious File Download From IP Via Curl.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_curl_download_direct_ip_susp_extensions.kql) | update to existing rule | high |
| [Suspicious File Download From File Sharing Domain Via Curl.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_curl_download_susp_file_sharing_domains.kql) | update to existing rule | high |
| [Insecure Transfer Via Curl.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_curl_insecure_connection.kql) | update to existing rule | medium |
| [Insecure Proxy/DOH Transfer Via Curl.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_curl_insecure_proxy_or_doh.kql) | update to existing rule | medium |
| [Local File Read Using Curl.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_curl_local_file_read.kql) | update to existing rule | medium |
| [NTLM Hash Leak Via Curl NTLM Authentication](pr-6471/rules/windows/process_creation/proc_creation_win_curl_ntlm_hash_leak_attempt.kql) | update to existing rule | high |
| [Suspicious Curl.EXE Download](pr-6471/rules/windows/process_creation/proc_creation_win_curl_susp_download.kql) | update to existing rule | high |
| [Devcon Execution Disabling VMware VMCI Device](pr-6471/rules/windows/process_creation/proc_creation_win_devcon_disable_vmci_driver.kql) | update to existing rule | high |
| [Dism Remove Online Package](pr-6471/rules/windows/process_creation/proc_creation_win_dism_remove.kql) | update to existing rule | medium |
| [Potential Recon Activity Using DriverQuery.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_driverquery_recon.kql) | update to existing rule | high |
| [DriverQuery.EXE Execution](pr-6471/rules/windows/process_creation/proc_creation_win_driverquery_usage.kql) | update to existing rule | medium |
| [Domain Trust Discovery Via Dsquery](pr-6471/rules/windows/process_creation/proc_creation_win_dsquery_domain_trust_discovery.kql) | update to existing rule | medium |
| [Suspicious Kernel Dump Using Dtrace](pr-6471/rules/windows/process_creation/proc_creation_win_dtrace_kernel_dump.kql) | update to existing rule | high |
| [Copying Sensitive Files with Credential Data](pr-6471/rules/windows/process_creation/proc_creation_win_esentutl_sensitive_file_copy.kql) | update to existing rule | high |
| [File Explorer Folder Opened Using Explorer Folder Shortcut Via Shell](pr-6471/rules/windows/process_creation/proc_creation_win_explorer_folder_shortcut_via_shell_binary.kql) | update to existing rule | high |
| [Remote File Download Via Findstr.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_findstr_download.kql) | update to existing rule | medium |
| [Findstr GPP Passwords](pr-6471/rules/windows/process_creation/proc_creation_win_findstr_gpp_passwords.kql) | update to existing rule | high |
| [LSASS Process Reconnaissance Via Findstr.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_findstr_lsass.kql) | update to existing rule | high |
| [Permission Misconfiguration Reconnaissance Via Findstr.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_findstr_recon_everyone.kql) | update to existing rule | medium |
| [Recon Command Output Piped To Findstr.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_findstr_recon_pipe_output.kql) | update to existing rule | medium |
| [Security Tools Keyword Lookup Via Findstr.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_findstr_security_keyword_lookup.kql) | update to existing rule | medium |
| [Sysmon Discovery Via Default Driver Altitude Using Findstr.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_findstr_sysmon_discovery_via_default_altitude.kql) | update to existing rule | high |
| [Finger.EXE Execution](pr-6471/rules/windows/process_creation/proc_creation_win_finger_execution.kql) | update to existing rule | high |
| [Potentially Suspicious NTFS Symlink Behavior Modification](pr-6471/rules/windows/process_creation/proc_creation_win_fsutil_symlinkevaluation.kql) | update to existing rule | medium |
| [Fsutil Suspicious Invocation](pr-6471/rules/windows/process_creation/proc_creation_win_fsutil_usage.kql) | update to existing rule | high |
| [Github Self-Hosted Runner Execution](pr-6471/rules/windows/process_creation/proc_creation_win_github_self_hosted_runner.kql) | update to existing rule | medium |
| [Gpresult Display Group Policy Information](pr-6471/rules/windows/process_creation/proc_creation_win_gpresult_execution.kql) | update to existing rule | medium |
| [HackTool - Bloodhound/Sharphound Execution](pr-6471/rules/windows/process_creation/proc_creation_win_hktl_bloodhound_sharphound.kql) | update to existing rule | high |
| [HackTool - CrackMapExec Execution Patterns](pr-6471/rules/windows/process_creation/proc_creation_win_hktl_crackmapexec_execution_patterns.kql) | update to existing rule | high |
| [HackTool - Hashcat Password Cracker Execution](pr-6471/rules/windows/process_creation/proc_creation_win_hktl_hashcat.kql) | update to existing rule | high |
| [HackTool - Mimikatz Execution](pr-6471/rules/windows/process_creation/proc_creation_win_hktl_mimikatz_command_line.kql) | update to existing rule | high |
| [HackTool - NetExec Execution](pr-6471/rules/windows/process_creation/proc_creation_win_hktl_netexec.kql) | update to existing rule | high |
| [HackTool - SharpView Execution](pr-6471/rules/windows/process_creation/proc_creation_win_hktl_sharpview.kql) | update to existing rule | high |
| [HackTool - SOAPHound Execution](pr-6471/rules/windows/process_creation/proc_creation_win_hktl_soaphound_execution.kql) | update to existing rule | high |
| [HackTool - WinPwn Execution](pr-6471/rules/windows/process_creation/proc_creation_win_hktl_winpwn.kql) | update to existing rule | high |
| [HackTool - XORDump Execution](pr-6471/rules/windows/process_creation/proc_creation_win_hktl_xordump.kql) | update to existing rule | high |
| [Hypervisor-protected Code Integrity (HVCI) Related Registry Tampering Via CommandLine](pr-6471/rules/windows/process_creation/proc_creation_win_hvci_registry_tampering.kql) | update to existing rule | high |
| [InfDefaultInstall.exe .inf Execution](pr-6471/rules/windows/process_creation/proc_creation_win_infdefaultinstall_execute_sct_scripts.kql) | update to existing rule | medium |
| [Suspicious Execution of InstallUtil Without Log](pr-6471/rules/windows/process_creation/proc_creation_win_instalutil_no_log_execution.kql) | update to existing rule | medium |
| [Mavinject Inject DLL Into Running Process](pr-6471/rules/windows/process_creation/proc_creation_win_lolbin_mavinject_process_injection.kql) | update to existing rule | high |
| [PrintBrm ZIP Creation of Extraction](pr-6471/rules/windows/process_creation/proc_creation_win_lolbin_printbrm.kql) | update to existing rule | high |
| [Pubprn.vbs Proxy Execution](pr-6471/rules/windows/process_creation/proc_creation_win_lolbin_pubprn.kql) | update to existing rule | medium |
| [Replace.exe Usage](pr-6471/rules/windows/process_creation/proc_creation_win_lolbin_replace.kql) | update to existing rule | medium |
| [SyncAppvPublishingServer VBS Execute Arbitrary PowerShell Code](pr-6471/rules/windows/process_creation/proc_creation_win_lolbin_syncappvpublishingserver_vbs_execute_psh.kql) | update to existing rule | medium |
| [Remotely Hosted HTA File Executed Via Mshta.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_mshta_http.kql) | update to existing rule | high |
| [Suspicious JavaScript Execution Via Mshta.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_mshta_javascript.kql) | update to existing rule | high |
| [DllUnregisterServer Function Call Via Msiexec.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_msiexec_dll.kql) | update to existing rule | medium |
| [Suspicious MsiExec Embedding Parent](pr-6471/rules/windows/process_creation/proc_creation_win_msiexec_embedding.kql) | update to existing rule | medium |
| [Suspicious Msiexec Execute Arbitrary DLL](pr-6471/rules/windows/process_creation/proc_creation_win_msiexec_execute_dll.kql) | update to existing rule | medium |
| [Msiexec Quiet Installation](pr-6471/rules/windows/process_creation/proc_creation_win_msiexec_install_quiet.kql) | update to existing rule | medium |
| [MsiExec Web Install](pr-6471/rules/windows/process_creation/proc_creation_win_msiexec_web_install.kql) | update to existing rule | medium |
| [Suspicious Group And Account Reconnaissance Activity Using Net.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_net_groups_and_accounts_recon.kql) | update to existing rule | medium |
| [Suspicious Manipulation Of Default Accounts Via Net.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_net_user_default_accounts_manipulation.kql) | update to existing rule | high |
| [Firewall Rule Deleted Via Netsh.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_netsh_fw_delete_rule.kql) | update to existing rule | medium |
| [New Agent Skills Installation Attempt Via Node.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_node_new_agent_skills_installed.kql) | update to existing rule | medium |
| [Network Reconnaissance Activity](pr-6471/rules/windows/process_creation/proc_creation_win_nslookup_domain_discovery.kql) | update to existing rule | high |
| [PktMon.EXE Execution](pr-6471/rules/windows/process_creation/proc_creation_win_pktmon_execution.kql) | update to existing rule | medium |
| [New User Account Creation Attempt Via ADSI in CommandLine](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_adsi_create_user.kql) | update to existing rule | medium |
| [Suspicious Encoded PowerShell Command Line](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.kql) | update to existing rule | high |
| [Suspicious PowerShell Encoded Command Patterns](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd_patterns.kql) | update to existing rule | high |
| [PowerShell Base64 Encoded Invoke Keyword](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_base64_invoke.kql) | update to existing rule | high |
| [PowerShell Dynamic Module Invocation Via ExportedCommands Array Index](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_cmdlet_invocation_via_exported_commands_array_index.kql) | update to existing rule | high |
| [ConvertTo-SecureString Cmdlet Usage Via CommandLine](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_cmdline_convertto_securestring.kql) | update to existing rule | medium |
| [Potential PowerShell Command Line Obfuscation](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_cmdline_special_characters.kql) | update to existing rule | high |
| [Potential DLL File Download Via PowerShell Invoke-WebRequest](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_download_dll.kql) | update to existing rule | medium |
| [PowerShell Download and Execution Cradles](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_download_iex.kql) | update to existing rule | high |
| [PowerShell Download Pattern](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_download_patterns.kql) | update to existing rule | medium |
| [DSInternals Suspicious PowerShell Cmdlets](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_dsinternals_cmdlets.kql) | update to existing rule | high |
| [Suspicious Execution of Powershell with Base64](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_encode.kql) | update to existing rule | medium |
| [Powershell Inline Execution From A File](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_exec_data_file.kql) | update to existing rule | medium |
| [Base64 Encoded PowerShell Command Detected](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_frombase64string.kql) | update to existing rule | high |
| [PowerShell Get-Process LSASS](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_getprocess_lsass.kql) | update to existing rule | high |
| [Suspicious PowerShell IEX Execution Patterns](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_iex_patterns.kql) | update to existing rule | high |
| [Suspicious PowerShell Invocations - Specific - ProcessCreation](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_invocation_specific.kql) | update to existing rule | medium |
| [Suspicious Invoke-WebRequest Execution](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_invoke_webrequest_download.kql) | update to existing rule | high |
| [Malicious PowerShell Commandlets - ProcessCreation](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_malicious_cmdlets.kql) | update to existing rule | high |
| [Potential PowerShell Obfuscation Via WCHAR/CHAR](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_obfuscation_via_utf8.kql) | update to existing rule | high |
| [RemoteFXvGPUDisablement Abuse Via AtomicTestHarnesses](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_remotefxvgpudisablement_abuse.kql) | update to existing rule | high |
| [Run PowerShell Script from ADS](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_run_script_from_ads.kql) | update to existing rule | high |
| [PowerShell SAM Copy](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_sam_access.kql) | update to existing rule | high |
| [Potentially Suspicious Powershell Script Execution From Temp Folder](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_script_exec_from_temp_folder.kql) | update to existing rule | medium |
| [Change PowerShell Policies to an Insecure Level](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_set_policies_to_unsecure_level.kql) | update to existing rule | medium |
| [Suspicious PowerShell Download and Execute Pattern](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_susp_download_patterns.kql) | update to existing rule | high |
| [Suspicious PowerShell Parameter Substring](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_susp_parameter_variation.kql) | update to existing rule | high |
| [Powershell Token Obfuscation - Process Creation](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_token_obfuscation.kql) | update to existing rule | high |
| [Folder Compress To Potentially Suspicious Output Via Compress-Archive Cmdlet](pr-6471/rules/windows/process_creation/proc_creation_win_powershell_zip_compress.kql) | update to existing rule | medium |
| [Sensitive File Dump Via Print.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_print_dump_sensitive_files.kql) | update to existing rule | high |
| [Abusing Print Executable](pr-6471/rules/windows/process_creation/proc_creation_win_print_remote_file_copy.kql) | update to existing rule | medium |
| [PUA - Suspicious ActiveDirectory Enumeration Via AdFind.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_pua_adfind_enumeration.kql) | update to existing rule | high |
| [PUA - AdFind Suspicious Execution](pr-6471/rules/windows/process_creation/proc_creation_win_pua_adfind_susp_usage.kql) | update to existing rule | high |
| [PUA - Advanced IP Scanner Execution](pr-6471/rules/windows/process_creation/proc_creation_win_pua_advanced_ip_scanner.kql) | update to existing rule | medium |
| [PUA - Advanced Port Scanner Execution](pr-6471/rules/windows/process_creation/proc_creation_win_pua_advanced_port_scanner.kql) | update to existing rule | medium |
| [PUA - AdvancedRun Execution](pr-6471/rules/windows/process_creation/proc_creation_win_pua_advancedrun.kql) | update to existing rule | medium |
| [PUA - AdvancedRun Suspicious Execution](pr-6471/rules/windows/process_creation/proc_creation_win_pua_advancedrun_priv_user.kql) | update to existing rule | high |
| [PUA - Kernel Driver Utility (KDU) Execution](pr-6471/rules/windows/process_creation/proc_creation_win_pua_kdu_driver_tool.kql) | update to existing rule | high |
| [PUA - Memory Dump Mount Via MemProcFS](pr-6471/rules/windows/process_creation/proc_creation_win_pua_memprocfs.kql) | update to existing rule | high |
| [PUA - Nimgrab Execution](pr-6471/rules/windows/process_creation/proc_creation_win_pua_nimgrab.kql) | update to existing rule | high |
| [PUA - TruffleHog Execution](pr-6471/rules/windows/process_creation/proc_creation_win_pua_trufflehog.kql) | update to existing rule | medium |
| [Python One-Liners with Base64 Decoding](pr-6471/rules/windows/process_creation/proc_creation_win_python_base64_encoded_execution.kql) | update to existing rule | high |
| [Python Inline Command Execution](pr-6471/rules/windows/process_creation/proc_creation_win_python_inline_command_execution.kql) | update to existing rule | medium |
| [Potential Persistence Attempt Via Run Keys Using Reg.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_reg_add_run_key.kql) | update to existing rule | medium |
| [Add SafeBoot Keys Via Reg Utility](pr-6471/rules/windows/process_creation/proc_creation_win_reg_add_safeboot.kql) | update to existing rule | high |
| [Suspicious Reg Add BitLocker](pr-6471/rules/windows/process_creation/proc_creation_win_reg_bitlocker.kql) | update to existing rule | high |
| [Dumping of Sensitive Hives Via Reg.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_reg_dumping_sensitive_hives.kql) | update to existing rule | high |
| [Registry Tampering Of Internal Tools Settings](pr-6471/rules/windows/process_creation/proc_creation_win_reg_internal_tools_setting_tampering.kql) | update to existing rule | medium |
| [RestrictedAdminMode Registry Value Tampering - ProcCreation](pr-6471/rules/windows/process_creation/proc_creation_win_reg_lsa_disable_restricted_admin.kql) | update to existing rule | high |
| [Modify Group Policy Settings](pr-6471/rules/windows/process_creation/proc_creation_win_reg_modify_group_policy_settings.kql) | update to existing rule | medium |
| [Potential Tampering With RDP Related Registry Keys Via Reg.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_reg_rdp_keys_tamper.kql) | update to existing rule | high |
| [Reg Add Suspicious Paths](pr-6471/rules/windows/process_creation/proc_creation_win_reg_susp_paths.kql) | update to existing rule | high |
| [System Language Discovery via Reg.Exe](pr-6471/rules/windows/process_creation/proc_creation_win_reg_system_language_discovery.kql) | update to existing rule | medium |
| [System Restore Registry Modification via CommandLine](pr-6471/rules/windows/process_creation/proc_creation_win_reg_system_restore_modification.kql) | update to existing rule | high |
| [Potential Persistence Via Logon Scripts - CommandLine](pr-6471/rules/windows/process_creation/proc_creation_win_registry_logon_script.kql) | update to existing rule | high |
| [Potential Credential Dumping Attempt Using New NetworkProvider - CLI](pr-6471/rules/windows/process_creation/proc_creation_win_registry_new_network_provider.kql) | update to existing rule | high |
| [Hiding User Account Via SpecialAccounts Registry Key - CommandLine](pr-6471/rules/windows/process_creation/proc_creation_win_registry_special_accounts_hide_user.kql) | update to existing rule | medium |
| [Regsvr32 DLL Execution With Suspicious File Extension](pr-6471/rules/windows/process_creation/proc_creation_win_regsvr32_susp_extensions.kql) | update to existing rule | high |
| [Remote Access Tool - AnyDesk Execution](pr-6471/rules/windows/process_creation/proc_creation_win_remote_access_tools_anydesk.kql) | update to existing rule | medium |
| [Remote Access Tool - GoToAssist Execution](pr-6471/rules/windows/process_creation/proc_creation_win_remote_access_tools_gotoopener.kql) | update to existing rule | medium |
| [Remote Access Tool - LogMeIn Execution](pr-6471/rules/windows/process_creation/proc_creation_win_remote_access_tools_logmein.kql) | update to existing rule | medium |
| [Potential Defense Evasion Via Binary Rename](pr-6471/rules/windows/process_creation/proc_creation_win_renamed_binary.kql) | update to existing rule | medium |
| [Potential Defense Evasion Via Rename Of Highly Relevant Binaries](pr-6471/rules/windows/process_creation/proc_creation_win_renamed_binary_highly_relevant.kql) | update to existing rule | high |
| [Renamed CreateDump Utility Execution](pr-6471/rules/windows/process_creation/proc_creation_win_renamed_createdump.kql) | update to existing rule | high |
| [Renamed CURL.EXE Execution](pr-6471/rules/windows/process_creation/proc_creation_win_renamed_curl.kql) | update to existing rule | medium |
| [Renamed FTP.EXE Execution](pr-6471/rules/windows/process_creation/proc_creation_win_renamed_ftp.kql) | update to existing rule | medium |
| [Renamed Mavinject.EXE Execution](pr-6471/rules/windows/process_creation/proc_creation_win_renamed_mavinject.kql) | update to existing rule | high |
| [Renamed Msdt.EXE Execution](pr-6471/rules/windows/process_creation/proc_creation_win_renamed_msdt.kql) | update to existing rule | high |
| [Renamed Schtasks Execution](pr-6471/rules/windows/process_creation/proc_creation_win_renamed_schtasks_execution.kql) | update to existing rule | high |
| [Suspicious Key Manager Access](pr-6471/rules/windows/process_creation/proc_creation_win_rundll32_keymgr.kql) | update to existing rule | high |
| [Mshtml.DLL RunHTMLApplication Suspicious Usage](pr-6471/rules/windows/process_creation/proc_creation_win_rundll32_mshtml_runhtmlapplication.kql) | update to existing rule | high |
| [Process Memory Dump Via Comsvcs.DLL](pr-6471/rules/windows/process_creation/proc_creation_win_rundll32_process_dump_via_comsvcs.kql) | update to existing rule | high |
| [Potentially Suspicious Rundll32 Activity](pr-6471/rules/windows/process_creation/proc_creation_win_rundll32_susp_activity.kql) | update to existing rule | medium |
| [Rundll32 UNC Path Execution](pr-6471/rules/windows/process_creation/proc_creation_win_rundll32_unc_path.kql) | update to existing rule | high |
| [Rundll32 Execution With Uncommon DLL Extension](pr-6471/rules/windows/process_creation/proc_creation_win_rundll32_uncommon_dll_extension.kql) | update to existing rule | medium |
| [Allow Service Access Using Security Descriptor Tampering Via Sc.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_sc_sdset_allow_service_changes.kql) | update to existing rule | high |
| [Service Security Descriptor Tampering Via Sc.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_sc_sdset_modification.kql) | update to existing rule | medium |
| [Delete Important Scheduled Task](pr-6471/rules/windows/process_creation/proc_creation_win_schtasks_delete.kql) | update to existing rule | high |
| [Disable Important Scheduled Task](pr-6471/rules/windows/process_creation/proc_creation_win_schtasks_disable.kql) | update to existing rule | high |
| [Scheduled Task Executing Encoded Payload from Registry](pr-6471/rules/windows/process_creation/proc_creation_win_schtasks_reg_loader_encoded.kql) | update to existing rule | high |
| [Suspicious Schtasks Schedule Types](pr-6471/rules/windows/process_creation/proc_creation_win_schtasks_schedule_type.kql) | update to existing rule | high |
| [Suspicious Command Patterns In Scheduled Task Creation](pr-6471/rules/windows/process_creation/proc_creation_win_schtasks_susp_pattern.kql) | update to existing rule | high |
| [Schtasks Creation Or Modification With SYSTEM Privileges](pr-6471/rules/windows/process_creation/proc_creation_win_schtasks_system.kql) | update to existing rule | high |
| [Potential Shim Database Persistence via Sdbinst.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_sdbinst_shim_persistence.kql) | update to existing rule | medium |
| [Sdclt Child Processes](pr-6471/rules/windows/process_creation/proc_creation_win_sdclt_child_process.kql) | update to existing rule | medium |
| [Indirect Command Execution via SFTP ProxyCommand](pr-6471/rules/windows/process_creation/proc_creation_win_sftp_proxy_command_execution.kql) | update to existing rule | medium |
| [Abused Debug Privilege by Arbitrary Parent Processes](pr-6471/rules/windows/process_creation/proc_creation_win_susp_abusing_debug_privilege.kql) | update to existing rule | high |
| [Execute From Alternate Data Streams](pr-6471/rules/windows/process_creation/proc_creation_win_susp_alternate_data_streams.kql) | update to existing rule | medium |
| [Automated Collection Command Prompt](pr-6471/rules/windows/process_creation/proc_creation_win_susp_automated_collection.kql) | update to existing rule | medium |
| [LOL-Binary Copied From System Directory](pr-6471/rules/windows/process_creation/proc_creation_win_susp_copy_system_dir_lolbin.kql) | update to existing rule | high |
| [Potential Data Exfiltration Activity Via CommandLine Tools](pr-6471/rules/windows/process_creation/proc_creation_win_susp_data_exfiltration_via_cli.kql) | update to existing rule | high |
| [Suspicious Double Extension File Execution](pr-6471/rules/windows/process_creation/proc_creation_win_susp_double_extension.kql) | update to existing rule | high |
| [Potentially Suspicious EventLog Recon Activity Using Log Query Utilities](pr-6471/rules/windows/process_creation/proc_creation_win_susp_eventlog_content_recon.kql) | update to existing rule | medium |
| [Suspicious Reconnaissance Activity Via GatherNetworkInfo.VBS](pr-6471/rules/windows/process_creation/proc_creation_win_susp_gather_network_info_execution.kql) | update to existing rule | high |
| [Potential Hidden Directory Creation Via NTFS INDEX_ALLOCATION Stream - CLI](pr-6471/rules/windows/process_creation/proc_creation_win_susp_hidden_dir_index_allocation.kql) | update to existing rule | medium |
| [Potential WinAPI Calls Via CommandLine](pr-6471/rules/windows/process_creation/proc_creation_win_susp_inline_win_api_access.kql) | update to existing rule | high |
| [LSASS Dump Keyword In CommandLine](pr-6471/rules/windows/process_creation/proc_creation_win_susp_lsass_dmp_cli_keywords.kql) | update to existing rule | high |
| [Suspicious Scan Loop Network](pr-6471/rules/windows/process_creation/proc_creation_win_susp_network_scan_loop.kql) | update to existing rule | medium |
| [Suspicious Process Patterns NTDS.DIT Exfil](pr-6471/rules/windows/process_creation/proc_creation_win_susp_ntds.kql) | update to existing rule | high |
| [Private Keys Reconnaissance Via CommandLine Tools](pr-6471/rules/windows/process_creation/proc_creation_win_susp_private_keys_recon.kql) | update to existing rule | medium |
| [Suspicious Program Names](pr-6471/rules/windows/process_creation/proc_creation_win_susp_progname.kql) | update to existing rule | high |
| [Recon Information for Export with Command Prompt](pr-6471/rules/windows/process_creation/proc_creation_win_susp_recon.kql) | update to existing rule | medium |
| [Suspicious Redirection to Local Admin Share](pr-6471/rules/windows/process_creation/proc_creation_win_susp_redirect_local_admin_share.kql) | update to existing rule | high |
| [Potential Defense Evasion Via Right-to-Left Override](pr-6471/rules/windows/process_creation/proc_creation_win_susp_right_to_left_override.kql) | update to existing rule | high |
| [Script Interpreter Execution From Suspicious Folder](pr-6471/rules/windows/process_creation/proc_creation_win_susp_script_exec_from_env_folder.kql) | update to existing rule | high |
| [Script Interpreter Spawning Credential Scanner - Windows](pr-6471/rules/windows/process_creation/proc_creation_win_susp_script_interpretor_spawn_credential_scanner.kql) | update to existing rule | high |
| [Sensitive File Access Via Volume Shadow Copy Backup](pr-6471/rules/windows/process_creation/proc_creation_win_susp_sensitive_file_access_shadowcopy.kql) | update to existing rule | high |
| [Suspicious New Service Creation](pr-6471/rules/windows/process_creation/proc_creation_win_susp_service_creation.kql) | update to existing rule | high |
| [Shadow Copies Creation Using Operating Systems Utilities](pr-6471/rules/windows/process_creation/proc_creation_win_susp_shadow_copies_creation.kql) | update to existing rule | medium |
| [System File Execution Location Anomaly](pr-6471/rules/windows/process_creation/proc_creation_win_susp_system_exe_anomaly.kql) | update to existing rule | high |
| [Usage Of Web Request Commands And Cmdlets](pr-6471/rules/windows/process_creation/proc_creation_win_susp_web_request_cmd_and_cmdlets.kql) | update to existing rule | medium |
| [Suspicious Process Masquerading As SvcHost.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_svchost_masqueraded_execution.kql) | update to existing rule | high |
| [Uncommon Svchost Command Line Parameter](pr-6471/rules/windows/process_creation/proc_creation_win_svchost_uncommon_command_line_flags.kql) | update to existing rule | high |
| [Procdump Execution](pr-6471/rules/windows/process_creation/proc_creation_win_sysinternals_procdump.kql) | update to existing rule | medium |
| [Potential LSASS Process Dump Via Procdump](pr-6471/rules/windows/process_creation/proc_creation_win_sysinternals_procdump_lsass.kql) | update to existing rule | high |
| [Psexec Execution](pr-6471/rules/windows/process_creation/proc_creation_win_sysinternals_psexec_execution.kql) | update to existing rule | medium |
| [PsExec Service Child Process Execution as LOCAL SYSTEM](pr-6471/rules/windows/process_creation/proc_creation_win_sysinternals_psexesvc_as_system.kql) | update to existing rule | high |
| [Windows Defender Disabled Via SystemSettingsAdminFlows.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_systemsettingsadminflows_defender_disable.kql) | update to existing rule | high |
| [Suspicious Recursive Takeown](pr-6471/rules/windows/process_creation/proc_creation_win_takeown_recursive_own.kql) | update to existing rule | medium |
| [User Shell Folders Registry Modification via CommandLine](pr-6471/rules/windows/process_creation/proc_creation_win_user_shell_folders_registry_modification.kql) | update to existing rule | high |
| [Vulnerable Driver Blocklist Registry Tampering Via CommandLine](pr-6471/rules/windows/process_creation/proc_creation_win_vulnerable_driver_blocklist_registry_tampering.kql) | update to existing rule | high |
| [All Backups Deleted Via Wbadmin.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wbadmin_delete_all_backups.kql) | update to existing rule | high |
| [PPL Tampering Via WerFaultSecure](pr-6471/rules/windows/process_creation/proc_creation_win_werfaultsecure_abuse.kql) | update to existing rule | high |
| [Security Privileges Enumeration Via Whoami.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_whoami_priv_discovery.kql) | update to existing rule | high |
| [WinRAR Execution in Non-Standard Folder](pr-6471/rules/windows/process_creation/proc_creation_win_winrar_uncommon_folder_execution.kql) | update to existing rule | medium |
| [Potential Lateral Movement via Windows Remote Shell](pr-6471/rules/windows/process_creation/proc_creation_win_winrshost_command_execution.kql) | update to existing rule | medium |
| [Potential Windows Defender Tampering Via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_namespace_defender.kql) | update to existing rule | high |
| [Process Creation Attempt via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_process_creation.kql) | update to existing rule | medium |
| [Computer System Reconnaissance Via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_recon_computersystem.kql) | update to existing rule | medium |
| [Hardware Model Reconnaissance Via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_recon_csproduct.kql) | update to existing rule | medium |
| [Windows Hotfix Updates Reconnaissance Via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_recon_hotfix.kql) | update to existing rule | medium |
| [Potential Process Reconnaissance via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_recon_process.kql) | update to existing rule | medium |
| [Potential Product Reconnaissance Via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_recon_product.kql) | update to existing rule | medium |
| [Potential Product Class Reconnaissance Via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_recon_product_class.kql) | update to existing rule | medium |
| [Service Reconnaissance Via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_recon_service.kql) | update to existing rule | medium |
| [Uncommon System Information Discovery Via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_recon_system_info_uncommon.kql) | update to existing rule | medium |
| [Potential Unquoted Service Path Reconnaissance Via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_recon_unquoted_service_search.kql) | update to existing rule | medium |
| [System Disk And Volume Reconnaissance Via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_recon_volume.kql) | update to existing rule | medium |
| [WMIC Remote Command Execution](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_remote_execution.kql) | update to existing rule | medium |
| [Service Started/Stopped Via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_service_manipulation.kql) | update to existing rule | medium |
| [Service Startup Type Change Via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_service_startup_change.kql) | update to existing rule | medium |
| [Registry Manipulation via WMI Stdregprov](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_stdregprov_reg_modification.kql) | update to existing rule | medium |
| [Suspicious Process Created Via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_susp_process_creation.kql) | update to existing rule | high |
| [Application Termination Attempt via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_terminate_application.kql) | update to existing rule | medium |
| [Application Removed Via Wmic.EXE](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_uninstall_application.kql) | update to existing rule | medium |
| [Potential Tampering With Security Products Via WMIC](pr-6471/rules/windows/process_creation/proc_creation_win_wmic_uninstall_security_products.kql) | update to existing rule | high |
| [Cscript/Wscript Uncommon Script Extension Execution](pr-6471/rules/windows/process_creation/proc_creation_win_wscript_cscript_uncommon_extension_exec.kql) | update to existing rule | high |
| [Suspicious WSL Binary Hijack via Proxy Execution](pr-6471/rules/windows/process_creation/proc_creation_win_wsl_binary_hijack_execution.kql) | update to existing rule | high |
| [Suspicious WSL InstallLocation Registry Key Modification Via CommandLine](pr-6471/rules/windows/process_creation/proc_creation_win_wsl_installlocation_modification_via_cmdline.kql) | update to existing rule | high |
| [Suspicious WSL Binary Masquerading](pr-6471/rules/windows/process_creation/proc_creation_win_wsl_masquerading.kql) | update to existing rule | high |
| [Windows Credential Guard Related Registry Value Deleted - Registry](pr-6471/rules/windows/registry/registry_delete/registry_delete_disable_credential_guard.kql) | update to existing rule | high |
| [Removal Of AMSI Provider Registry Keys](pr-6471/rules/windows/registry/registry_delete/registry_delete_removal_amsi_registry_key.kql) | update to existing rule | high |
| [RunMRU Registry Key Deletion - Registry](pr-6471/rules/windows/registry/registry_delete/registry_delete_runmru.kql) | update to existing rule | high |
| [Removal Of Index Value to Hide Schedule Task - Registry](pr-6471/rules/windows/registry/registry_delete/registry_delete_schtasks_hide_task_via_index_value_removal.kql) | update to existing rule | medium |
| [Removal Of SD Value to Hide Schedule Task - Registry](pr-6471/rules/windows/registry/registry_delete/registry_delete_schtasks_hide_task_via_sd_value_removal.kql) | update to existing rule | medium |
| [Creation of a Local Hidden User Account by Registry](pr-6471/rules/windows/registry/registry_event/registry_event_add_local_hidden_user.kql) | update to existing rule | high |
| [Registry Persistence via Service in Safe Mode](pr-6471/rules/windows/registry/registry_set/registry_set_add_load_service_in_safe_mode.kql) | update to existing rule | high |
| [Add Port Monitor Persistence in Registry](pr-6471/rules/windows/registry/registry_set/registry_set_add_port_monitor.kql) | update to existing rule | medium |
| [Allow Exceptions in Microsoft Defender Firewall via Registry](pr-6471/rules/windows/registry/registry_set/registry_set_allow_defender_firewall_exceptions.kql) | update to existing rule | medium |
| [Allow RDP Remote Assistance Feature](pr-6471/rules/windows/registry/registry_set/registry_set_allow_rdp_remote_assistance_feature.kql) | update to existing rule | medium |
| [AMSI Disabled via Registry Modification](pr-6471/rules/windows/registry/registry_set/registry_set_amsi_disable.kql) | update to existing rule | high |
| [CurrentControlSet Autorun Keys Modification](pr-6471/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_currentcontrolset.kql) | update to existing rule | medium |
| [CurrentVersion NT Autorun Keys Modification](pr-6471/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_currentversion_nt.kql) | update to existing rule | medium |
| [Wow6432Node Windows NT CurrentVersion Autorun Keys Modification](pr-6471/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_wow6432node_currentversion.kql) | update to existing rule | medium |
| [Bypass UAC Using DelegateExecute](pr-6471/rules/windows/registry/registry_set/registry_set_bypass_uac_using_delegateexecute.kql) | update to existing rule | high |
| [Bypass UAC Using Event Viewer](pr-6471/rules/windows/registry/registry_set/registry_set_bypass_uac_using_eventviewer.kql) | update to existing rule | high |
| [Bypass UAC Using SilentCleanup Task](pr-6471/rules/windows/registry/registry_set/registry_set_bypass_uac_using_silentcleanup_task.kql) | update to existing rule | high |
| [Default RDP Port Changed to Non Standard Port](pr-6471/rules/windows/registry/registry_set/registry_set_change_rdp_port.kql) | update to existing rule | high |
| [IE Change Domain Zone](pr-6471/rules/windows/registry/registry_set/registry_set_change_security_zones.kql) | update to existing rule | medium |
| [Service Binary in Suspicious Folder](pr-6471/rules/windows/registry/registry_set/registry_set_creation_service_susp_folder.kql) | update to existing rule | high |
| [Windows Credential Guard Disabled - Registry](pr-6471/rules/windows/registry/registry_set/registry_set_credential_guard_disabled.kql) | update to existing rule | high |
| [Add Authorized Applications to Microsoft Defender Firewall via Registry](pr-6471/rules/windows/registry/registry_set/registry_set_defender_firewall_add_exception.kql) | update to existing rule | medium |
| [Windows Hypervisor Enforced Code Integrity Disabled](pr-6471/rules/windows/registry/registry_set/registry_set_deviceguard_hypervisorenforcedcodeintegrity_disabled.kql) | update to existing rule | high |
| [Disable Administrative Share Creation at Startup](pr-6471/rules/windows/registry/registry_set/registry_set_disable_administrative_share.kql) | update to existing rule | medium |
| [Potential AutoLogger Sessions Tampering](pr-6471/rules/windows/registry/registry_set/registry_set_disable_autologger_sessions.kql) | update to existing rule | high |
| [Disable Microsoft Defender Firewall via Registry](pr-6471/rules/windows/registry/registry_set/registry_set_disable_defender_firewall.kql) | update to existing rule | medium |
| [Disable Internal Tools or Feature in Registry](pr-6471/rules/windows/registry/registry_set/registry_set_disable_function_user.kql) | update to existing rule | medium |
| [Disable Windows Security Center Notifications](pr-6471/rules/windows/registry/registry_set/registry_set_disable_security_center_notifications.kql) | update to existing rule | medium |
| [Registry Disable System Restore](pr-6471/rules/windows/registry/registry_set/registry_set_disable_system_restore.kql) | update to existing rule | high |
| [New Root or CA or AuthRoot Certificate to Store](pr-6471/rules/windows/registry/registry_set/registry_set_install_root_or_ca_certificat.kql) | update to existing rule | medium |
| [Potential Ransomware Activity Using LegalNotice Message](pr-6471/rules/windows/registry/registry_set/registry_set_legalnotice_susp_message.kql) | update to existing rule | high |
| [Potential Persistence Via New AMSI Providers - Registry](pr-6471/rules/windows/registry/registry_set/registry_set_persistence_amsi_providers.kql) | update to existing rule | medium |
| [Potential Persistence Via AutodialDLL](pr-6471/rules/windows/registry/registry_set/registry_set_persistence_autodial_dll.kql) | update to existing rule | high |
| [Potential COM Object Hijacking Via TreatAs Subkey - Registry](pr-6471/rules/windows/registry/registry_set/registry_set_persistence_com_key_linking.kql) | update to existing rule | medium |
| [Potential Persistence Via GlobalFlags](pr-6471/rules/windows/registry/registry_set/registry_set_persistence_globalflags.kql) | update to existing rule | high |
| [Potential Persistence Via Logon Scripts - Registry](pr-6471/rules/windows/registry/registry_set/registry_set_persistence_logon_scripts_userinitmprlogonscript.kql) | update to existing rule | medium |
| [PowerShell Logging Disabled Via Registry Key Tampering](pr-6471/rules/windows/registry/registry_set/registry_set_powershell_logging_disabled.kql) | update to existing rule | high |
| [Suspicious Execution Of Renamed Sysinternals Tools - Registry](pr-6471/rules/windows/registry/registry_set/registry_set_pua_sysinternals_renamed_execution_via_eula.kql) | update to existing rule | high |
| [PUA - Sysinternals Tools Execution - Registry](pr-6471/rules/windows/registry/registry_set/registry_set_pua_sysinternals_susp_execution_via_eula.kql) | update to existing rule | medium |
| [Hiding User Account Via SpecialAccounts Registry Key](pr-6471/rules/windows/registry/registry_set/registry_set_special_accounts.kql) | update to existing rule | high |
| [New RUN Key Pointing to Suspicious Folder](pr-6471/rules/windows/registry/registry_set/registry_set_susp_run_key_img_folder.kql) | update to existing rule | high |
| [Modify User Shell Folders Startup Value](pr-6471/rules/windows/registry/registry_set/registry_set_susp_user_shell_folders.kql) | update to existing rule | high |
| [Suspicious Environment Variable Has Been Registered](pr-6471/rules/windows/registry/registry_set/registry_set_suspicious_env_variables.kql) | update to existing rule | high |
| [RDP Sensitive Settings Changed to Zero](pr-6471/rules/windows/registry/registry_set/registry_set_terminal_server_suspicious.kql) | update to existing rule | medium |
| [New TimeProviders Registered With Uncommon DLL Name](pr-6471/rules/windows/registry/registry_set/registry_set_timeproviders_dllname.kql) | update to existing rule | high |
| [Windows Vulnerable Driver Blocklist Disabled](pr-6471/rules/windows/registry/registry_set/registry_set_vulnerable_driver_blocklist_disable.kql) | update to existing rule | high |
| [Disable Windows Defender Functionalities Via Registry Keys](pr-6471/rules/windows/registry/registry_set/registry_set_windows_defender_tamper.kql) | update to existing rule | high |
| [Potential WSL InstallLocation Registry Key Modification](pr-6471/rules/windows/registry/registry_set/registry_set_wsl_installlocation_registry_key_modification.kql) | update to existing rule | medium |

## [#6470](https://github.com/SigmaHQ/sigma/pull/6470) fix: HackTool - CrackMapExec File Indicators - anchor output-file regexes to the Temp root

| Rule | Change | Level |
|---|---|---|
| [HackTool - CrackMapExec File Indicators](pr-6470/rules/windows/file/file_event/file_event_win_hktl_crackmapexec_indicators.kql) | update to existing rule | high |

## [#6464](https://github.com/SigmaHQ/sigma/pull/6464) feat(windows): detect potential Veeam credential access via psql.exe

| Rule | Change | Level |
|---|---|---|
| [Potential Veeam PostgreSQL Credential Table Query Via Psql.EXE](pr-6464/rules/windows/process_creation/proc_creation_win_psql_veeam_credential_query.kql) | new rule | medium |

