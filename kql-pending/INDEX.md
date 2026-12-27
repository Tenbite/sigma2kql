# Pending rules from open SigmaHQ pull requests

> [!CAUTION]
> These rules come from **open pull requests that SigmaHQ has not reviewed or merged**. They may change, be rejected, or be wrong. Machine-converted and untested. Use for early hunting only.

Rebuilt 2026-12-27 13:36 UTC from 300 open pull requests. When a pull request is merged or closed, its pending rules are removed automatically on the next run.

## [#6865](https://github.com/SigmaHQ/sigma/pull/6865) new: Shell Authenticity Check By SSH Honeypot Filter Script

| Rule | Change | Level |
|---|---|---|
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

## [#6843](https://github.com/SigmaHQ/sigma/pull/6843) fix: HackTool - CrackMapExec Execution - match any hash instead of the NTHASH placeholder

| Rule | Change | Level |
|---|---|---|
| [HackTool - CrackMapExec Execution](pr-6843/rules/windows/process_creation/proc_creation_win_hktl_crackmapexec_execution.kql) | update to existing rule | high |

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

## [#6822](https://github.com/SigmaHQ/sigma/pull/6822) new: RNSMWARE ransomware and NemesIIS Autohunt worm and loader rules

| Rule | Change | Level |
|---|---|---|
| [NemesIIS Autohunt Loader File Indicators](pr-6822/rules-emerging-threats/2026/Malware/NemesIIS-Autohunt/file_event_win_malware_nemesiis_autohunt_loader_indicators.kql) | new rule | high |
| [NemesIIS Autohunt Worm And Loader Scheduled Task Creation](pr-6822/rules-emerging-threats/2026/Malware/NemesIIS-Autohunt/proc_creation_win_malware_nemesiis_autohunt_schtasks_persistence.kql) | new rule | high |
| [RNSMWARE Ransomware File Indicators](pr-6822/rules-emerging-threats/2026/Malware/RNSMWARE-Ransomware/file_event_win_malware_rnsmware_ransomware_indicators.kql) | new rule | high |
| [RNSMWARE Ransomware Pre-Encryption Commands](pr-6822/rules-emerging-threats/2026/Malware/RNSMWARE-Ransomware/proc_creation_win_malware_rnsmware_ransomware_pre_encryption.kql) | new rule | high |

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
| [ASP.NET Machine Key Registry Access](pr-6750/rules/windows/builtin/security/win_security_aspnet_machine_key_registry_access.kql) | new rule | medium |
| [ASP.NET Machine Key Discovery Via Admin Tooling](pr-6750/rules/windows/process_creation/proc_creation_win_aspnet_machine_key_discovery_tooling.kql) | new rule | medium |
| [Findstr Search For ASP.NET Machine Key Values](pr-6750/rules/windows/process_creation/proc_creation_win_findstr_aspnet_machine_key.kql) | new rule | medium |
| [Reg.EXE Query Of ASP.NET Machine Keys](pr-6750/rules/windows/process_creation/proc_creation_win_reg_query_aspnet_machine_keys.kql) | new rule | medium |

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

## [#6500](https://github.com/SigmaHQ/sigma/pull/6500) new: Contagious Interview (DPRK) EtherHiding Chain - Emerging Threat And Hunting Rules

| Rule | Change | Level |
|---|---|---|
| [Contagious Interview Loader Artefacts Or Persistence Created - MacOS](pr-6500/rules-emerging-threats/2026/TA/Contagious-Interview/file_event_macos_mal_contagious_interview_vs_cache_artefacts.kql) | new rule | high |
| [NetSupport Client Dropped Into SettingSync ResCache Masquerade Path](pr-6500/rules-emerging-threats/2026/TA/Contagious-Interview/file_event_win_mal_contagious_interview_netsupport_settingsync.kql) | new rule | high |
| [Contagious Interview Loader Artefacts Created In User .vs_cache Folder - Windows](pr-6500/rules-emerging-threats/2026/TA/Contagious-Interview/file_event_win_mal_contagious_interview_vs_cache_artefacts.kql) | new rule | high |
| [Contagious Interview Implant Run Key Persistence](pr-6500/rules-emerging-threats/2026/TA/Contagious-Interview/registry_set_mal_contagious_interview_run_key_persistence.kql) | new rule | high |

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

## [#6459](https://github.com/SigmaHQ/sigma/pull/6459) new: COM TypeLib hijack via scriptlet moniker + script runtime loaded by Explorer

| Rule | Change | Level |
|---|---|---|
| [Windows Script Host Or Scriptlet Runtime Loaded By Explorer](pr-6459/rules/windows/image_load/image_load_explorer_script_runtime_load.kql) | new rule | high |
| [COM TypeLib Hijack Via Scriptlet Or Remote Moniker](pr-6459/rules/windows/registry/registry_set/registry_set_persistence_typelib_script_moniker.kql) | new rule | high |

## [#6456](https://github.com/SigmaHQ/sigma/pull/6456) new: Potential Launch Agent/Daemon Masquerading As Apple

| Rule | Change | Level |
|---|---|---|
| [Potential Launch Agent/Daemon Masquerading As Apple](pr-6456/rules/macos/file_event/file_event_macos_launch_item_masquerading_as_apple.kql) | new rule | medium |

## [#6452](https://github.com/SigmaHQ/sigma/pull/6452) Add Azazel ransom note creation rule for Linux

| Rule | Change | Level |
|---|---|---|
| [Azazel Ransom Note Creation - Linux](pr-6452/rules-emerging-threats/2026/TA/Azazel/file_event_lnx_azazel_ransom_note.kql) | new rule | high |

## [#6451](https://github.com/SigmaHQ/sigma/pull/6451) Add macOS encoded payload piped to shell rule

| Rule | Change | Level |
|---|---|---|
| [Suspicious Encoded Payload Piped To Shell - macOS](pr-6451/rules/macos/process_creation/proc_creation_macos_susp_encoded_payload_piped_to_shell.kql) | new rule | medium |

## [#6450](https://github.com/SigmaHQ/sigma/pull/6450) Expand macOS keychain credential access coverage

| Rule | Change | Level |
|---|---|---|
| [Credentials from Password Stores - Keychain](pr-6450/rules/macos/process_creation/proc_creation_macos_creds_from_keychain.kql) | update to existing rule | medium |

## [#6449](https://github.com/SigmaHQ/sigma/pull/6449) Add macOS browser credential and cookie store access rule

| Rule | Change | Level |
|---|---|---|
| [Potential Browser Credential and Cookie Store Access - macOS](pr-6449/rules/macos/process_creation/proc_creation_macos_browser_credential_store_access.kql) | new rule | medium |

## [#6444](https://github.com/SigmaHQ/sigma/pull/6444) new: papercut exploitation rules for CVE-2026-81578 and CVE-2026-82078

| Rule | Change | Level |
|---|---|---|
| [PaperCut MF/NG Potential Exploitation for Arbitrary Code Execution](pr-6444/rules-emerging-threats/2023/TA/PaperCut-Print-Management-Exploitation/proc_creation_win_papercut_print_management_exploitation_pc_app.kql) | update to existing rule | high |
| [Potential PaperCut NG/MF Tapestry Page Webshell Plant - Linux](pr-6444/rules-emerging-threats/2026/Exploits/CVE-2026-81578/file_event_lnx_exploit_cve_2026_81578_papercut_tapestry_webshell_plant.kql) | new rule | medium |
| [Suspicious PaperCut Class File Drop in Server Lib - Linux](pr-6444/rules-emerging-threats/2026/Exploits/CVE-2026-81578/file_event_lnx_exploit_cve_2026_82078_susp_class_drop.kql) | new rule | medium |
| [Potential PaperCut NG/MF Tapestry Page Webshell Plant](pr-6444/rules-emerging-threats/2026/Exploits/CVE-2026-81578/file_event_win_exploit_cve_2026_81578_papercut_tapestry_webshell_plant.kql) | new rule | medium |
| [Suspicious PaperCut Class File Drop in Server Lib - Windows](pr-6444/rules-emerging-threats/2026/Exploits/CVE-2026-81578/file_event_win_exploit_cve_2026_82078_susp_class_drop.kql) | new rule | medium |
| [Suspicious Child Process Spawned by PaperCut Application Server](pr-6444/rules-emerging-threats/2026/Exploits/CVE-2026-81578/proc_creation_lnx_exploit_cve_2026_81578_papercut_susp_child_process.kql) | new rule | high |

## [#6443](https://github.com/SigmaHQ/sigma/pull/6443) Detection vstest susp location

| Rule | Change | Level |
|---|---|---|
| [Potential Proxy Execution Via VSTest From Suspicious Location](pr-6443/rules/windows/process_creation/proc_creation_win_vstest_susp_location.kql) | new rule | medium |

## [#6438](https://github.com/SigmaHQ/sigma/pull/6438) Add Linux rule: Potential Shell Or Command Execution Via Xargs

| Rule | Change | Level |
|---|---|---|
| [Potential Shell Or Command Execution Via Xargs](pr-6438/rules/linux/process_creation/proc_creation_lnx_xargs_shell_execution.kql) | new rule | high |

## [#6437](https://github.com/SigmaHQ/sigma/pull/6437) Add Linux rule: Potential Shell Or Command Execution Via GDB

| Rule | Change | Level |
|---|---|---|
| [Potential Shell Or Command Execution Via GDB](pr-6437/rules/linux/process_creation/proc_creation_lnx_gdb_shell_execution.kql) | new rule | high |

## [#6436](https://github.com/SigmaHQ/sigma/pull/6436) Add Linux rule: Potential Command Execution Via Tcpdump Postrotate Command

| Rule | Change | Level |
|---|---|---|
| [Potential Command Execution Via Tcpdump Postrotate Command](pr-6436/rules/linux/process_creation/proc_creation_lnx_tcpdump_postrotate_command.kql) | new rule | high |

## [#6435](https://github.com/SigmaHQ/sigma/pull/6435) Add Linux rule: Potential Command Execution Via Tar Checkpoint Or To-Command

| Rule | Change | Level |
|---|---|---|
| [Potential Command Execution Via Tar Checkpoint Or To-Command](pr-6435/rules/linux/process_creation/proc_creation_lnx_tar_command_execution.kql) | new rule | high |

## [#6434](https://github.com/SigmaHQ/sigma/pull/6434) Add Linux rule: Potential Execution Or Persistence Via Systemd-Run

| Rule | Change | Level |
|---|---|---|
| [Potential Execution Or Persistence Via Systemd-Run](pr-6434/rules/linux/process_creation/proc_creation_lnx_susp_systemd_run_execution.kql) | new rule | medium |

## [#6426](https://github.com/SigmaHQ/sigma/pull/6426) New Rule: Suspicious Child Process Spawned By IntelliTrace.EXE

| Rule | Change | Level |
|---|---|---|
| [Suspicious Child Process Spawned By IntelliTrace.EXE](pr-6426/rules/windows/process_creation/proc_creation_win_intellitrace_susp_child.kql) | new rule | medium |

## [#6425](https://github.com/SigmaHQ/sigma/pull/6425) CredUI.DLL Loaded By Uncommon Process - add Spotify filter

| Rule | Change | Level |
|---|---|---|
| [CredUI.DLL Loaded By Uncommon Process](pr-6425/rules/windows/image_load/image_load_dll_credui_uncommon_process_load.kql) | update to existing rule | medium |

## [#6424](https://github.com/SigmaHQ/sigma/pull/6424) fix: Remote Access Tool - ScreenConnect Installation Execution - remove optional '&c=' parameter

| Rule | Change | Level |
|---|---|---|
| [Remote Access Tool - ScreenConnect Installation Execution](pr-6424/rules/windows/process_creation/proc_creation_win_remote_access_tools_screenconnect_installation_cli_param.kql) | update to existing rule | medium |

## [#6423](https://github.com/SigmaHQ/sigma/pull/6423) Remote File Download Via Xsd.EXE

| Rule | Change | Level |
|---|---|---|
| [Remote File Download Via Xsd.EXE](pr-6423/rules/windows/process_creation/proc_creation_win_xsd_remote_download.kql) | new rule | medium |

## [#6422](https://github.com/SigmaHQ/sigma/pull/6422) New Rule: Potentially Suspicious Child Process Of VSLaunchBrowser

| Rule | Change | Level |
|---|---|---|
| [Potentially Suspicious Child Process Of VSLaunchBrowser](pr-6422/rules/windows/process_creation/proc_creation_win_vslaunchbrowser_susp_child.kql) | new rule | medium |

