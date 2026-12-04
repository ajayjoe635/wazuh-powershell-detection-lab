# Lab Troubleshooting & Verification Log

1. **Network & Agent Connectivity**
   * Migrated `DC01` to DHCP on `192.168.1.x/24` and verified Wazuh Agent `001` connects to Manager `192.168.1.15:1514`.
   * Confirmed baseline Security logs (`60106`, `60137`, `67027`) actively indexing in Wazuh.

2. **Diagnosing Missing `4104` Alerts**
   * Queried `Microsoft-Windows-PowerShell/Operational` locally via `Get-WinEvent` and confirmed Event ID `4104` was logging on `DC01`.
   * Audited `C:\Program Files (x86)\ossec-agent\ossec.conf` and confirmed `Microsoft-Windows-PowerShell/Operational` was not yet configured under `<localfile>`.
   * Cleared overly narrow DQL filter (`rule.id: 60102`) while keeping `agent.id: 001` pinned to `DC01`.

3. **Applying Fix & Validating Telemetry**
   * Added `<localfile>` block for `Microsoft-Windows-PowerShell/Operational` (`eventchannel`) using an elevated editor.
   * Restarted `WazuhSvc` (`Restart-Service -Name wazuh`) and confirmed `Running` status.
   * Verified Event ID `4104` ingestion and rule `91816` (*MITRE T1082*) firing in Wazuh with decoded script text in `data.win.eventdata.scriptBlockText`.
