# False-Positive Triage & Rule Tuning Notes (Qwen-Assisted)

## Observed Baseline Noise

| Event ID | Wazuh Rule | Triggered Process / Script | Root Cause | Tuning Action |
| :--- | :--- | :--- | :--- | :--- |
| `4688` | `67027` | `svchost.exe` -> `ProvTool.exe /turn 5 /source LogonIdleTask` (`DC01$`) | Routine Windows logon/idle provisioning task | Scope process-creation alerts specifically to `powershell.exe` / `pwsh.exe` rather than generic `4688` volume. |
| `4104` | `91816` | `$null = secedit /export /cfg $env:temp/secexport.cfg; ... LSAAnonymousNameLookup` | Automated CIS/SCA security configuration check | Exclude known `secedit` benchmark checks or require suspicious execution flags (`-enc`, `FromBase64String`, `IEX`) for high-severity alerts. |
| `4103` / `40961` / `40962` | N/A (Local) | `PSConsoleHostReadLine`, `Set-StrictMode`, console startup | Normal interactive PowerShell host initialization | Focus SIEM rules on `4104` `data.win.eventdata.scriptBlockText` rather than raw console startup events. |

## High-Signal Detection Criteria (`data.win.eventdata.scriptBlockText`)

* **Encoded / Obfuscated Execution:** `-EncodedCommand` (or shorthand `-enc` / `-e`), `[System.Convert]::FromBase64String`
* **Dynamic Execution / Download Cradles:** `Invoke-Expression` (`IEX`), `Net.WebClient`, `DownloadString`, `Invoke-WebRequest`
* **Defense Evasion:** `-WindowStyle Hidden`, `-ExecutionPolicy Bypass`, AMSI bypass patterns
