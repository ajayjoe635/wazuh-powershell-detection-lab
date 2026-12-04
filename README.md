# wazuh-powershell-detection-lab
Hands-on SOC detection engineering lab in Wazuh SIEM covering Windows process creation (4688 / rule 67027) and PowerShell Script Block logging (4104 / rule 91816), log forwarding configuration, false-positive tuning, and local Qwen LLM analysis.



wazuh-powershell-detection-lab/
├── README.md
├── config/
│   └── ossec-agent-powershell-localfile.xml
├── samples/
│   ├── sanitized-4688-67027-event.json
│   └── sanitized-4104-91816-event.json
├── tuning/
│   └── qwen-false-positive-notes.md
└── docs/
    └── lab-verification-log.md






# PowerShell Script Block & Process Execution Detection Lab (Wazuh SIEM)

Hands-on SOC detection engineering lab focused on Windows process creation (`4688`) and PowerShell Script Block logging (`4104`), SIEM ingestion troubleshooting, false-positive analysis, and rule-tuning workflows assisted by a local Qwen LLM.

## Lab Architecture & Topology

* **Endpoint / Domain Controller (`DC01`):** Windows Server VM on a `192.168.1.x/24` bridged subnet (DHCP-addressed), running Wazuh Agent `001` (`WazuhSvc`) and local PowerShell Script Block Logging.
* **SIEM / Wazuh Manager (`192.168.1.15`):** Receives agent telemetry over TCP `1514` and indexes alerts in Wazuh.
* **Attacker / Testing Host:** Kali Linux VM on the same `192.168.1.x/24` bridged subnet used for lab testing and validation.
* **Local LLM Workflow:** Local Qwen model used to inspect sanitized event JSON, identify noisy baseline patterns, and draft rule/filter tuning hypotheses.

## What Was Built & Validated

1. **Network & Agent Baseline**
   * Moved `DC01` to DHCP on the `192.168.1.x/24` subnet and verified active connectivity from Agent `001` to Wazuh Manager `192.168.1.15`.
2. **Process Creation Visibility (`4688` -> Rule `67027`)**
   * Confirmed Windows process creation events (`EventID: 4688`) flow into Wazuh under rule `67027` (*"A process was created."*), including `data.win.eventdata.newProcessName`, `data.win.eventdata.parentProcessName`, and `data.win.eventdata.commandLine`.
3. **PowerShell Script Block Collection (`4104` -> Rule `91816`)**
   * Verified locally in `Microsoft-Windows-PowerShell/Operational` that Event ID `4104` script blocks were being generated on `DC01`.
   * Identified that `C:\Program Files (x86)\ossec-agent\ossec.conf` initially lacked a `<localfile>` entry for `Microsoft-Windows-PowerShell/Operational`.
   * Updated `ossec.conf` (via elevated editor) to collect `Microsoft-Windows-PowerShell/Operational` using `eventchannel`, restarted `WazuhSvc` as Administrator, and verified `4104` events and rule `91816` (*"Powershell script querying system environment variables"*, MITRE `T1082` – *Discovery*) appearing in Wazuh.

## Key Findings & False-Positive Observations

* **Search & Filter Scoping:** Filtering strictly by a single `rule.id` (such as `rule.id: 60102`) can hide valid `4688` (`67027`) or `4104` (`91816`) events; keeping `agent.id: 001` while clearing unrelated `rule.id` filters isolates `DC01` telemetry cleanly.
* **Decoded Payload Location:** In Wazuh `4104` JSON alerts, script content appears in `data.win.eventdata.scriptBlockText`.
* **Baseline Noise to Tune:**
  * High-frequency `67027` events include routine OS/background activity (for example, `svchost.exe` launching system tasks under `DC01$`).
  * `4104` / `91816` hits can include automated configuration or benchmark checks (such as exporting local security policy via `secedit` into `$env:temp` to inspect `LSAAnonymousNameLookup`) as well as routine console startup/readline chatter (`4103`, `40961`, `40962`, `53504`).

## Detection & Tuning Workflow

1. **Sanitize Telemetry:** Strip internal hostnames, domain names, user accounts, file paths, and lab IP addresses before sharing event samples.
2. **Isolate Signal vs. Noise:** Compare benign administrative/assessment script blocks against targeted test runs (such as `-EncodedCommand` execution).
3. **Refine Detection Logic:** Scope alerts to high-signal indicators (encoded payloads, suspicious execution chains, unexpected parent/child processes) while excluding verified baseline assessment/admin patterns.

## Disclaimer

Built strictly in an isolated home-lab environment for defensive security engineering, log analysis, and detection tuning education. Sanitize all exported logs before publishing. USE FOR EDUCATIONAL PURPOSES!!! NOT LIABLE FOR ANY DAMAGES IT MAY CAUSE










    
