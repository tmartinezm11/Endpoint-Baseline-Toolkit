# Endpoint Security Baseline & Anomaly Detection Toolkit

A modular, zero-dependency toolkit built in **native PowerShell** to capture a Windows endpoint's *known-good baseline*, detect configuration drift and persistence mechanisms, and generate triage-ready reports mapped to **MITRE ATT&CK**.

## Why I Built This

Commercial EDR agents detect threats by comparing endpoint state and behavior against a known baseline, but they largely operate as a black box. I built this toolkit from scratch to understand the exact Windows artifacts attackers modify after initial access—`Run/RunOnce` keys, services, scheduled tasks, local privileges, TCP sockets, and execution from user-writable folders—and to practice writing detection logic that actively reduces false positives.

## Architecture & Workflow

`Get-EndpointBaseline.ps1` (T0 & T1 JSON snapshots) → `Compare-Baseline.ps1` + `MitreMapping.psd1` (Diff engine & MITRE enrichment) → `Export-SecurityReport.ps1` (Offline Tier 2 SOC HTML report)

```text
Endpoint-Baseline-Toolkit/
├── src/
│   ├── Get-EndpointBaseline.ps1      # Telemetry collector (CIM, Registry, network, local accounts)
│   ├── MitreMapping.psd1             # Decoupled MITRE ATT&CK rule dictionary
│   ├── Compare-Baseline.ps1          # Snapshot diff engine with noise-reduction tuning
│   └── Export-SecurityReport.ps1     # Self-contained HTML report generator with HtmlEncode
├── tests/
│   └── Simulate-Persistence.ps1      # Benign, reversible lab simulation (-Cleanup)
├── docs/                             # Screenshots from isolated lab testing
├── snapshots/                        # Gitignored (local endpoint telemetry)
└── reports/                          # Gitignored (local diff JSON and HTML reports)
```

## Detection Coverage (MITRE ATT&CK)

| Rule / Artifact | Tactic | Technique | ID | Severity |
| :--- | :--- | :--- | :--- | :--- |
| New Run / RunOnce key | Persistence | Registry Run Keys / Startup Folder | `T1547.001` | High |
| Modified Run / RunOnce key | Persistence | Registry Run Keys / Startup Folder | `T1547.001` | Critical |
| New non-Microsoft service | Persistence | Create or Modify System Process: Windows Service | `T1543.003` | High |
| Modified service binary path | Privilege Escalation | Services Registry Permissions Weakness | `T1574.011` | Critical |
| New scheduled task | Persistence | Scheduled Task/Job: Scheduled Task | `T1053.005` | High |
| New Administrators group member | Privilege Escalation | Account Manipulation | `T1098` | Critical |
| New local user account | Persistence | Create Account: Local Account | `T1136.001` | High |
| New listening TCP port | Command and Control | Non-Standard Port | `T1571` | Medium |
| New outbound TCP connection | Command and Control | Application Layer Protocol: Web Protocols | `T1071.001` | Medium |
| Suspicious command line | Execution | Command and Scripting Interpreter: PowerShell | `T1059.001` | Critical |
| Process launched from writable path | Defense Evasion | Masquerading: Match Legitimate Name or Location | `T1036.005` | High |

### Key Design Decisions
* **Language-independent privilege auditing:** Local Administrators membership is resolved via the well-known SID (`S-1-5-32-544`), so the collector works identically on English and localized Windows installations.
* **Decoupled detection rules:** MITRE mappings, severities, and Tier 2 analyst notes live in `MitreMapping.psd1`, allowing tuning without modifying the diff engine code.
* **Alert tuning / noise reduction:** Newly spawned processes only trigger alerts when executed from user-writable directories (`Temp`, `AppData`, `Public`, `ProgramData`, `Downloads`) or when command-line arguments match obfuscation/evasion patterns.
* **Safe HTML reporting:** Every field pulled from the endpoint passes through `WebUtility::HtmlEncode()` before rendering, mitigating HTML injection/XSS when analysts inspect attacker-controlled strings (such as crafted command lines).

## Quick Start (Windows / PowerShell as Administrator)

```powershell
git clone [https://github.com/](https://github.com/)tmartinezm11/Endpoint-Baseline-Toolkit.git
cd Endpoint-Baseline-Toolkit
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# 1. Capture clean baseline (T0)
.\src\Get-EndpointBaseline.ps1
$t0 = (Get-ChildItem .\snapshots\baseline_*.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName

# 2. (Optional, isolated lab VM only) Simulate benign persistence and masquerading
.\tests\Simulate-Persistence.ps1
Start-Sleep -Seconds 2

# 3. Capture post-change snapshot (T1)
.\src\Get-EndpointBaseline.ps1
$t1 = (Get-ChildItem .\snapshots\baseline_*.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName

# 4. Compare snapshots and generate the HTML report
.\src\Compare-Baseline.ps1 -BaselinePath $t0 -CurrentPath $t1
$diff = (Get-ChildItem .\reports\diff_*.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
.\src\Export-SecurityReport.ps1 -DiffPath $diff

# 5. Restore the VM by removing all lab simulation artifacts
.\tests\Simulate-Persistence.ps1 -Cleanup
```

## Known Limitations & Roadmap

Because this toolkit relies on point-in-time snapshots, an artifact created and deleted between `T0` and `T1` will not appear in the diff. Planned improvements to close that gap include:

* Single orchestrator wrapper script (`Invoke-EndpointAudit.ps1`).
* Fileless persistence detection via **WMI Event Subscriptions** (`T1546.003`).
* Optional `SHA256` hash reputation lookup against the **VirusTotal** API.
* **Sysmon** / Windows Event Log correlation for continuous visibility.

## Disclaimer & Ethical Use

This project was built strictly for educational and defensive security (Blue Team) purposes. Only run the scripts and lab simulations on virtual machines you own or systems where you have explicit authorization.

## 👤 Autor

**Toni Martínez** — *Junior Cybersecurity & Data Analyst |*
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0077B5?style=flat&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/tonimartinezmartinez/) [![GitHub](https://img.shields.io/badge/GitHub-100000?style=flat&logo=github&logoColor=white)](https://github.com/tmartinezm11)
