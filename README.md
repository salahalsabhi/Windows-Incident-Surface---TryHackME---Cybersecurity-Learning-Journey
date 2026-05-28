# Windows-Incident-Surface---TryHackME---Cybersecurity-Learning-Journey
I completed Windows Incident Surface room on TryHackMe! Learn how to implement DFIR techniques to explore the Windows incident surface.

# Windows Incident Surface - TryHackMe

![TryHackMe](https://img.shields.io/badge/TryHackMe-Windows_Incident_Surface-blue)
![DFIR](https://img.shields.io/badge/DFIR-Digital_Forensics-green)
![Windows](https://img.shields.io/badge/OS-Windows-blue)
![Status](https://img.shields.io/badge/Status-Completed-brightgreen)

A complete walkthrough and detailed notes for the **Windows Incident Surface** room on TryHackMe.

---

## 📖 Room Overview

This room focuses on **Digital Forensics and Incident Response (DFIR)** techniques on Windows systems. It teaches how to efficiently triage and investigate a compromised Windows machine by analyzing key forensic artifacts.

### Learning Objectives:
- Verify system tools and bring your own trusted tools
- Analyze environment variables and PowerShell profiles
- Investigate boot-time, logon-time, and startup programs
- Examine Registry keys for persistence mechanisms
- Analyze services, scheduled tasks, processes, and directories
- Hunt for suspicious artifacts in Temp folders and hidden volumes

---

## ✅ Key Findings & Artifacts

| Category                    | Suspicious Artifact                          | Details |
|---------------------------|---------------------------------------------|--------|
| PowerShell Profile        | `profile.ps1`                               | Malicious profile (clears logs, disables eventlog) |
| Userinit Registry         | `Userinit` key                              | Runs `cmd.exe` → `netsh.exe` |
| NetSh Helper DLL          | `fwshield.dll`                              | Suspicious NetShell helper |
| Running Service           | `LMVCSS`                                    | Runs `INITIAL_LANTERN.exe` |
| Non-running Service       | `aurora-agent`                              | Malicious executable |
| Temp Folder               | `C:\Users\Administrator\AppData\SpcTmp\`   | Contains `INITIAL_LANTERN.exe` + `Invoke-SocksProxy.psm1` |
| Hidden Volume             | Label: `Setups`                             | Suspicious hidden disk volume |

---

## 📋 Detailed Writeup

### 1. Preparation & Tooling
- Used trusted tools from `C:\Users\Administrator\Desktop\tools\shells`
- Restored clean PowerShell profile (`PS-DFIR-Profile.ps1`)

### 2. Environment Variables & Profiles
- Analyzed `ComSpec`, `Path`, `PSModulePath`, `TEMP`
- Discovered malicious PowerShell profile clearing logs and disabling Event Log

### 3. Registry Analysis
- Found suspicious `Userinit` value running `cmd.exe` → `netsh.exe`
- Discovered `fwshield.dll` under `HKLM:\SOFTWARE\Microsoft\NetSh`

### 4. Services & Scheduled Tasks
- `LMVCSS` service running `INITIAL_LANTERN.exe`
- `aurora-agent` service with malicious executable

### 5. Processes & Directories
- Suspicious activity in `C:\Users\Administrator\AppData\SpcTmp\`
- Malicious proxy script: `Invoke-SocksProxy.psm1`
- Hidden volume labeled `Setups`

---

## 📁 Repository Structure
Windows-Incident-Surface-TryHackMe/
├── README.md
├── notes.md                    # Full detailed notes
├── screenshots/                # Investigation screenshots
├── artifacts/                  # Extracted logs & reports
└── tools/                      # DFIR tools reference

---

## 🛠️ Skills Gained

- Windows DFIR fundamentals
- PowerShell profile abuse detection
- Registry persistence hunting
- Service and Scheduled Task analysis
- Temp folder & hidden volume investigation
- Mind mapping and artifact correlation

---
---
## ⚔️ MITRE ATT&CK Techniques Observed
---
| Technique | Description                           |
| --------- | ------------------------------------- |
| T1546.013 | PowerShell Profile Persistence        |
| T1070.003 | Clear Command History                 |
| T1070.001 | Clear Windows Event Logs              |
| T1562.002 | Disable Security Tools                |
| T1552.002 | Credentials in Registry               |
| T1574.007 | PATH / Environment Variable Hijacking |
| T1136     | Create Account                        |
| T1098     | Account Manipulation                  |
| T1078     | Valid Accounts                        |
| T1039     | Data from Network Shared Drive        |
| T1570     | Lateral Tool Transfer                 |
| T1021     | Remote Services                       |
| T1080     | Taint Shared Content                  |
| T1546     | Event Triggered Execution             |
| T1055     | Process Injection                     |
| T1036.009 | Break Process Trees                   |
| T1484.001 | Domain / Policy Modification          |
| TA0011    | Command and Control                   |
| TA0008    | Lateral Movement                      |

---
---
#####  🔍 Investigation Workflow
---
### 1️⃣ Environment Variables Analysis

Dump Environment Variables
set > env_vars.txt
type env_vars.txt
Important Variables to Review
ComSpec
Path
PSModulePath
TEMP
TMP
Suspicious Findings
Modified PowerShell profile
Event log clearing
History shredding
Credential registry modification
---
### 2️⃣ PowerShell Profile Investigation

Locate PowerShell
where powershell.exe
Check Existing Profiles
if exist "C:\Windows\System32\WindowsPowerShell\v1.0\profile.ps1"
Malicious Profile Contents
Set-PSReadlineOption -HistorySaveStyle SaveNothing
Remove-Item (Get-PSReadlineOption).HistorySavePath
wevtutil cl $_
Stop-Service -Name "eventlog"
Indicators
Event log deletion
PowerShell history destruction
WDigest credential modification
---
### 3️⃣ Restore Clean PowerShell Profile

ren PS-DFIR-Profile.ps1 profile.ps1
copy profile.ps1 C:\Windows\System32\WindowsPowerShell\v1.0\
---
### 4️⃣ Loaded PowerShell Modules

Enumerate Modules
Get-Module
Get-Module -ListAvailable
Findings
powershell-yaml
Pester
PSReadLine
---
### 5️⃣ System Profiling
Network Information
Get-CimInstance win32_networkadapterconfiguration -Filter IPEnabled=TRUE
OS Information
Get-CimInstance -ClassName Win32_OperatingSystem
Timezone
Get-Date
Get-TimeZone
---
### 6️⃣ Group Policy Analysis
Export RSOP Report
Get-GPResultantSetOfPolicy -ReportType HTML
Findings
Suspicious security policies
Potentially weakened defenses

### 7️⃣ User & Session Investigation
Enumerate Users
Get-LocalUser
Findings
Multiple admin accounts
Deliberate typo account
Guest account enabled
Weak account configuration
Group Memberships
Get-LocalGroupMember
Logged-in Sessions
.\PsLoggedon64.exe
Findings
Guest session active
Multiple administrator sessions
---
### 8️⃣ Network Connections Analysis
Active TCP Connections
Get-NetTCPConnection |
select Local*, Remote*, State, OwningProcess,
@{n="ProcName";e={(Get-Process -Id $_.OwningProcess).ProcessName}},
@{n="ProcPath";e={(Get-Process -Id $_.OwningProcess).Path}}
Suspicious Findings
ssh.exe
AnyDesk
INITIAL_LANTERN.exe
Temp directory execution
---
### 9️⃣ Network Shares
Get-CimInstance -Class Win32_Share
Findings
Default administrative shares only
🔥 Firewall Investigation
Firewall Profiles
Get-NetFirewallProfile
Findings
All profiles disabled
Firewall Rules
.\fw-summary.ps1
Findings
AnyDesk-related rules
Suspicious path-based rules
---
---
## 🔄 Boot-Time Persistence
Autoruns Boot Entries
.\autorunsc64.exe -a b * -h
Findings
autochk.exe
Hash verification performed
🚪 Startup Programs
Enumerate Startup Commands
Get-CimInstance Win32_StartupCommand
Findings
Name	User
RunWallpaperSetup	Guest
AnyDesk	Public
SecurityHealth	Public
🔐 Logon Persistence
Autoruns Logon Entries
.\autorunsc64.exe -a l * -h
Suspicious Registry Key
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit
Finding
cmd.exe /c "start /min netsh.exe -c"
🧩 Registry Investigation
Investigate Winlogon
Get-ItemProperty
Investigate NetSh Registry Hive
Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\NetSh"
Suspicious DLL
fwshield : .\fwshield.dll
Why Suspicious?
Non-standard entry
Relative path usage
DLL sideloading behavior
Potential persistence via NetShell
⚙️ Services Investigation
Running Services
Get-CimInstance Win32_Service
Suspicious Service
LMVCSS
Malicious Path
C:\Users\Administrator\AppData\SpcTmp\
⏰ Scheduled Tasks
Enumerate Tasks
Get-CimInstance -Namespace "Root/Microsoft/Windows/TaskScheduler"
Findings
aurora-agent-program-update
aurora-agent-signature-update
Suspicious Binary
aurora-agent-util.exe
🧬 Process Investigation
Enumerate Processes
Get-WmiObject -Class Win32_Process
Key Findings
Process	Notes
INITIAL_LANTERN.exe	Suspicious executable
ssh.exe	SSH connection attempts
aurora-agent	Malicious service process
Parent Process Findings
services[.]exe
📂 Temp Directory Hunting
Enumerate Temp Directories
Get-ChildItem -Path "C:\Users\*\AppData\Local\Temp"
Findings
Suspicious executables
Aurora agent artifacts
🚨 Suspicious Directory
C:\Users\Administrator\AppData\SpcTmp\
Contents
File	Description
INITIAL_LANTERN.exe	Suspicious executable
Invoke-SocksProxy.psm1	Proxy PowerShell module
💽 Disk Volume Analysis
Enumerate Volumes
Get-CimInstance -ClassName Win32_Volume
Findings
Hidden NTFS volume without drive letter
🚩 Key Indicators of Compromise (IOCs)
IOC	Type
INITIAL_LANTERN.exe	Malware
fwshield.dll	Suspicious DLL
Invoke-SocksProxy.psm1	Proxy tool
AnyDesk	Remote access
aurora-agent-util.exe	Fake security agent
ssh.exe	Lateral movement
Guest account	Persistence
🧪 Important Commands Cheat Sheet
Network Connections
Get-NetTCPConnection
Services
Get-CimInstance Win32_Service
Startup Commands
Get-CimInstance Win32_StartupCommand
Scheduled Tasks
Get-CimInstance -Namespace "Root/Microsoft/Windows/TaskScheduler"
Processes
Get-WmiObject Win32_Process
Shares
Get-CimInstance Win32_Share
Firewall
Get-NetFirewallProfile
📚 Skills Gained
Windows DFIR methodology
Persistence hunting
Registry forensics
Live-response analysis
Service triage
Process investigation
Network artifact analysis
ATT&CK mapping
IOC discovery
Incident correlation
🎯 Final Takeaways
---
---
This investigation demonstrated how multiple low-level Windows artifacts can be correlated to uncover attacker persistence and suspicious activity.

The biggest lesson learned:

DFIR is not about looking at one artifact — it’s about correlating evidence across the entire Windows incident surface.
---
## 📎 References
TryHackMe
MITRE ATT&CK
Sysinternals Suite
Microsoft Learn PowerShell
---
⭐ Author

DFIR & SOC Enthusiast
Windows Incident Response | Threat Hunting | Malware Analysis | Blue Team Operations
---
---
## ⭐ Credits & Resources

- **Room**: [Windows Incident Surface - TryHackMe](https://tryhackme.com/room/windowsincidentsurface)
- Completed on: May 28, 2026

---

**Made with passion for DFIR & Blue Team Defense** 🛡️
My [X] link: [https://x.com/charisma1385/status/2060051500852716021]
My LinkedIn link:[https://www.linkedin.com/feed/update/urn:li:activity:7465817513159770112/]

---

## #TryHackMe #DFIR #WindowsForensics #IncidentResponse #BlueTeam #Cybersecurity #DigitalForensics #WindowsInternals #InfoSec #MalwareAnalysis
