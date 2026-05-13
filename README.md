# Splunk SOC Detection Lab

## Overview
Built a home SOC lab using Splunk Enterprise, Sysmon, Ubuntu Server, and Windows 11.

The purpose of this project was to learn:
- SIEM fundamentals
- endpoint telemetry
- Windows event logging
- Sysmon process creation logging
- detection engineering
- troubleshooting telemetry pipelines

---

## Lab Environment

### Systems
- Ubuntu 24 Server
- Windows 11 VM
- VirtualBox
- Splunk Enterprise
- Splunk Universal Forwarder
- Sysmon

---

## Detections Built

### PowerShell Spawning CMD
Detected PowerShell spawning cmd.exe using Sysmon Event ID 1 process creation telemetry.

### Local Administrator Account Creation
Detected:
- local user creation
- administrator group assignment

Relevant Windows Security Event IDs:
- 4720 → User account created
- 4732 → User added to local administrator group

---

## Example SPL Queries

### Sysmon Process Creation
```spl
index=* sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
```

### PowerShell spawning CMD
```spl
index=* EventCode=1 "powershell.exe" "cmd.exe"
```

### User Account Creation
```spl
index=* EventCode=4720
```

### Admin Group Addition
```spl
index=* EventCode=4732
```

---

## Problems Encountered

### Ubuntu 24 / Splunk Installation Issues
Encountered startup and service management issues during Splunk installation on Ubuntu 26, had to switch over to Ubuntu Server 24.

### VirtualBox Networking Issues
Troubleshot NAT networking and forwarding connectivity between the Windows endpoint and Splunk server.

### Logging Gap
Initially, account creation and administrator group events were not appearing in Splunk.

Resolved by:
- enabling advanced Windows auditing
- validating local event generation
- verifying telemetry forwarding

### Sysmon Parsing Issues
Initially received raw XML blobs instead of properly parsed fields until Splunk TA configurations were corrected.

---

## Lessons Learned

This project taught me:
- how SIEM telemetry pipelines work
- how endpoint logs are generated and forwarded
- how attackers establish persistence
- the importance of validating logging pipelines
- how to troubleshoot missing telemetry

---
## MITRE ATT&CK Mapping

| Activity | Technique | ATT&CK ID |
|---|---|---|
| PowerShell execution | PowerShell | T1059.001 |
| CMD spawned from PowerShell | Command and Scripting Interpreter | T1059 |
| Local account creation | Create Account: Local Account | T1136.001 |
| Adding user to Administrators group | Account Manipulation | T1098 |
| Process creation telemetry via Sysmon | Process Discovery / Monitoring | T1057 |
| Windows event log collection | Indicator Collection | T1005 |

---

## Detection Logic

### PowerShell spawning CMD

This behavior can indicate:
- script execution
- malicious automation
- attacker hands-on-keyboard activity
- malware spawning secondary shells

MITRE Mapping:
- T1059
- T1059.001

---

### Local Administrator Account Creation

Attackers commonly:
- create persistence accounts
- elevate privileges
- maintain access after compromise

Detection queries:

```spl
index=* EventCode=4720
```

```spl
index=* EventCode=4732
```

MITRE Mapping:
- T1136.001
- T1098
