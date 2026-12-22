# [KV-LM-040] Unauthorized Ansible Execution Targeting Production Fleet

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1072
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
NRT LateralMovement detection for Unauthorized Ansible Execution Targeting Production Fleet using DeviceProcessEvents (MITRE ATT&CK T1072), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("ansible", "ansible-playbook", "ansible-playbook.exe", "ansible.exe", "ansible-pull", "python", "python3", "python.exe")
| where ProcessCommandLine has_any ("ansible-playbook", "ansible-pull", "ansible ")
| where ProcessCommandLine has_any ("-i ", "inventory", "prod", "production", "--limit", "playbook")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** CI/CD automation controllers and approved configuration-management accounts require a documented host and user exception.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
