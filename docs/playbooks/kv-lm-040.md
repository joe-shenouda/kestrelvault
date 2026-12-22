# [KV-LM-040] Unauthorized Ansible Execution Targeting Production Fleet

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1072
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unauthorized Ansible Execution Targeting Production Fleet. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the unauthorized ansible execution targeting production fleet alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate unauthorized ansible execution targeting production fleet and determine scope.

## Containment Steps
1. Contain the affected entity associated with unauthorized ansible execution targeting production fleet using the least disruptive control and preserve evidence.
2. Remediate the root cause for unauthorized ansible execution targeting production fleet, rotate exposed credentials, and document the validation outcome.
