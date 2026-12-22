# [KV-DE-004] Local System Audit Policy Disabled via Auditpol

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1562.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Local System Audit Policy Disabled via Auditpol. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "auditpol.exe"
| where ProcessCommandLine has_any ("/clear", "/set", "/disable", "disable", "clear")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching local system audit policy disabled via auditpol and record every approved exception in change control.

## Analyst Triage Steps
1. Compare the local system audit policy disabled via auditpol control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to local system audit policy disabled via auditpol, then verify logging and alerts remain enabled.
