# [KV-LM-015] Remote Desktop Shadowing Initiated Without Consent

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1098.001, T1021.001, T1563.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Remote Desktop Shadowing Initiated Without Consent. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("mstsc.exe", "shadow.exe")
| where ProcessCommandLine has_any ("/shadow:", "/control", "/noConsent", "/noconsent", "/v:")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Helpdesk shadowing with explicit user consent may be allow-listed by support account and host group.

## Analyst Triage Steps
1. Verify with the account owner whether the remote desktop shadowing initiated without consent activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to remote desktop shadowing initiated without consent.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with remote desktop shadowing initiated without consent, and block confirmed malicious infrastructure.
