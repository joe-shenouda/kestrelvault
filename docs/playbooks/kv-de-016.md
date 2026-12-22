# [KV-DE-016] Linux Shell History or Auth Log Cleared by User

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** DefenseEvasion
- **Techniques:** T1070.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Linux Shell History or Auth Log Cleared by User. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("rm", "truncate", "shred", "dd", "sh", "bash", "history")
| where ProcessCommandLine has_any (".bash_history", ".zsh_history", "/var/log/auth.log", "/var/log/secure", "history -c", "> /var/log", "truncate -s 0")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching linux shell history or auth log cleared by user and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the linux shell history or auth log cleared by user activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to linux shell history or auth log cleared by user.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with linux shell history or auth log cleared by user, and block confirmed malicious infrastructure.
