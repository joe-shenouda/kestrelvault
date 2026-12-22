# [KV-LM-020] Single Account Authenticating to Unusual Host Count

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1021
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled LateralMovement detection for Single Account Authenticating to Unusual Host Count using IdentityLogonEvents (MITRE ATT&CK T1021), correlating Account (AccountName); Host (DeviceName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `IdentityLogonEvents`
- **Entity mappings:** Account:Name -> `AccountName`, Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
IdentityLogonEvents
| where Timestamp > ago(1h)
| where Protocol =~ "Kerberos"
| where isnotempty(DestinationDeviceName)
| summarize Timestamp = max(Timestamp), Targets = dcount(DestinationDeviceName), TargetList = make_set(DestinationDeviceName, 5), Logons = count() by AccountName, DeviceName
| where Targets >= 15
| project Timestamp, AccountName, DeviceName, Targets, TargetList, Logons
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Service accounts and vulnerability scanners in kv_approved_automation should be excluded after identity review.

## Analyst Triage Steps
1. Inspect the triggering IdentityLogonEvents record(s) and pivot on AccountName, DeviceName to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting IdentityLogonEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
