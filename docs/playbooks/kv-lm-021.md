# [KV-LM-021] Single Source Triggering NTLM Admin Logons Across Fleet

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1550.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Single Source Triggering NTLM Admin Logons Across Fleet. Analyzes DeviceLogonEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceLogonEvents`
- **Entity mappings:** IP:Address -> `RemoteIP`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceLogonEvents
| where Timestamp > ago(1h)
| where ActionType =~ "LogonSuccess" and IsLocalAdmin == true and Protocol =~ "NTLM"
| summarize Hosts = dcount(DeviceName), HostList = make_set(DeviceName, 5), Logons = count() by RemoteIP, AccountName
| where Hosts >= 5
| project Timestamp = now(), RemoteIP, AccountName, Hosts, HostList, Logons
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved vulnerability scanners and deployment accounts must be allow-listed by account and source host.

## Analyst Triage Steps
1. Validate the single source triggering ntlm admin logons across fleet directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
