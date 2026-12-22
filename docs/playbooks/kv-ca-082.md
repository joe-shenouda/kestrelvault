# [KV-CA-082] Key Credential Link Attribute Added to Privileged Directory Object

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess, Persistence
- **Techniques:** T1098, T1556.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Alerts when msDS-KeyCredentialLink is modified on an Active Directory account outside standard enrollment.

## Required Telemetry
- **Connectors:** Microsoft Sentinel
- **Tables:** `IdentityDirectoryEvents`
- **Entity mappings:** Account:Name -> `AccountName`, Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
IdentityDirectoryEvents
| where Timestamp > ago(1h) and ActionType == "Account KeyCredentialLink changed"
| where AccountName != TargetAccountDisplayName
| project Timestamp, AccountName, TargetAccountDisplayName, DeviceName, DestinationDeviceName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude Windows Hello for Business provisioning service accounts if applicable.

## Analyst Triage Steps
1. Confirm whether TargetAccountDisplayName is a privileged user or computer object.

## Containment Steps
1. Clear the unauthorized msDS-KeyCredentialLink value and revoke active Kerberos tickets.
