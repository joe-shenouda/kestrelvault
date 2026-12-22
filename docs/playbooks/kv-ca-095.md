# [KV-CA-095] Resource-Based Constrained Delegation Added to Server Object

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess, Persistence
- **Techniques:** T1098, T1558.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Detects modifications to the AllowedToActOnBehalfOfOtherIdentity attribute on directory computer objects.

## Required Telemetry
- **Connectors:** Microsoft Sentinel
- **Tables:** `IdentityDirectoryEvents`
- **Entity mappings:** Account:Name -> `AccountName`, Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
IdentityDirectoryEvents
| where Timestamp > ago(1h) and ActionType == "Account Constrained Delegation changed"
| where tostring(AdditionalFields) has "msDS-AllowedToActOnBehalfOfOtherIdentity"
| project Timestamp, AccountName, TargetAccountDisplayName, DeviceName, AdditionalFields
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude sanctioned server provisioning workflows by initiating service account.

## Analyst Triage Steps
1. Review the delegated principal added in AdditionalFields.

## Containment Steps
1. Revert the delegation attribute and audit recent S4U2Proxy logons to TargetAccountDisplayName.
