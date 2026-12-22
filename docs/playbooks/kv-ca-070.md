# [KV-CA-070] Authentication Policy Modified to Cache Cleartext Passwords

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552, T1003.001, T1112
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Authentication Policy Modified to Cache Cleartext Passwords. The rule analyzes DeviceRegistryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has "\\Control\\SecurityProviders\\WDigest"
| where RegistryValueName =~ "UseLogonCredential"
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching authentication policy modified to cache cleartext passwords and record every approved exception in change control.

## Analyst Triage Steps
1. Compare the authentication policy modified to cache cleartext passwords control-plane event with an approved change ticket, pipeline run, or deployment window.
2. Review the caller identity, source IP, target resource, and recent role or secret access around the operation.

## Containment Steps
1. Revert the unauthorized cloud configuration change and rotate any credentials, keys, or secrets exposed by it.
2. Restrict the caller or remove the role assignment tied to authentication policy modified to cache cleartext passwords, then verify logging and alerts remain enabled.
