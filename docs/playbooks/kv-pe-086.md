# [KV-PE-086] Local Account Configured to Hide From Interactive Logon Screen

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Persistence
- **Techniques:** T1564.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Local Account Configured to Hide From Interactive Logon Screen. The rule analyzes DeviceRegistryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceRegistryEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
DeviceRegistryEvents
| where RegistryKey has "\\SpecialAccounts\\UserList"
| where RegistryValueData == "0"
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** No local account should be hidden from the logon screen; any approved kiosk configuration needs a named account exception.

## Analyst Triage Steps
1. Verify with the account owner whether the local account configured to hide from interactive logon screen activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to local account configured to hide from interactive logon screen.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with local account configured to hide from interactive logon screen, and block confirmed malicious infrastructure.
