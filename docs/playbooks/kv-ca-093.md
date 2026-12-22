# [KV-CA-093] Enterprise Certificate Authority Private Key Backup or Export

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.004, T1649
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Enterprise Certificate Authority Private Key Backup or Export. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where Timestamp > ago(1h)
| where FileName =~ "certutil.exe"
| where ProcessCommandLine has_any ("-backupKey", "-restoreKey", "-exportPFX", "-importPFX", "-backupDB")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved CA backup and restore windows must be change-controlled and tied to the certificate services owner.

## Analyst Triage Steps
1. Validate the enterprise certificate authority private key backup or export directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
