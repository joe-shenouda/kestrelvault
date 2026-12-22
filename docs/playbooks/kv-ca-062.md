# [KV-CA-062] Unexpected Process Reading Linux Kerberos Ticket Cache

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1558
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unexpected Process Reading Linux Kerberos Ticket Cache. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where FileName startswith "krb5cc" or FolderPath has_any ("/tmp/krb5cc", "/run/user/")
| where InitiatingProcessFileName !in~ ("sshd", "sshd-session", "kinit", "sudo", "systemd", "gssproxy")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unexpected process reading linux kerberos ticket cache and record every approved exception in change control.

## Analyst Triage Steps
1. Validate the unexpected process reading linux kerberos ticket cache directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
