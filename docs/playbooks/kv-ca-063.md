# [KV-CA-063] macOS Security Utility Invoked to Dump Keychain Secrets

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1555.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
macOS Security Utility Invoked to Dump Keychain Secrets. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("security", "security.exe")
| where ProcessCommandLine has_any ("dump-keychain", "find-generic-password", "find-internet-password", "export", "keychain")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching macos security utility invoked to dump keychain secrets and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the macos security utility invoked to dump keychain secrets alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the macos security utility invoked to dump keychain secrets event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to macos security utility invoked to dump keychain secrets, then rotate credentials used on the host.
