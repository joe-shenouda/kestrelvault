# [KV-IA-079] macOS Quarantine Attribute Stripped Prior to Execution

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1553.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Near-real-time detection of xattr invoked to remove the macOS Gatekeeper quarantine flag.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "xattr"
| where ProcessCommandLine has_any ("-d", "-c", "-r") and ProcessCommandLine has "com.apple.quarantine"
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified MDM package installers by initiating process path.

## Analyst Triage Steps
1. Inspect the target file path in ProcessCommandLine and check its code signature.

## Containment Steps
1. Isolate the macOS endpoint and quarantine the unverified binary.
