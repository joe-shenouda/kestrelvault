# [KV-PE-084] macOS Login Hook or Login Item Added via Command Line

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `Medium`
- **Tactics:** Persistence
- **Techniques:** T1547.015
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
macOS Login Hook or Login Item Added via Command Line. The rule analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where ProcessCommandLine has_any ("LoginHook", "logoutHook", "com.apple.loginwindow")
    or (FileName =~ "sfltool" and ProcessCommandLine has "add-item")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching macos login hook or login item added via command line and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the macos login hook or login item added via command line activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to macos login hook or login item added via command line.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with macos login hook or login item added via command line, and block confirmed malicious infrastructure.
