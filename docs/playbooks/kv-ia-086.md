# [KV-IA-086] Unauthorized Cloudflared Tunnel Launched Outside Approved Hosts

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1572
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
NRT InitialAccess detection for Unauthorized Cloudflared Tunnel Launched Outside Approved Hosts using DeviceProcessEvents (MITRE ATT&CK T1572), correlating Host (DeviceName); Account (AccountName).

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName =~ "cloudflared.exe"
| where ProcessCommandLine has_any ("tunnel", "--url", "quick")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unauthorized cloudflared tunnel launched outside approved hosts and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering DeviceProcessEvents record(s) and pivot on DeviceName, AccountName to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting DeviceProcessEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
