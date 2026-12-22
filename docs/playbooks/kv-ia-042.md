# [KV-IA-042] User Clicked Through Safe Links Warning Page

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for User Clicked Through Safe Links Warning Page using UrlClickEvents (MITRE ATT&CK T1566.002), correlating Account (AccountUpn); IP (IPAddress); URL (Url).

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `UrlClickEvents`
- **Entity mappings:** Account:FullName -> `AccountUpn`, IP:Address -> `IPAddress`, URL:Url -> `Url`

## Detection Query (KQL)
```kql
UrlClickEvents
| where Timestamp > ago(1h)
| where IsClickedThrough == true
| where ThreatTypes has_any ("Phish", "Malware") or DetectionMethods has_any ("SafeLinks", "Phish", "Malware")
| project Timestamp, AccountUpn, Url, IPAddress, ActionType, ThreatTypes, DetectionMethods, Workload
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching user clicked through safe links warning page and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering UrlClickEvents record(s) and pivot on AccountUpn, IPAddress, Url to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting UrlClickEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
