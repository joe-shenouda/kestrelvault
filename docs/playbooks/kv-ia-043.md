# [KV-IA-043] URL Clicked Before Post-Delivery Phishing Removal

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for URL Clicked Before Post-Delivery Phishing Removal using EmailPostDeliveryEvents, UrlClickEvents (MITRE ATT&CK T1566.002), correlating Account (AccountUpn); IP (IPAddress); URL (Url).

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `EmailPostDeliveryEvents`, `UrlClickEvents`
- **Entity mappings:** Account:FullName -> `AccountUpn`, IP:Address -> `IPAddress`, URL:Url -> `Url`

## Detection Query (KQL)
```kql
let Zaps = EmailPostDeliveryEvents
| where Timestamp > ago(2h)
| where ActionType has_any ("Phish ZAP", "Malware ZAP", "Admin Submission", "Soft Delete")
| project ZapTime = Timestamp, NetworkMessageId, ZapAction = ActionType, ActionResult;
UrlClickEvents
| where Timestamp > ago(2h) and IsClickedThrough == true
| join kind=inner (Zaps) on NetworkMessageId
| where Timestamp <= ZapTime
| project TimeGenerated = Timestamp, AccountUpn, Url, IPAddress, ZapTime, ZapAction, ActionResult
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching url clicked before post-delivery phishing removal and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering EmailPostDeliveryEvents, UrlClickEvents record(s) and pivot on AccountUpn, IPAddress, Url to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting EmailPostDeliveryEvents, UrlClickEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
