# [KV-IA-042] User Clicked Through Safe Links Warning Page

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
User Clicked Through Safe Links Warning Page. The rule analyzes UrlClickEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the delivered message or click tied to user clicked through safe links warning page for sender authentication, URL chain, and recipient scope.
2. Confirm whether any recipient interacted with the lure and correlate that activity with sign-in and endpoint telemetry.

## Containment Steps
1. Purge the matching message tenant-wide and block the sender, URL, or file hash in the relevant policy.
2. Revoke sessions and reset credentials for any user who interacted with the user clicked through safe links warning page lure.
