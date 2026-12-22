# [KV-IA-043] URL Clicked Before Post-Delivery Phishing Removal

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
URL Clicked Before Post-Delivery Phishing Removal. The rule analyzes EmailPostDeliveryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
1. Review the delivered message or click tied to url clicked before post-delivery phishing removal for sender authentication, URL chain, and recipient scope.
2. Confirm whether any recipient interacted with the lure and correlate that activity with sign-in and endpoint telemetry.

## Containment Steps
1. Purge the matching message tenant-wide and block the sender, URL, or file hash in the relevant policy.
2. Revoke sessions and reset credentials for any user who interacted with the url clicked before post-delivery phishing removal lure.
