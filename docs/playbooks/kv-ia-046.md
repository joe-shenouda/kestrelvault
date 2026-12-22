# [KV-IA-046] External Teams Message Containing High-Risk URL or File Share

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1566.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Correlates Safe Links URL clicks inside Microsoft Teams with external or suspicious destinations.

## Required Telemetry
- **Connectors:** Microsoft Defender for Office 365
- **Tables:** `UrlClickEvents`
- **Entity mappings:** Account:FullName -> `AccountUpn`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
UrlClickEvents
| where Timestamp > ago(1h) and Workload =~ "Teams"
| where ActionType in~ ("ClickBlocked", "ClickAllowed") and isnotempty(ThreatTypes)
| project Timestamp, AccountUpn, Url, ThreatTypes, ActionType, IPAddress
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude internal security awareness simulation domains.

## Analyst Triage Steps
1. Inspect Url and review the user's SigninLogs for anomalous logins after the click.

## Containment Steps
1. Revoke active sessions if credential entry is suspected and block the external tenant domain.
