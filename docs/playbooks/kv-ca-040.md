# [KV-CA-040] Perimeter VPN Authentication Failures Across Distinct Users

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1552
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Perimeter VPN Authentication Failures Across Distinct Users. The rule analyzes CommonSecurityLog telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Common Event Format (CEF)
- **Tables:** `CommonSecurityLog`
- **Entity mappings:** Account:FullName -> `SampleUser`, IP:Address -> `DestinationIP`

## Detection Query (KQL)
```kql
CommonSecurityLog
| where TimeGenerated > ago(1h)
| where Activity has_any ("login", "authentication", "vpn") or DeviceEventClassID has_any ("auth", "vpn", "login")
| where EventOutcome =~ "failure" or DeviceAction =~ "failure" or DeviceAction =~ "deny" or DeviceAction =~ "blocked"
| summarize Failures = count(), Users = dcount(SourceUserName), UserList = make_set(SourceUserName, 5), Sources = dcount(SourceIP) by DestinationIP, DeviceName
| where Users >= 10
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), DestinationIP, DeviceName, SampleUser, Failures, Users, Sources
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching perimeter vpn authentication failures across distinct users and record every approved exception in change control.

## Analyst Triage Steps
1. Review the perimeter vpn authentication failures across distinct users network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for perimeter vpn authentication failures across distinct users.
