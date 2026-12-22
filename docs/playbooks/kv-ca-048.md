# [KV-CA-048] ActiveSync Protocol Credential Spray From Foreign Network

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
ActiveSync Protocol Credential Spray From Foreign Network. The rule analyzes SigninLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `SigninLogs`
- **Entity mappings:** IP:Address -> `IPAddress`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053")
| where ClientAppUsed =~ "Exchange ActiveSync"
| where isnotempty(IPAddress) and IPAddress !in (TrustedIPs)
| where isnotempty(Location)
| summarize Failures = count(), Targets = dcount(UserPrincipalName), UserList = make_set(UserPrincipalName, 5) by IPAddress, Location
| where Targets >= 6
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), IPAddress, Location, SampleUser, Targets, Failures
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Exclude verified administrative workflows matching activesync protocol credential spray from foreign network and record every approved exception in change control.

## Analyst Triage Steps
1. Review the activesync protocol credential spray from foreign network network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for activesync protocol credential spray from foreign network.
