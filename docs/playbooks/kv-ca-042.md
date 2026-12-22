# [KV-CA-042] Remote Desktop Gateway Credential Spraying Activity

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003, T1021.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Remote Desktop Gateway Credential Spraying Activity. The rule analyzes CommonSecurityLog telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Common Event Format (CEF)
- **Tables:** `CommonSecurityLog`
- **Entity mappings:** IP:Address -> `SourceIP`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
CommonSecurityLog
| where TimeGenerated > ago(1h)
| where DestinationPort == 3389 or Activity has_any ("rdp", "remote desktop", "gateway") or DeviceEventClassID has_any ("rdp", "gateway")
| where EventOutcome =~ "failure" or DeviceAction =~ "failure" or DeviceAction =~ "deny" or DeviceAction =~ "blocked"
| summarize Failures = count(), Targets = dcount(SourceUserName), UserList = make_set(SourceUserName, 5) by SourceIP
| where Targets >= 8
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated = now(), SourceIP, SampleUser, Targets, Failures
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching remote desktop gateway credential spraying activity and record every approved exception in change control.

## Analyst Triage Steps
1. Review the remote desktop gateway credential spraying activity network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for remote desktop gateway credential spraying activity.
