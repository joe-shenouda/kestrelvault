# [KV-IA-116] Perimeter VPN Gateway Distributed Authentication Spray

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1078
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled InitialAccess detection for Perimeter VPN Gateway Distributed Authentication Spray using CommonSecurityLog (MITRE ATT&CK T1078), correlating Account (SampleUser); IP (DestinationIP); Host (DeviceName).

## Required Telemetry
- **Connectors:** Common Event Format (CEF)
- **Tables:** `CommonSecurityLog`
- **Entity mappings:** Account:FullName -> `SampleUser`, IP:Address -> `DestinationIP`, Host:HostName -> `DeviceName`

## Detection Query (KQL)
```kql
CommonSecurityLog
| where TimeGenerated > ago(1h)
| where Activity has_any ("login", "authentication", "vpn") or DeviceEventClassID has_any ("auth", "vpn", "login")
| where EventOutcome =~ "failure" or DeviceAction =~ "failure" or DeviceAction =~ "deny" or DeviceAction =~ "blocked"
| summarize TimeGenerated = max(TimeGenerated), Failures = count(), Users = dcount(SourceUserName), UserList = make_set(SourceUserName, 5), DistinctSources = dcount(SourceIP) by DestinationIP, DeviceName
| where Users >= 10 and Failures >= 25
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated, DestinationIP, DeviceName, Failures, Users, DistinctSources, SampleUser
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved penetration tests and vendor maintenance windows must be registered with the network security team.

## Analyst Triage Steps
1. Inspect the triggering CommonSecurityLog record(s) and pivot on SampleUser, DestinationIP, DeviceName to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting CommonSecurityLog evidence for incident response, and add vetted exclusions only after owner sign-off.
