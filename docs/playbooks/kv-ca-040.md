# [KV-CA-040] Perimeter VPN Authentication Failures Across Distinct Users

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1552
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Perimeter VPN Authentication Failures Across Distinct Users using CommonSecurityLog (MITRE ATT&CK T1552), correlating Account (SampleUser); IP (DestinationIP).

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
| summarize TimeGenerated = max(TimeGenerated), Failures = count(), Users = dcount(SourceUserName), UserList = make_set(SourceUserName, 5), Sources = dcount(SourceIP) by DestinationIP, DeviceName
| where Users >= 10
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated, DestinationIP, DeviceName, SampleUser, Failures, Users, Sources
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching perimeter vpn authentication failures across distinct users and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering CommonSecurityLog record(s) and pivot on SampleUser, DestinationIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting CommonSecurityLog evidence for incident response, and add vetted exclusions only after owner sign-off.
