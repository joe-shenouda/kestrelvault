# [KV-CA-042] Remote Desktop Gateway Credential Spraying Activity

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.003, T1021.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Remote Desktop Gateway Credential Spraying Activity using CommonSecurityLog (MITRE ATT&CK T1110.003, T1021.001), correlating IP (SourceIP); Account (SampleUser).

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
| summarize TimeGenerated = max(TimeGenerated), Failures = count(), Targets = dcount(SourceUserName), UserList = make_set(SourceUserName, 5) by SourceIP
| where Targets >= 8
| extend SampleUser = tostring(UserList[0])
| project TimeGenerated, SourceIP, SampleUser, Targets, Failures
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching remote desktop gateway credential spraying activity and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering CommonSecurityLog record(s) and pivot on SourceIP, SampleUser to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting CommonSecurityLog evidence for incident response, and add vetted exclusions only after owner sign-off.
