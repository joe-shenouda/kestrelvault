# [KV-CA-090] Workstation Answering Broadcast Name Resolution to Capture Hashes

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1557.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Workstation Answering Broadcast Name Resolution to Capture Hashes using SecurityEvent (MITRE ATT&CK T1557.001), correlating IP (IpAddress); Host (Workstation); Account (SampleUser).

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** IP:Address -> `IpAddress`, Host:HostName -> `Workstation`, Account:FullName -> `SampleUser`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4624 and LogonType == 3 and AuthenticationPackageName =~ "NTLM"
| where isnotempty(Workstation) and not(TargetUserName endswith "$")
| summarize TimeGenerated = max(TimeGenerated), Authentications = count(), Accounts = dcount(TargetUserName), AccountList = make_set(TargetUserName, 5) by IpAddress, Workstation
| where Accounts >= 3
| extend SampleUser = tostring(AccountList[0])
| project TimeGenerated, IpAddress, Workstation, SampleUser, Authentications, Accounts
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved vulnerability scanners and print servers should authenticate from dedicated service accounts on allow-listed hosts.

## Analyst Triage Steps
1. Inspect the triggering SecurityEvent record(s) and pivot on IpAddress, Workstation, SampleUser to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
