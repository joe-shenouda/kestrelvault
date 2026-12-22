# [KV-CA-043] Cloud Linux Fleet Distributed SSH Authentication Spray

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1552
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Cloud Linux Fleet Distributed SSH Authentication Spray using Syslog (MITRE ATT&CK T1552), correlating Host (CollectorHostName).

## Required Telemetry
- **Connectors:** Syslog via AMA
- **Tables:** `Syslog`
- **Entity mappings:** Host:HostName -> `CollectorHostName`

## Detection Query (KQL)
```kql
Syslog
| where TimeGenerated > ago(1h)
| where ProcessName has "sshd"
| where SyslogMessage has_any ("Failed password", "Invalid user", "Failed publickey", "Connection closed by authenticating user")
| summarize TimeGenerated = max(TimeGenerated), Failures = count(), Hosts = dcount(HostName), HostList = make_set(HostName, 5) by CollectorHostName
| where Failures >= 50 and Hosts >= 2
| project TimeGenerated, CollectorHostName, Failures, Hosts, HostList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude vulnerability scanners and jump hosts by dedicated collector hostname after change approval.

## Analyst Triage Steps
1. Inspect the triggering Syslog record(s) and pivot on CollectorHostName to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting Syslog evidence for incident response, and add vetted exclusions only after owner sign-off.
