# [KV-IA-118] Linux Cloud VM SSH Brute-Force Followed by Root or Sudo Login

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1110.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Linux Cloud VM SSH Brute-Force Followed by Root or Sudo Login using Syslog (MITRE ATT&CK T1110.001), correlating Host (HostName).

## Required Telemetry
- **Connectors:** Syslog via AMA
- **Tables:** `Syslog`
- **Entity mappings:** Host:HostName -> `HostName`

## Detection Query (KQL)
```kql
Syslog
| where TimeGenerated > ago(1h)
| where ProcessName has "sshd"
| where SyslogMessage has_any ("Failed password", "Accepted password", "Accepted publickey")
| summarize TimeGenerated = max(TimeGenerated), Failures = countif(SyslogMessage has "Failed password"), Accepted = countif(SyslogMessage has_any ("Accepted password for root", "Accepted publickey for root", "Accepted password for ubuntu", "Accepted publickey for ubuntu")) by HostName
| where Failures >= 10 and Accepted > 0
| project TimeGenerated, HostName, Failures, Accepted
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Allow-list authorized bastion source IPs at the host firewall and avoid password authentication for privileged Linux accounts.

## Analyst Triage Steps
1. Inspect the triggering Syslog record(s) and pivot on HostName to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting Syslog evidence for incident response, and add vetted exclusions only after owner sign-off.
