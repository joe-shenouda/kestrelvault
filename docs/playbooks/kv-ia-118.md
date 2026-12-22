# [KV-IA-118] Linux Cloud VM SSH Brute-Force Followed by Root or Sudo Login

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1110.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Linux Cloud VM SSH Brute-Force Followed by Root or Sudo Login. The rule analyzes Syslog telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Failures = countif(SyslogMessage has "Failed password"), Accepted = countif(SyslogMessage has_any ("Accepted password for root", "Accepted publickey for root", "Accepted password for ubuntu", "Accepted publickey for ubuntu")) by HostName
| where Failures >= 10 and Accepted > 0
| project TimeGenerated = now(), HostName, Failures, Accepted
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Allow-list authorized bastion source IPs at the host firewall and avoid password authentication for privileged Linux accounts.

## Analyst Triage Steps
1. Review the linux cloud vm ssh brute-force followed by root or sudo login network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for linux cloud vm ssh brute-force followed by root or sudo login.
