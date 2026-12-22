# [KV-CA-043] Cloud Linux Fleet Distributed SSH Authentication Spray

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** CredentialAccess
- **Techniques:** T1552
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Cloud Linux Fleet Distributed SSH Authentication Spray. The rule analyzes Syslog telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Failures = count(), Hosts = dcount(HostName), HostList = make_set(HostName, 5) by CollectorHostName
| where Failures >= 50 and Hosts >= 2
| project TimeGenerated = now(), CollectorHostName, Failures, Hosts, HostList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude vulnerability scanners and jump hosts by dedicated collector hostname after change approval.

## Analyst Triage Steps
1. Review the cloud linux fleet distributed ssh authentication spray network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for cloud linux fleet distributed ssh authentication spray.
