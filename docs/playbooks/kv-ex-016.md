# [KV-EX-016] High-Volume Long Subdomain DNS Queries From Endpoint

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1048.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled Exfiltration detection for High-Volume Long Subdomain DNS Queries From Endpoint using DnsEvents (MITRE ATT&CK T1048.001), correlating IP (ClientIP); Host (Computer).

## Required Telemetry
- **Connectors:** Microsoft Sentinel
- **Tables:** `DnsEvents`
- **Entity mappings:** IP:Address -> `ClientIP`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
DnsEvents
| where TimeGenerated > ago(1h)
| where strlen(Name) >= 80 or Name matches regex @"^[a-z0-9_-]{30,}\\."
| summarize TimeGenerated = max(TimeGenerated), Queries = count(), Domains = dcount(Name), SampleDomain = any(Name) by ClientIP, Computer
| where Queries >= 50
| project TimeGenerated, ClientIP, Computer, Queries, Domains, SampleDomain
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved DNS security and content-filtering services should be allow-listed by host and domain.

## Analyst Triage Steps
1. Inspect the triggering DnsEvents record(s) and pivot on ClientIP, Computer to validate whether the activity matches an approved change or expected administrative workflow.
2. Quantify data volume, destination domains/IPs, and accessed files or mailboxes to scope potential data loss and identify staging artifacts.

## Containment Steps
1. Block egress destinations or revoke compromised OAuth/sharing tokens, disable affected accounts, and initiate data-breach preservation procedures.
2. Document root cause, preserve supporting DnsEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
