# [KV-EX-016] High-Volume Long Subdomain DNS Queries From Endpoint

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1048.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
High-Volume Long Subdomain DNS Queries From Endpoint. Analyzes DnsEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Sentinel
- **Tables:** `DnsEvents`
- **Entity mappings:** IP:Address -> `ClientIP`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
DnsEvents
| where TimeGenerated > ago(1h)
| where strlen(Name) >= 80 or Name matches regex @"^[a-z0-9_-]{30,}\\."
| summarize Queries = count(), Domains = dcount(Name), SampleDomain = any(Name) by ClientIP, Computer
| where Queries >= 50
| project TimeGenerated = now(), ClientIP, Computer, Queries, Domains, SampleDomain
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved DNS security and content-filtering services should be allow-listed by host and domain.

## Analyst Triage Steps
1. Validate the high-volume long subdomain dns queries from endpoint directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
