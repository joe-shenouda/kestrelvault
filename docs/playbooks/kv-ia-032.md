# [KV-IA-032] Service Principal Sign-In From Untrusted External IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1078.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Service Principal Sign-In From Untrusted External IP. The rule analyzes AADServicePrincipalSignInLogs telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AADServicePrincipalSignInLogs`
- **Entity mappings:** Account:FullName -> `ServicePrincipalName`, IP:Address -> `IPAddress`

## Detection Query (KQL)
```kql
let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1h) and ResultType == "0"
| extend ASN = tostring(AutonomousSystemNumber)
| where isnotempty(ASN) and ASN !in (TrustedASNs)
| where IPAddress !in (TrustedIPs) and isnotempty(IPAddress)
| project TimeGenerated, ServicePrincipalName, AppId, IPAddress, ASN, ResourceDisplayName, ClientCredentialType
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_asns`, `kv_trusted_ips`
- **Guidance:** Add sanctioned automation egress IPs to kv_trusted_ips and approved workloads to kv_approved_automation.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the service principal sign-in from untrusted external ip alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the service principal sign-in from untrusted external ip event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to service principal sign-in from untrusted external ip, then rotate credentials used on the host.
