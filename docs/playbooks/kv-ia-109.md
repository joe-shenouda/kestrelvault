# [KV-IA-109] Unauthenticated Container Registry Pull From External IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unauthenticated Container Registry Pull From External IP. The rule analyzes ContainerRegistryRepositoryEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Container Registry
- **Tables:** `ContainerRegistryRepositoryEvents`
- **Entity mappings:** IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
ContainerRegistryRepositoryEvents
| where TimeGenerated > ago(1h)
| where OperationName has_any ("Pull", "Download")
| where (isempty(Identity) or Identity has_any ("anonymous", "Anonymous"))
| where isnotempty(CallerIpAddress) and CallerIpAddress !in (TrustedIPs)
| summarize Pulls = count(), Repositories = dcount(Repository), Tags = dcount(Tag), RepoList = make_set(Repository, 5) by CallerIpAddress
| where Pulls >= 10
| project TimeGenerated = now(), CallerIpAddress, Pulls, Repositories, Tags, RepoList
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Disable anonymous ACR pull unless explicitly approved; add trusted scanner addresses to kv_trusted_ips.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the unauthenticated container registry pull from external ip alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the unauthenticated container registry pull from external ip event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to unauthenticated container registry pull from external ip, then rotate credentials used on the host.
