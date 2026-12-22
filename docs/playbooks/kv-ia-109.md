# [KV-IA-109] Unauthenticated Container Registry Pull From External IP

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `Medium`
- **Tactics:** InitialAccess
- **Techniques:** T1190
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Unauthenticated Container Registry Pull From External IP using ContainerRegistryRepositoryEvents (MITRE ATT&CK T1190), correlating IP (CallerIpAddress).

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
| summarize TimeGenerated = max(TimeGenerated), Pulls = count(), Repositories = dcount(Repository), Tags = dcount(Tag), RepoList = make_set(Repository, 5) by CallerIpAddress
| where Pulls >= 10
| project TimeGenerated, CallerIpAddress, Pulls, Repositories, Tags, RepoList
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Disable anonymous ACR pull unless explicitly approved; add trusted scanner addresses to kv_trusted_ips.

## Analyst Triage Steps
1. Inspect the triggering ContainerRegistryRepositoryEvents record(s) and pivot on CallerIpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting ContainerRegistryRepositoryEvents evidence for incident response, and add vetted exclusions only after owner sign-off.
