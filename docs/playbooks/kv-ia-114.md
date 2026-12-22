# [KV-IA-114] Azure DevOps Personal Access Token Used From New Geography

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1550.001, T1528, T1098.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled InitialAccess detection for Azure DevOps Personal Access Token Used From New Geography using AzureDevOpsAuditing (MITRE ATT&CK T1550.001, T1528, T1098.001), correlating Account (ActorUPN); IP (IpAddress).

## Required Telemetry
- **Connectors:** Azure DevOps
- **Tables:** `AzureDevOpsAuditing`
- **Entity mappings:** Account:FullName -> `ActorUPN`, IP:Address -> `IpAddress`

## Detection Query (KQL)
```kql
let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);
AzureDevOpsAuditing
| where TimeGenerated > ago(1h)
| where isnotempty(IpAddress) and IpAddress !in (TrustedIPs)
| where AuthenticationMechanism has_any ("PAT", "PersonalAccessToken", "Personal Access Token") or Details has_any ("PersonalAccessToken", "pat")
| summarize TimeGenerated = max(TimeGenerated), Operations = count(), Areas = dcount(Area), Projects = dcount(ProjectName) by ActorUPN, IpAddress
| where Operations >= 5
| project TimeGenerated, ActorUPN, IpAddress, Operations, Areas, Projects
```

## Tuning & Exclusions
- **Watchlists:** `kv_trusted_ips`
- **Guidance:** Add approved office, VPN, and build-agent egress addresses to kv_trusted_ips.

## Analyst Triage Steps
1. Inspect the triggering AzureDevOpsAuditing record(s) and pivot on ActorUPN, IpAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Correlate the source IP, ASN/geolocation, user agent, and authentication or delivery telemetry to distinguish malicious entry from legitimate external access.

## Containment Steps
1. Block malicious source IPs/domains or sender infrastructure, revoke compromised sessions, and reset affected account credentials and MFA methods.
2. Document root cause, preserve supporting AzureDevOpsAuditing evidence for incident response, and add vetted exclusions only after owner sign-off.
