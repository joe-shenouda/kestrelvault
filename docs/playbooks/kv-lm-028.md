# [KV-LM-028] Interactive Shell Exec Invoked Across Multiple AKS Pods

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1609
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled LateralMovement detection for Interactive Shell Exec Invoked Across Multiple AKS Pods using AKSAudit (MITRE ATT&CK T1609), correlating Account (Username); IP (SourceIP).

## Required Telemetry
- **Connectors:** Azure Kubernetes Service
- **Tables:** `AKSAudit`
- **Entity mappings:** Account:FullName -> `Username`, IP:Address -> `SourceIP`

## Detection Query (KQL)
```kql
AKSAudit
| where TimeGenerated > ago(1h)
| where RequestUri has "/exec"
| extend Username = tostring(User.username), SourceIP = tostring(SourceIps[0])
| summarize TimeGenerated = max(TimeGenerated), Pods = dcount(PodName), PodList = make_set(PodName, 5), Calls = count() by Username, SourceIP
| where Pods >= 3
| project TimeGenerated, Username, SourceIP, Pods, PodList, Calls
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Break-glass debugging sessions by the platform team should be tied to an incident and limited to one pod at a time.

## Analyst Triage Steps
1. Inspect the triggering AKSAudit record(s) and pivot on Username, SourceIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Trace parent-child process trees and network connections across source and destination hosts to map the lateral path and identify compromised credentials.

## Containment Steps
1. Isolate both source and destination hosts, revoke compromised accounts/Kerberos tickets, and block unauthorized remote administration paths.
2. Document root cause, preserve supporting AKSAudit evidence for incident response, and add vetted exclusions only after owner sign-off.
