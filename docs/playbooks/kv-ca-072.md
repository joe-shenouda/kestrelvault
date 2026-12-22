# [KV-CA-072] Unauthorized Process Accessing Kubernetes Client Credentials

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Unauthorized Process Accessing Kubernetes Client Credentials. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:FullName -> `InitiatingProcessAccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where FolderPath has_any ("\\.kube\\", "/.kube/")
| where FileName in~ ("config", "kubeconfig")
| where InitiatingProcessFileName !in~ ("kubectl.exe", "kubectl", "helm.exe", "helm", "oc.exe", "code.exe", "docker.exe", "k9s.exe")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching unauthorized process accessing kubernetes client credentials and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the unauthorized process accessing kubernetes client credentials alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the unauthorized process accessing kubernetes client credentials event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to unauthorized process accessing kubernetes client credentials, then rotate credentials used on the host.
