# [KV-CA-060] Non-SSH Process Bulk Reading User Private Key Files

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Non-SSH Process Bulk Reading User Private Key Files. The rule analyzes DeviceFileEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceFileEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceFileEvents
| where FolderPath has_any ("\\.ssh\\", "/.ssh/")
| where FileName in~ ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")
| where not(FileName endswith ".pub")
| where InitiatingProcessFileName !in~ ("ssh.exe", "sshd", "ssh-agent", "git.exe", "code.exe", "scp.exe")
| summarize Files = dcount(FileName), FileList = make_set(FileName, 5) by DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName
| where Files >= 2
| project Timestamp = now(), DeviceName, AccountName = InitiatingProcessAccountName, InitiatingProcessFileName, Files, FileList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching non-ssh process bulk reading user private key files and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the non-ssh process bulk reading user private key files alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the non-ssh process bulk reading user private key files event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to non-ssh process bulk reading user private key files, then rotate credentials used on the host.
