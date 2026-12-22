# [KV-LM-010] Single Internal Host Sweeping SSH Across Subnet

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1562.001, T1021.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Single Internal Host Sweeping SSH Across Subnet. Analyzes DeviceNetworkEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceNetworkEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceNetworkEvents
| where Timestamp > ago(1h)
| where ActionType =~ "ConnectionSuccess" and RemotePort == 22
| where InitiatingProcessFileName in~ ("ssh.exe", "ssh", "plink.exe", "putty.exe", "python.exe", "python3", "nmap.exe")
| summarize DistinctHosts = dcount(RemoteIP), HostList = make_set(RemoteIP, 5), Attempts = count() by DeviceName, AccountName = InitiatingProcessAccountName
| where DistinctHosts >= 10
| project Timestamp = now(), DeviceName, AccountName, DistinctHosts, HostList, Attempts
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved configuration-management and vulnerability-scanning hosts require a named device exception.

## Analyst Triage Steps
1. Compare the single internal host sweeping ssh across subnet change with approved mailbox, Teams, or workflow administration for the mapped user.
2. Inspect the affected mailbox rules, delegation, connectors, and sharing settings to identify what was added or changed.

## Containment Steps
1. Revert the unauthorized mailbox, transport, or workflow configuration and preserve the audit record.
2. Revoke sessions and reset credentials for the mailbox owner if the change was unauthorized, then monitor for re-creation.
