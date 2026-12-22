# [KV-LM-039] Single SSH Key Authenticating Across Unrelated Linux VMs

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1552.004, T1021.004
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Single SSH Key Authenticating Across Unrelated Linux VMs. Analyzes DeviceLogonEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceLogonEvents`
- **Entity mappings:** Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceLogonEvents
| where Timestamp > ago(1h)
| where ActionType =~ "LogonSuccess" and Protocol =~ "Ssh"
| summarize Hosts = dcount(DeviceName), HostList = make_set(DeviceName, 5), Logons = count() by AccountName
| where Hosts >= 5
| project Timestamp = now(), AccountName, Hosts, HostList, Logons
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved automation accounts using SSH keys across a documented fleet should be excluded by account name.

## Analyst Triage Steps
1. Review the single ssh key authenticating across unrelated linux vms network event with the mapped host, source, and destination to determine whether the access was sanctioned.
2. Correlate firewall, VPN, RDP, SSH, and authentication logs around the same window to scope the exposure.

## Containment Steps
1. Block the confirmed malicious source or destination and close the exposed service or tunnel.
2. Isolate affected hosts, revoke credentials used over the connection, and validate perimeter rules for single ssh key authenticating across unrelated linux vms.
