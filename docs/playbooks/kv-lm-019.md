# [KV-LM-019] WinRM Session Originating From Non-Windows Host

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** LateralMovement
- **Techniques:** T1562.001, T1021.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
WinRM Session Originating From Non-Windows Host. Analyzes DeviceNetworkEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceNetworkEvents`
- **Entity mappings:** IP:Address -> `RemoteIP`

## Detection Query (KQL)
```kql
DeviceNetworkEvents
| where Timestamp > ago(1h)
| where ActionType =~ "InboundConnectionAccepted"
| where LocalPort in (5985, 5986)
| where isnotempty(RemoteIP) and ipv4_is_private(RemoteIP) == false
| summarize Sessions = count(), Hosts = dcount(DeviceName), HostList = make_set(DeviceName, 5) by RemoteIP
| where Sessions >= 3
| project Timestamp = now(), RemoteIP, Sessions, Hosts, HostList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Published WinRM relays need a documented external address exception approved by network security.

## Analyst Triage Steps
1. Verify with the account owner whether the winrm session originating from non-windows host activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to winrm session originating from non-windows host.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with winrm session originating from non-windows host, and block confirmed malicious infrastructure.
