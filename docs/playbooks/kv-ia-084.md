# [KV-IA-084] ScreenConnect Client Connecting to Unrecognized Relay Domain

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** InitialAccess
- **Techniques:** T1219, T1562.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
ScreenConnect Client Connecting to Unrecognized Relay Domain. The rule analyzes DeviceNetworkEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceNetworkEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceNetworkEvents
| where ActionType =~ "ConnectionSuccess"
| where InitiatingProcessFileName in~ ("ScreenConnect.ClientService.exe", "ScreenConnect.WindowsClient.exe", "ConnectWiseControl.Client.exe")
| where isnotempty(RemoteUrl) or isnotempty(RemoteIP)
| project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, InitiatingProcessFileName, RemoteIP, RemotePort, RemoteUrl
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching screenconnect client connecting to unrecognized relay domain and record every approved exception in change control.

## Analyst Triage Steps
1. Validate the screenconnect client connecting to unrecognized relay domain directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
