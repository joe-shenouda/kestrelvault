# [KV-CA-102] Cloud Instance Metadata Endpoint Token Extraction Anomaly

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.005
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Detects interactive shell or script utilities querying the cloud instance metadata service for identity tokens.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where Timestamp > ago(1h)
| where ProcessCommandLine has "169.254.169.254" and ProcessCommandLine has_any ("identity", "oauth2", "token")
| where FileName in~ ("powershell.exe", "pwsh.exe", "curl.exe", "curl", "wget", "python.exe", "python3")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified deployment bootstrap scripts running under system maintenance accounts.

## Analyst Triage Steps
1. Inspect managed identity sign-in logs for subsequent control-plane API calls.

## Containment Steps
1. Isolate the workload and restrict or detach the compromised managed identity.
