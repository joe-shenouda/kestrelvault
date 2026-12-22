# [KV-EX-017] Curl or Wget Uploading Compressed Archive Externally

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1560.001, T1048.003
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Curl or Wget Uploading Compressed Archive Externally. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("curl.exe", "curl", "wget.exe", "wget")
| where ProcessCommandLine has_any ("-F", "--upload-file", "-T ", "--post-file", "--data-binary", "-X POST", "--method PUT")
| where ProcessCommandLine has_any (".zip", ".7z", ".rar", ".tar", ".gz", ".cab", ".iso")
| where ProcessCommandLine has_any ("http://", "https://", "ftp://")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching curl or wget uploading compressed archive externally and record every approved exception in change control.

## Analyst Triage Steps
1. Collect the process tree, command line, and signed parent for the curl or wget uploading compressed archive externally alert on the mapped host.
2. Review file origin, hash reputation, and outbound connections around the curl or wget uploading compressed archive externally event to scope execution and lateral movement.

## Containment Steps
1. Isolate the affected endpoint from the network while preserving memory, disk, and relevant log evidence.
2. Remove the persistence artifact or quarantine the binary tied to curl or wget uploading compressed archive externally, then rotate credentials used on the host.
