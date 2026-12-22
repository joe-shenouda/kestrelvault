# [KV-EX-028] AWS CLI Syncing Corporate Files to External S3 Bucket

- **Platform:** `m365` | **Kind:** `NRT` | **Severity:** `High`
- **Tactics:** Exfiltration
- **Techniques:** T1567.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
AWS CLI Syncing Corporate Files to External S3 Bucket. Analyzes DeviceProcessEvents telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Microsoft Defender XDR
- **Tables:** `DeviceProcessEvents`
- **Entity mappings:** Host:HostName -> `DeviceName`, Account:Name -> `AccountName`

## Detection Query (KQL)
```kql
DeviceProcessEvents
| where FileName in~ ("aws.exe", "aws")
| where ProcessCommandLine has_any ("s3 cp", "s3 sync", "s3 mv")
| where ProcessCommandLine has_any ("s3://", "--endpoint-url", "--recursive")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved AWS data pipelines should run from dedicated build hosts and documented destination buckets.

## Analyst Triage Steps
1. Review the aws cli syncing corporate files to external s3 bucket alert with the mapped entities and confirm whether the triggering activity was authorized.
2. Correlate surrounding telemetry for the same actor, host, or IP to validate aws cli syncing corporate files to external s3 bucket and determine scope.

## Containment Steps
1. Contain the affected entity associated with aws cli syncing corporate files to external s3 bucket using the least disruptive control and preserve evidence.
2. Remediate the root cause for aws cli syncing corporate files to external s3 bucket, rotate exposed credentials, and document the validation outcome.
