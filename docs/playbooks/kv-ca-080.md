# [KV-CA-080] Certificate Request Specifying Privileged Subject Alternative Name

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1649
- **Status:** `production` (`v1.0.0`) | **Tier:** `core`

## Description
Certificate Request Specifying Privileged Subject Alternative Name. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `TargetUserName`, IP:Address -> `IpAddress`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID in (4886, 4887)
| where tostring(Attributes) has_any ("SAN", "Subject Alternative Name", "dNSName", "userPrincipalName", "UPN")
| where tostring(Attributes) has_any ("Global Administrator", "Domain Admin", "Enterprise Admin", "administrator", "krbtgt")
| project TimeGenerated, Computer, Requester, TargetUserName, TemplateInternalName, Attributes, IpAddress
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Allow documented certificate migrations only after the CA owner confirms the subject and SAN policy.

## Analyst Triage Steps
1. Validate the certificate request specifying privileged subject alternative name directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
