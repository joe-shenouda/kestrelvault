# [KV-CA-099] PKINIT Authentication Using Externally Issued or Forged Cert

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1649
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
PKINIT Authentication Using Externally Issued or Forged Cert. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `TargetUserName`, IP:Address -> `IpAddress`, Host:HostName -> `Computer`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4768 and Status == "0x0"
| where isnotempty(CACertificateHash) and isnotempty(CertificateDatabaseHash)
| project TimeGenerated, Computer, TargetUserName, IpAddress, CACertificateHash, CertificateDatabaseHash, SubjectKeyIdentifier, Attributes
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** All issued certificates must be traceable to an enrollment event; exclude only approved smart-card CAs.

## Analyst Triage Steps
1. Validate the pkinit authentication using externally issued or forged cert directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
