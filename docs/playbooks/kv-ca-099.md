# [KV-CA-099] PKINIT Authentication Using Externally Issued or Forged Cert

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1649
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for PKINIT Authentication Using Externally Issued or Forged Cert using SecurityEvent (MITRE ATT&CK T1649), correlating Account (TargetUserName); IP (IpAddress); Host (Computer).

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
1. Inspect the triggering SecurityEvent record(s) and pivot on TargetUserName, IpAddress, Computer to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting SecurityEvent evidence for incident response, and add vetted exclusions only after owner sign-off.
