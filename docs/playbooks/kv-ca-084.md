# [KV-CA-084] Machine Account Authenticating Over NTLM to Certificate Web Endpoint

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1649, T1550.002
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Machine Account Authenticating Over NTLM to Certificate Web Endpoint using W3CIISLog (MITRE ATT&CK T1649, T1550.002), correlating Account (csUserName); Host (Computer); IP (cIP).

## Required Telemetry
- **Connectors:** Windows IIS Logs via AMA
- **Tables:** `W3CIISLog`
- **Entity mappings:** Account:FullName -> `csUserName`, Host:HostName -> `Computer`, IP:Address -> `cIP`

## Detection Query (KQL)
```kql
W3CIISLog
| where TimeGenerated > ago(1h)
| where csUriStem has_any ("/certsrv/", "/CertSrv/", "/certsrv/mscep", "/CertSrv/mscep_admin")
| where csUserName endswith "$"
| project TimeGenerated, Computer, cIP, csUserName, csMethod, csUriStem, scStatus
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching machine account authenticating over ntlm to certificate web endpoint and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering W3CIISLog record(s) and pivot on csUserName, Computer, cIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting W3CIISLog evidence for incident response, and add vetted exclusions only after owner sign-off.
