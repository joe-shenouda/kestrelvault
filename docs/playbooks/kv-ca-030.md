# [KV-CA-030] Service Principal Client Secret Brute-Force Attempts

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1110.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Scheduled CredentialAccess detection for Service Principal Client Secret Brute-Force Attempts using AADServicePrincipalSignInLogs (MITRE ATT&CK T1110.001), correlating Account (ServicePrincipalName); IP (PrimaryIP).

## Required Telemetry
- **Connectors:** Microsoft Entra ID
- **Tables:** `AADServicePrincipalSignInLogs`
- **Entity mappings:** Account:FullName -> `ServicePrincipalName`, IP:Address -> `PrimaryIP`

## Detection Query (KQL)
```kql
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(1h)
| where ResultType != "0"
| where ClientCredentialType =~ "clientSecret"
| summarize TimeGenerated = max(TimeGenerated), Failures = count(), IPs = dcount(IPAddress), IPList = make_set(IPAddress, 5) by ServicePrincipalName
| where Failures >= 10
| extend PrimaryIP = tostring(IPList[0])
| project TimeGenerated, ServicePrincipalName, PrimaryIP, Failures, IPs
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching service principal client secret brute-force attempts and record every approved exception in change control.

## Analyst Triage Steps
1. Inspect the triggering AADServicePrincipalSignInLogs record(s) and pivot on ServicePrincipalName, PrimaryIP to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting AADServicePrincipalSignInLogs evidence for incident response, and add vetted exclusions only after owner sign-off.
