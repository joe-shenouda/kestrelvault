# [KV-CA-109] Bulk Download of Key Vault Private Certificates

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1555.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Scheduled CredentialAccess detection for Bulk Download of Key Vault Private Certificates using AzureDiagnostics (MITRE ATT&CK T1555.006), correlating Account (identity_claim_upn_s); IP (CallerIPAddress).

## Required Telemetry
- **Connectors:** Azure Monitor Diagnostic Logs
- **Tables:** `AzureDiagnostics`
- **Entity mappings:** Account:FullName -> `identity_claim_upn_s`, IP:Address -> `CallerIPAddress`

## Detection Query (KQL)
```kql
let ApprovedPrincipals = _GetWatchlist('kv_approved_automation') | project Principal = tostring(PrincipalName);
AzureDiagnostics
| where TimeGenerated > ago(1h) and ResourceProvider == "MICROSOFT.KEYVAULT"
| where OperationName in~ ("CertificateGet", "CertificateList") and ResultType == "Success"
| where identity_claim_upn_s !in~ (ApprovedPrincipals)
| summarize TimeGenerated = max(TimeGenerated), Certificates = dcount(id_s), Vaults = dcount(Resource), VaultList = make_set(Resource, 5) by identity_claim_upn_s, CallerIPAddress
| where Certificates >= 10
| project TimeGenerated, identity_claim_upn_s, CallerIPAddress, Certificates, Vaults, VaultList
```

## Tuning & Exclusions
- **Watchlists:** `kv_approved_automation`
- **Guidance:** Register certificate lifecycle automation principals in kv_approved_automation after validating least privilege.

## Analyst Triage Steps
1. Inspect the triggering AzureDiagnostics record(s) and pivot on identity_claim_upn_s, CallerIPAddress to validate whether the activity matches an approved change or expected administrative workflow.
2. Audit subsequent sign-ins, Kerberos/NTLM logons, and privilege changes for the mapped principal to determine whether stolen tokens, hashes, or secrets were replayed.

## Containment Steps
1. Revoke active tokens and refresh sessions, force a credential/secret reset (or double KRBTGT reset if directory-wide), and isolate compromised endpoints.
2. Document root cause, preserve supporting AzureDiagnostics evidence for incident response, and add vetted exclusions only after owner sign-off.
