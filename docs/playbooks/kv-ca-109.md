# [KV-CA-109] Bulk Download of Key Vault Private Certificates

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1555.006
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Bulk Download of Key Vault Private Certificates. The rule analyzes AzureDiagnostics telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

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
| summarize Certificates = dcount(id_s), Vaults = dcount(Resource), VaultList = make_set(Resource, 5) by identity_claim_upn_s, CallerIPAddress
| where Certificates >= 10
| project TimeGenerated = now(), identity_claim_upn_s, CallerIPAddress, Certificates, Vaults, VaultList
```

## Tuning & Exclusions
- **Watchlists:** `kv_approved_automation`
- **Guidance:** Register certificate lifecycle automation principals in kv_approved_automation after validating least privilege.

## Analyst Triage Steps
1. Validate the bulk download of key vault private certificates directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
