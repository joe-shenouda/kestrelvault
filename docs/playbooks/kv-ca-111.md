# [KV-CA-111] Primary Read-Write Keys Listed Across Cosmos DB Accounts

- **Platform:** `sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552.001
- **Status:** `production` (`v1.0.0`) | **Tier:** `standard`

## Description
Primary Read-Write Keys Listed Across Cosmos DB Accounts. The rule analyzes AzureActivity telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Azure Activity
- **Tables:** `AzureActivity`
- **Entity mappings:** Account:FullName -> `Caller`, IP:Address -> `CallerIpAddress`

## Detection Query (KQL)
```kql
AzureActivity
| where TimeGenerated > ago(1h)
| where OperationNameValue =~ "MICROSOFT.DOCUMENTDB/DATABASEACCOUNTS/LISTKEYS/ACTION"
| where ActivityStatusValue in~ ("Succeeded", "Success", "Accepted")
| summarize KeyListings = count(), Accounts = dcount(Resource), AccountList = make_set(Resource, 5) by Caller, CallerIpAddress
| where Accounts >= 2
| project TimeGenerated = now(), Caller, CallerIpAddress, KeyListings, Accounts, AccountList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Exclude verified administrative workflows matching primary read-write keys listed across cosmos db accounts and record every approved exception in change control.

## Analyst Triage Steps
1. Verify with the account owner whether the primary read-write keys listed across cosmos db accounts activity was expected, then compare source IP, ASN, device compliance, and authentication method.
2. Pivot on the mapped account and IP across sign-in, audit, and token logs to find additional sessions, applications, or role changes tied to primary read-write keys listed across cosmos db accounts.

## Containment Steps
1. Revoke refresh tokens and active sessions for the affected identity, then require a fresh MFA challenge.
2. Reset credentials or remove the unauthorized grant or role associated with primary read-write keys listed across cosmos db accounts, and block confirmed malicious infrastructure.
