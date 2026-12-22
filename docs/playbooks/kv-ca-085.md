# [KV-CA-085] Single Principal Reading Bulk LAPS Local Administrator Passwords

- **Platform:** `m365_with_sentinel` | **Kind:** `Scheduled` | **Severity:** `High`
- **Tactics:** CredentialAccess
- **Techniques:** T1552
- **Status:** `production` (`v1.0.0`) | **Tier:** `tuning_required`

## Description
Single Principal Reading Bulk LAPS Local Administrator Passwords. The rule analyzes SecurityEvent telemetry, projects mapped entities for triage, and keeps approved tuning exclusions beside the query for rapid review.

## Required Telemetry
- **Connectors:** Windows Security Events via AMA
- **Tables:** `SecurityEvent`
- **Entity mappings:** Account:FullName -> `SubjectUserName`

## Detection Query (KQL)
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4662
| where Properties has_any ("ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword")
| summarize Reads = count(), Targets = dcount(ObjectName), TargetList = make_set(ObjectName, 5) by SubjectUserName
| where Targets >= 3
| project TimeGenerated = now(), SubjectUserName, Reads, Targets, TargetList
```

## Tuning & Exclusions
- **Watchlists:** None
- **Guidance:** Approved LAPS management tools must be identified by service account and scoped to their managed OU.

## Analyst Triage Steps
1. Validate the single principal reading bulk laps local administrator passwords directory or certificate event against authorized administrative work and change records.
2. Inspect the acting principal, target object, attributes, and related authentication events to confirm scope and intent.

## Containment Steps
1. Remove the unauthorized directory object, permission, or certificate and revoke affected tickets or sessions.
2. Rotate credentials or KRBTGT or CA material if compromise is confirmed, and preserve directory audit evidence.
