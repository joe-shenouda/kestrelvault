# KestrelVault — KQL Schema & Style Guide

Use this reference to prevent schema mismatches, NRT failures, and noisy queries across Microsoft Sentinel and Defender XDR.

## 1. Platform Timestamp & Table Reference

| Platform | Timestamp Column | Primary Tables |
| :--- | :--- | :--- |
| **Sentinel** | `TimeGenerated` | `SigninLogs`, `AuditLogs`, `OfficeActivity`, `AzureActivity`, `AzureDiagnostics`, `StorageBlobLogs` |
| **Defender XDR (`m365`)** | `Timestamp` | `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceNetworkEvents`, `IdentityLogonEvents`, `UrlClickEvents` |

### Key Column Cheatsheet
- **`SigninLogs`:** `TimeGenerated`, `UserPrincipalName`, `IPAddress`, `ResultType`, `AppDisplayName`, `AutonomousSystemNumber`, `AuthenticationProtocol`, `OriginalRequestId`, `RiskLevelDuringSignIn`, `LocationDetails`
- **`AuditLogs`:** `TimeGenerated`, `OperationName`, `Result`, `InitiatedBy` (dynamic), `TargetResources` (dynamic)
- **`OfficeActivity`:** `TimeGenerated`, `OfficeWorkload`, `Operation`, `UserId`, `ClientIP`, `OfficeObjectId`, `Parameters`
- **`AzureActivity`:** `TimeGenerated`, `OperationNameValue`, `ActivityStatusValue`, `Caller`, `CallerIpAddress`, `SubscriptionId`, `ResourceGroup`, `Resource`
- **`DeviceProcessEvents`:** `Timestamp`, `DeviceName`, `AccountName`, `FileName`, `FolderPath`, `ProcessCommandLine`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`
- **`DeviceFileEvents`:** `Timestamp`, `DeviceName`, `ActionType`, `FileName`, `FolderPath`, `InitiatingProcessFileName`, `InitiatingProcessAccountName`
- **`IdentityLogonEvents`:** `Timestamp`, `AccountName`, `DeviceName`, `DestinationDeviceName`, `IPAddress`, `Protocol`, `ActionType`

## 2. Near-Real-Time (NRT) Constraints
Rules with `rule_kind: NRT` **must not** use:
- `join`, `union`, `search *`, `externaldata`, `_GetWatchlist`, or `evaluate`
- Cross-workspace queries or plugin calls
- `ago()` lookback filters (omit them in M365 NRT queries; the engine scopes the window automatically)
- A `schedule` block (the validator forbids schedules on NRT rules)

## 3. KQL Performance & Quality Standards
1. **Filter Early:** Place time, table-status (`ResultType == "0"`), and exact-match filters at the top of the query.
2. **String Operators:** Prefer `has`, `has_any`, and `in~` over `contains` or `matches regex` to leverage KQL term indexing.
3. **Explicit Projection:** End every query with `| project ...` containing only the columns needed for analyst triage and `entity_mappings`.
4. **Dynamic Parsing:** Always cast extracted JSON fields explicitly using `tostring()`, `toint()`, or `todatetime()`.
5. **Watchlist Pattern:**
   ```kql
   let TrustedASNs = _GetWatchlist('kv_trusted_asns')
       | project ASN = tostring(AutonomousSystemNumber);
   ```
6. **Table Declaration:** Declare every table referenced by a query in `tables`, and every required connector in `required_data_connectors`.
7. **Fixture Pair:** Every production rule needs a positive and negative fixture under `tests/fixtures/<id>.json`.
