# Watchlists

KestrelVault rules use `_GetWatchlist('kv_<name>')` for environment-specific exclusions. The schema file `lib/watchlists/watchlist_schemas.json` mirrors the CSV headers used by the deployment templates.

## Watchlist Reference

| Alias | Search Key / Columns | Template | Used by current catalog |
| :--- | :--- | :--- | :--- |
| `kv_trusted_asns` | `AutonomousSystemNumber, Description` | `lib/watchlists/csv/kv_trusted_asns.csv` | Yes - trusted ASN exclusions |
| `kv_trusted_ips` | `IPAddress, Description` | `lib/watchlists/csv/kv_trusted_ips.csv` | Yes - trusted egress / jump-host IPs |
| `kv_approved_oauth_apps` | `AppDisplayName, AppId` | `lib/watchlists/csv/kv_approved_oauth_apps.csv` | Yes - consent monitoring |
| `kv_approved_automation` | `PrincipalName, Owner` | `lib/watchlists/csv/kv_approved_automation.csv` | Yes - approved automation callers |
| `kv_break_glass_accounts` | `UserPrincipalName, Reason` | `lib/watchlists/csv/kv_break_glass_accounts.csv` | Yes - emergency account monitoring |
| `kv_vip_users` | `UserPrincipalName, DisplayName` | `lib/watchlists/csv/kv_vip_users.csv` | Yes - executive/VIP monitoring |
| `kv_tier0_accounts` | `UserPrincipalName, Role` | `lib/watchlists/csv/kv_tier0_accounts.csv` | Available for tuning extensions |
| `kv_authorized_rmm` | `FileName, Vendor` | `lib/watchlists/csv/kv_authorized_rmm.csv` | Available for tuning extensions |

All CSV values are sample placeholders (for example `contoso.com`, documentation ASNs and TEST-NET IPs). Replace them with tenant-verified entries before enabling production rules.

## Provisioning with Bicep

```bash
az deployment group create \
  --resource-group "$SENTINEL_RG" \
  --template-file deploy/bicep/watchlists.bicep \
  --parameters workspaceName="$SENTINEL_WORKSPACE"
```

The module creates all eight aliases using `Microsoft.OperationalInsights/workspaces/providers/watchlists@2023-11-01`, with `contentType: Text/Csv`, `numberOfLinesToSkip: 0` and each watchlist's search key.

After provisioning, verify items in Sentinel (Watchlists blade) and confirm the search keys match: `AutonomousSystemNumber`, `IPAddress`, `AppDisplayName`, `PrincipalName`, `UserPrincipalName`, `FileName`.

## Updating Values

1. Edit the CSV under `lib/watchlists/csv/` (or export from the portal).
2. Update the matching `rawContent` in `deploy/bicep/watchlists.bicep` or update items directly in Sentinel.
3. Keep column order aligned with `lib/watchlists/watchlist_schemas.json`.
4. If you add a new watchlist alias, add its schema, CSV template and Bicep entry, then use it with `_GetWatchlist('kv_<name>')` and declare it in the rule's `tuning.watchlists`.
5. Re-run `make verify` (watchlist aliases must match `_GetWatchlist()` calls exactly).

## Rotation and Governance

- Review trusted ASN and IP lists quarterly and after major network changes.
- Break-glass accounts must be a short, named list with MFA and monitoring.
- Approved automation principals should have a named owner in the `Owner` column.
- VIP users should come from an HR-maintained roster.
- Watchlists do not replace least-privilege policy: excluded entities still require periodic access review.
