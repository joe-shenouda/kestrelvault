# SOC Health and Tuning

`deploy/workbooks/kestrelvault_tuning_workbook.json` is a deployable Microsoft Sentinel workbook for continuous tuning across all `KV-*` rules.

## Panels

### 1. Alert Volume and Last Seen by `KV-*` Rule (30 days)

```kql
SecurityAlert
| where TimeGenerated > ago(30d) and AlertName startswith "[KV-"
| extend RuleId = extract(@"^\[(KV-[A-Z0-9-]+)\]", 1, AlertName)
| summarize AlertCount = count(), DistinctEntities = dcount(CompromisedEntity), LastSeen = max(TimeGenerated) by RuleId, AlertName, AlertSeverity
| order by AlertCount desc
```

Use this to identify silent rules (connector or query problems) and noisy rules (candidates for threshold or watchlist tuning). Compare volume against the rule's severity and expected triage volume.

### 2. Top Noisy Entities (14 days)

```kql
SecurityAlert
| where TimeGenerated > ago(14d) and AlertName startswith "[KV-"
| where isnotempty(CompromisedEntity)
| summarize Hits = count(), RulesTriggered = make_set(extract(@"^\[(KV-[A-Z0-9-]+)\]", 1, AlertName), 10) by CompromisedEntity
| where Hits >= 5
| order by Hits desc
```

Investigate each entity before excluding it: a shared automation account may need a watchlist entry, while repeated hits on a user or host may indicate a real incident or a detection that needs tighter logic.

### 3. Connector Ingestion Health (24-hour gap check)

```kql
union withsource=TableName
  (SigninLogs | where TimeGenerated > ago(24h) | summarize Events=count(), LastEvent=max(TimeGenerated)),
  (AuditLogs | where TimeGenerated > ago(24h) | summarize Events=count(), LastEvent=max(TimeGenerated)),
  (OfficeActivity | where TimeGenerated > ago(24h) | summarize Events=count(), LastEvent=max(TimeGenerated)),
  (AzureActivity | where TimeGenerated > ago(24h) | summarize Events=count(), LastEvent=max(TimeGenerated)),
  (DeviceProcessEvents | where Timestamp > ago(24h) | summarize Events=count(), LastEvent=max(Timestamp))
| extend HealthStatus = iff(Events > 0 and LastEvent > ago(2h), "Healthy", "Ingestion Gap")
| project TableName, Events, LastEvent, HealthStatus
```

For the workbook's final panel, the table is normalized to a shared `LastEvent` column and `HealthStatus`; confirm the column names for every connector you add.

## Deployment

```bash
az deployment group create \
  --resource-group "$SENTINEL_RG" \
  --template-file deploy/workbooks/kestrelvault_tuning_workbook.json \
  --parameters workspaceResourceId="/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<workspace>"
```

The workbook uses `Microsoft.Insights/workbooks@2022-04-01` with category `sentinel` and a deterministic workbook ID derived from the workspace resource ID and display name.

## Tuning Loop

1. Run the workbook weekly and export the rule volume and noisy-entity tables.
2. For each noisy rule, confirm the relevant watchlist exists and is populated with tenant-verified values.
3. Update query thresholds or exclusions through the rule YAML, keeping the fixture pair in sync.
4. Regenerate documentation and deploy through CI/CD; never edit compiled artifacts in the portal.
5. After deployment, re-run the workbook trend and document the outcome in the rule's change record.

Alerts without data in the health panel point to missing connectors. Check `required_data_connectors` and `tables` on the affected rules, then validate ingestion before tuning the query.
