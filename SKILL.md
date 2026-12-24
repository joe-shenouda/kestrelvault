---
name: kestrelvault
description: Query, validate, test, and compile KestrelVault's 510 KQL detections for Microsoft Sentinel and Microsoft Defender XDR across MITRE ATT&CK v15. Use to search rules by tactic/technique/connector/tier, validate single-tactic edits, or run the read-only local MCP server.
---

# KestrelVault

510-rule Detection-as-Code catalog for Microsoft Sentinel and Microsoft Defender XDR with KQLAnalyzer validation, behavioral fixtures, deployment tiers (`core`, `standard`, `tuning_required`), Bicep modules, and analyst playbooks.

## Common Workflows

- **Validate one tactic pillar fast:**
  - `python3 tools/kv_verify.py --tactic credential_access --strict`
  - `python3 tools/kv_test_runner.py --tactic credential_access --eval-behavior`
- **Compile staged deployment packs:**
  - `python3 tools/compile_sentinel.py --tier core`
  - `python3 tools/compile_defender_xdr.py --tier core`
- **Generate coverage metrics:** `python3 tools/kv_coverage_report.py`
- **Run the read-only local stdio MCP server:** `python3 tools/kv_mcp_server.py --repo-root .`
  - Tools: `kv_search_rules`, `kv_get_rule`, `kv_coverage_by_connector`, `kv_recommend_tier_pack`, `kv_mitre_technique_lookup`.
