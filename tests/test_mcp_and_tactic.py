from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools.kv_kql_eval import eval_query
from tools.kv_mcp_server import KestrelVaultCatalog, TOOLS, serve_stdio
from tools.kv_test_runner import VALID_TACTICS as RUNNER_TACTICS, run_fixtures
from tools.kv_verify import VALID_TACTICS as VERIFY_TACTICS, validate_repo

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestMcpTacticAndMultiTable(unittest.TestCase):
    def test_tactic_filter_invalid_raises(self) -> None:
        self.assertEqual(VERIFY_TACTICS, RUNNER_TACTICS)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            with self.assertRaisesRegex(ValueError, "Unknown tactic"):
                validate_repo(tmp, None, strict=True, tactic="not_a_tactic")
            with self.assertRaisesRegex(ValueError, "Unknown tactic"):
                run_fixtures(tmp, None, tactic="not_a_tactic")

    def test_tactic_filter_cli_rejects_unknown_tactic(self) -> None:
        for script in ("tools/kv_verify.py", "tools/kv_test_runner.py"):
            res = subprocess.run(
                [sys.executable, str(REPO_ROOT / script), "--repo-root", str(REPO_ROOT), "--tactic", "invalid_pillar"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Unknown tactic", res.stderr + res.stdout)

    def test_tactic_filter_runner_scopes_to_selected_tactic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for pillar, rid in (("initial_access", "KV-IA-001"), ("credential_access", "KV-CA-001")):
                rdir = tmp / "usecases" / pillar / rid.lower()
                rdir.mkdir(parents=True)
                (rdir / "usecase.yaml").write_text(f"id: {rid}\nquery: 'SigninLogs | take 1'\n", encoding="utf-8")
            fdir = tmp / "tests" / "fixtures"
            fdir.mkdir(parents=True)
            for rid in ("KV-IA-001", "KV-CA-001"):
                (fdir / f"{rid.lower()}.json").write_text(
                    json.dumps({
                        "rule_id": rid,
                        "table": "SigninLogs",
                        "schema": "(TimeGenerated:datetime, UserPrincipalName:string)",
                        "positive_rows": ['datetime(2026-01-01T10:00:00Z), "u@contoso.com"'],
                        "negative_rows": ['datetime(2026-01-01T10:01:00Z), "b@contoso.com"'],
                    }),
                    encoding="utf-8",
                )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = run_fixtures(tmp, None, tactic="credential_access")
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("KV-CA-001", out)
            self.assertNotIn("KV-IA-001", out)
            self.assertIn("Validated 1 fixtures", out)

    def test_kql_eval_supports_multi_table_join_and_union(self) -> None:
        join_query = (
            "SigninLogs\n"
            '| where ResultType == "0"\n'
            '| join kind=inner (AuditLogs | where OperationName == "Add member to role") on $left.UserPrincipalName == $right.InitiatedBy\n'
            "| project UserPrincipalName, OperationName\n"
        )
        signin_schema = "(TimeGenerated:datetime, UserPrincipalName:string, ResultType:string)"
        extra = {
            "AuditLogs": {
                "schema": "(TimeGenerated:datetime, InitiatedBy:string, OperationName:string)",
                "rows": ['datetime(2026-01-01T10:05:00Z), "alice@contoso.com", "Add member to role"'],
            }
        }
        hits = eval_query(
            join_query,
            "SigninLogs",
            signin_schema,
            ['datetime(2026-01-01T10:00:00Z), "alice@contoso.com", "0"'],
            extra_tables=extra,
        )
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["UserPrincipalName"], "alice@contoso.com")
        self.assertEqual(hits[0]["OperationName"], "Add member to role")

        no_hits = eval_query(
            join_query,
            "SigninLogs",
            signin_schema,
            ['datetime(2026-01-01T10:00:00Z), "bob@contoso.com", "0"'],
            extra_tables=extra,
        )
        self.assertEqual(no_hits, [])

        union_query = "SigninLogs | union (AuditLogs | project UserPrincipalName = InitiatedBy)"
        u_hits = eval_query(
            union_query,
            "SigninLogs",
            signin_schema,
            ['datetime(2026-01-01T10:00:00Z), "bob@contoso.com", "0"'],
            extra_tables=extra,
        )
        self.assertEqual(len(u_hits), 2)

    def test_mcp_server_read_only_annotations_and_tools(self) -> None:
        catalog = KestrelVaultCatalog(REPO_ROOT)
        self.assertEqual(len(catalog.rules), 510)

        for t in TOOLS:
            ann = t["annotations"]
            self.assertTrue(ann["readOnlyHint"])
            self.assertFalse(ann["destructiveHint"])
            self.assertFalse(ann["openWorldHint"])

        search_res = catalog.search({"technique": "T1550", "deployment_tier": "core", "limit": 5})
        self.assertGreaterEqual(search_res["total_matches"], 1)
        self.assertLessEqual(len(search_res["rules"]), 5)

        rule_res = catalog.get_rule("KV-CA-001")
        self.assertTrue(rule_res["found"])
        self.assertEqual(rule_res["catalog"]["id"], "KV-CA-001")

        conn_res = catalog.coverage_by_connector("sentinel")
        self.assertGreater(conn_res["total_rules"], 0)
        self.assertGreater(len(conn_res["connectors"]), 0)

        pack_res = catalog.recommend_tier_pack({"tier": "core", "connectors": ["Entra ID"], "limit": 10})
        self.assertGreaterEqual(pack_res["total_matches"], 1)

        mitre_res = catalog.mitre_lookup("T1528")
        self.assertGreaterEqual(mitre_res["count"], 1)

        frames = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "kv_search_rules", "arguments": {"query": "KV-CA-001"}}}),
        ]) + "\n"
        out = io.StringIO()
        self.assertEqual(serve_stdio(REPO_ROOT, stdin=io.StringIO(frames), stdout=out), 0)
        responses = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(responses), 3)
        self.assertEqual(len(responses[1]["result"]["tools"]), 5)
        call_data = json.loads(responses[2]["result"]["content"][0]["text"])
        self.assertEqual(call_data["total_matches"], 1)
