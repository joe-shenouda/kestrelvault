from __future__ import annotations

import json
import os
import subprocess
import sys

import yaml
from jsonschema import Draft202012Validator

from conftest import REPO_ROOT, make_nrt_doc, make_rule_doc, write_repo
from tools.kv_autofix_dispatch import classify_rule, load_local_data


def load_validator(root):
    schema = json.loads((root / "schemas" / "usecase.schema.json").read_text(encoding="utf-8"))
    return Draft202012Validator(schema)


def test_classify_clean_rule_has_no_issues(tmp_path):
    root = write_repo(tmp_path, [make_rule_doc()])
    path = next(root.rglob("usecase.yaml"))
    issues = classify_rule(path, load_validator(root), load_local_data(root), None)
    assert issues == []


def test_classify_buckets_for_stub_nrt_and_schema(tmp_path):
    stub_doc = make_rule_doc(
        "KV-TS-001",
        query="SigninLogs | where TimeGenerated > ago(1h) | project TimeGenerated, UserPrincipalName, IPAddress",
        tables=["SigninLogs"],
        tuning={"watchlists": [], "exclusion_guidance": "Exclude approved test networks after documented review by the security team."},
    )
    nrt_doc = make_nrt_doc(
        "KV-TS-002",
        query="DeviceProcessEvents | join kind=inner (DeviceFileEvents) on DeviceId | project Timestamp, DeviceName, AccountName",
    )
    bad_doc = make_rule_doc("KV-TS-003")
    del bad_doc["name"]
    root = write_repo(tmp_path, [stub_doc, nrt_doc, bad_doc])
    validator = load_validator(root)
    local = load_local_data(root)
    buckets = {}
    for path in sorted(root.rglob("usecase.yaml")):
        for issue in classify_rule(path, validator, local, None):
            buckets.setdefault(issue["bucket"], []).append(issue)
    assert any(item["id"] == "KV-TS-001" for item in buckets.get("stub_query", []))
    assert any(item["id"] == "KV-TS-002" for item in buckets.get("nrt_violation", []))
    assert any(item["id"] == "KV-TS-003" for item in buckets.get("schema_error", []))


def test_autofix_cli_writes_queue(tmp_path):
    root = write_repo(tmp_path, [make_rule_doc()])
    tool = REPO_ROOT / "tools" / "kv_autofix_dispatch.py"
    clean_env = {key: value for key, value in os.environ.items() if key != "KV_ANALYZER_URL"}
    result = subprocess.run(
        [sys.executable, str(tool), "--repo-root", str(root), "--out", "build/repair_queue.json"],
        text=True, capture_output=True, timeout=120, env=clean_env,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    queue = json.loads((root / "build" / "repair_queue.json").read_text(encoding="utf-8"))
    assert set(queue) == {"stub_query", "schema_error", "nrt_violation", "kql_parse_error", "missing_entity_column"}
    assert all(items == [] for items in queue.values())
    assert "Scanned 1 rules | 0 total issues" in result.stdout
