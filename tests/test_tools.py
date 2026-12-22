from __future__ import annotations

import csv
import json
import subprocess
import sys
import uuid
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

from conftest import REPO_ROOT, make_nrt_doc, make_rule_doc, write_repo
from tools.build_docs import build_docs
from tools.kv_test_runner import build_wrapped_query

TOOLS = REPO_ROOT / "tools"


def run_tool(script: str, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(TOOLS / script), *args],
        cwd=str(cwd) if cwd else str(REPO_ROOT),
        text=True,
        capture_output=True,
        timeout=120,
    )


def test_scaffold_creates_schema_v2_rule_and_refuses_overwrite(tmp_path):
    args = [
        "kv_scaffold.py",
        "--id", "KV-XX-001",
        "--domain", "test_domain",
        "--slug", "my_rule",
        "--name", "A Valid Test Rule Name",
        "--repo-root", str(tmp_path),
    ]
    first = run_tool(*args)
    assert first.returncode == 0, first.stderr
    target = tmp_path / "usecases" / "test_domain" / "kv-xx-001_my_rule" / "usecase.yaml"
    assert target.exists()
    doc = yaml.safe_load(target.read_text(encoding="utf-8"))
    schema = json.loads((REPO_ROOT / "schemas" / "usecase.schema.json").read_text(encoding="utf-8"))
    assert list(Draft202012Validator(schema).iter_errors(doc)) == []
    assert doc["guid"] == str(uuid.uuid5(uuid.UUID("7b9e6c12-4d30-4f19-a8b1-990011223344"), "KV-XX-001"))
    assert doc["tables"] == ["SigninLogs"]
    assert doc["required_data_connectors"] == ["Microsoft Entra ID"]
    assert "schedule" in doc

    second = run_tool(*args)
    assert second.returncode == 1
    assert "Refusing to overwrite" in second.stderr
    forced = run_tool(*args, "--force")
    assert forced.returncode == 0

    nrt = run_tool(
        "kv_scaffold.py", "--id", "KV-XX-002", "--domain", "test_domain", "--slug", "my_nrt",
        "--name", "Another Valid NRT Rule", "--platform", "m365", "--kind", "NRT",
        "--tactics", "DefenseEvasion", "--repo-root", str(tmp_path),
    )
    assert nrt.returncode == 0, nrt.stderr
    nrt_doc = yaml.safe_load((tmp_path / "usecases" / "test_domain" / "kv-xx-002_my_nrt" / "usecase.yaml").read_text(encoding="utf-8"))
    assert "schedule" not in nrt_doc
    assert nrt_doc["tables"] == ["DeviceProcessEvents"]
    assert nrt_doc["required_data_connectors"] == ["Microsoft Defender XDR"]
    assert nrt_doc["tactics"] == ["DefenseEvasion"]
    assert "ago(" not in nrt_doc["query"]
    assert list(Draft202012Validator(schema).iter_errors(nrt_doc)) == []


def test_scaffold_rejects_bad_id(tmp_path):
    result = run_tool(
        "kv_scaffold.py", "--id", "BAD-1", "--domain", "test_domain", "--slug", "bad",
        "--name", "A Valid Test Rule Name", "--repo-root", str(tmp_path),
    )
    assert result.returncode != 0


def test_check_manifests_valid_and_invalid(tmp_path):
    manifests = tmp_path / "manifests"
    manifests.mkdir()
    header = ["id", "domain", "slug", "name", "platform", "kind"]
    valid_rows = [
        ["KV-XX-001", "initial_access", "alpha_rule", "Alpha Test Detection Rule", "sentinel", "Scheduled"],
        ["KV-XX-002", "defense_evasion", "beta_rule", "Beta Test Detection Rule", "m365", "NRT"],
    ]
    with (manifests / "valid.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(header)
        writer.writerows(valid_rows)
    ok = run_tool("kv_check_manifests.py", cwd=tmp_path)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "Checked 2 rows across 1 files | 0 errors" in ok.stdout

    with (manifests / "duplicate.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(header)
        writer.writerow(valid_rows[0])
        writer.writerow(["KV-XX-001", "persistence", "Bad Slug", "x", "invalid", "Sometimes"])
    bad = run_tool("kv_check_manifests.py", cwd=tmp_path)
    assert bad.returncode == 1
    assert "invalid or duplicate id" in bad.stdout
    assert "name length out of bounds" in bad.stdout
    assert "invalid platform/kind" in bad.stdout


def test_bulk_materialize_and_skip_existing(tmp_path):
    manifests = tmp_path / "manifests"
    manifests.mkdir()
    header = ["id", "domain", "slug", "name", "platform", "kind"]
    rows = [
        ["KV-XX-001", "initial_access", "alpha_rule", "Alpha Test Detection Rule", "sentinel", "Scheduled"],
        ["KV-XX-002", "defense_evasion", "beta_rule", "Beta Test Detection Rule", "m365", "NRT"],
        ["KV-XX-003", "lateral_movement", "gamma_rule", "Gamma Test Detection Rule", "m365_with_sentinel", "Scheduled"],
    ]
    with (manifests / "exp.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(header)
        writer.writerows(rows)
    result = run_tool("kv_bulk_materialize.py", "manifests/exp.csv", cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert "Materialized 3 usecase.yaml files." in result.stdout
    first = yaml.safe_load((tmp_path / "usecases" / "initial_access" / "kv-xx-001_alpha_rule" / "usecase.yaml").read_text(encoding="utf-8"))
    nrt = yaml.safe_load((tmp_path / "usecases" / "defense_evasion" / "kv-xx-002_beta_rule" / "usecase.yaml").read_text(encoding="utf-8"))
    merged = yaml.safe_load((tmp_path / "usecases" / "lateral_movement" / "kv-xx-003_gamma_rule" / "usecase.yaml").read_text(encoding="utf-8"))
    assert first["tactics"] == ["InitialAccess"]
    assert first["tables"] == ["SigninLogs"]
    assert first["required_data_connectors"] == ["Microsoft Entra ID"]
    assert "schedule" in first
    assert nrt["tactics"] == ["DefenseEvasion"]
    assert nrt["tables"] == ["DeviceProcessEvents"]
    assert nrt["required_data_connectors"] == ["Microsoft Defender XDR"]
    assert "schedule" not in nrt
    assert merged["tactics"] == ["LateralMovement"]
    assert "schedule" in merged
    assert first["guid"] == str(uuid.uuid5(uuid.UUID("7b9e6c12-4d30-4f19-a8b1-990011223344"), "KV-XX-001"))

    skipped = run_tool("kv_bulk_materialize.py", "manifests/exp.csv", "--skip-existing", cwd=tmp_path)
    assert skipped.returncode == 0
    assert "Materialized 0 usecase.yaml files." in skipped.stdout

    with (manifests / "filter.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(header)
        writer.writerow(["KV-YY-001", "persistence", "only_m365_rule", "Only M365 Detection Rule", "m365", "CustomDetection"])
        writer.writerow(["KV-YY-002", "persistence", "only_sentinel_rule", "Only Sentinel Detection Rule", "sentinel", "Scheduled"])
    filtered = run_tool("kv_bulk_materialize.py", "manifests/filter.csv", "--platform", "m365", cwd=tmp_path)
    assert filtered.returncode == 0
    assert "Materialized 1 usecase.yaml files." in filtered.stdout
    assert not (tmp_path / "usecases" / "persistence" / "kv-yy-002_only_sentinel_rule").exists()


def test_build_docs_generation_and_check(tmp_path):
    root = write_repo(tmp_path, [make_rule_doc(), make_nrt_doc()])
    playbooks = root / "docs" / "playbooks"
    playbooks.mkdir(parents=True)
    (playbooks / "stale.md").write_text("stale", encoding="utf-8")
    assert build_docs(root) == 0
    assert not (playbooks / "stale.md").exists()
    assert sorted(p.name for p in playbooks.glob("*.md")) == ["kv-ts-001.md", "kv-ts-002.md"]
    catalog = (root / "docs" / "CATALOG.md").read_text(encoding="utf-8")
    assert "Total Rules: **2**" in catalog
    assert "[Playbook](playbooks/kv-ts-001.md)" in catalog
    playbook = (playbooks / "kv-ts-001.md").read_text(encoding="utf-8")
    assert "## Detection Query (KQL)" in playbook
    assert "## Analyst Triage Steps" in playbook
    assert "## Containment Steps" in playbook
    layer = json.loads((root / "docs" / "mitre_navigator_layer.json").read_text(encoding="utf-8"))
    assert layer["name"] == "KestrelVault Coverage"
    assert layer["domain"] == "enterprise-attack"
    names = {item["name"] for item in layer["metadata"]}
    assert {"InitialAccess", "CredentialAccess", "Persistence", "DefenseEvasion", "LateralMovement", "Exfiltration"} <= names
    manifest = json.loads((root / "docs" / "catalog.json").read_text(encoding="utf-8"))
    assert manifest["total"] == 2
    assert all(item["path"].startswith("usecases/test/") for item in manifest["rules"])
    assert (root / "docs" / "index.md").exists()
    assert build_docs(root, check=True) == 0
    (root / "docs" / "CATALOG.md").write_text("stale", encoding="utf-8")
    assert build_docs(root, check=True) == 1


def test_build_wrapped_query():
    wrapped = build_wrapped_query(
        "DeviceProcessEvents",
        "(Timestamp:datetime, DeviceName:string)",
        ["datetime(2026-01-01T10:00:00Z), \"wkst-01\""],
        "DeviceProcessEvents | project Timestamp",
    )
    assert wrapped.startswith("let DeviceProcessEvents = datatable(Timestamp:datetime, DeviceName:string)[")
    assert "DeviceProcessEvents | project Timestamp" in wrapped


def test_build_docs_populates_mitre_techniques(tmp_path):
    tagged = make_rule_doc("KV-TS-001", techniques=["T1528", "T1078.004"])
    untagged = make_nrt_doc("KV-TS-002")
    root = write_repo(tmp_path, [tagged, untagged])
    assert build_docs(root) == 0
    pb_tagged = (root / "docs" / "playbooks" / "kv-ts-001.md").read_text(encoding="utf-8")
    pb_untagged = (root / "docs" / "playbooks" / "kv-ts-002.md").read_text(encoding="utf-8")
    assert "- **Techniques:** T1528, T1078.004" in pb_tagged
    assert "**Techniques:**" not in pb_untagged
    layer = json.loads((root / "docs" / "mitre_navigator_layer.json").read_text(encoding="utf-8"))
    assert [t["techniqueID"] for t in layer["techniques"]] == ["T1078.004", "T1528"]
    assert layer["techniques"][0]["score"] == 1
    assert "KV-TS-001" in layer["techniques"][0]["comment"]
    manifest = json.loads((root / "docs" / "catalog.json").read_text(encoding="utf-8"))
    assert manifest["techniques"] == {"T1078.004": 1, "T1528": 1}


def test_kv_test_runner_workers_concurrency(tmp_path, monkeypatch, capsys):
    from tools import kv_test_runner

    class FakeResp:
        status_code = 200
        text = "{}"

        def json(self):
            return {"parsing_errors": []}

    root = write_repo(tmp_path, [make_rule_doc("KV-TS-001"), make_nrt_doc("KV-TS-002")])
    fx_dir = root / "tests" / "fixtures"
    fx_dir.mkdir(parents=True)
    for rid, table in [("KV-TS-001", "SigninLogs"), ("KV-TS-002", "DeviceProcessEvents")]:
        (fx_dir / f"{rid}.json").write_text(
            json.dumps({
                "rule_id": rid,
                "table": table,
                "schema": "(Timestamp:datetime)",
                "positive_rows": ["datetime(2026-01-01T10:00:00Z)"],
                "negative_rows": ["datetime(2026-01-01T10:05:00Z)"],
            }),
            encoding="utf-8",
        )

    monkeypatch.setattr(kv_test_runner.requests, "post", lambda *a, **kw: FakeResp())
    assert kv_test_runner.run_fixtures(root, "http://analyzer.test", workers=2) == 0
    out = capsys.readouterr().out
    assert "[PASS] KV-TS-001 fixture validated" in out
    assert "[PASS] KV-TS-002 fixture validated" in out
    assert "Validated 2 fixtures | 0 errors" in out

