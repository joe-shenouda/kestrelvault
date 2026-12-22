from __future__ import annotations

import csv
import json
from pathlib import Path

import yaml

from conftest import REPO_ROOT
from tools.build_docs import build_docs, render_docs
from tools.kv_verify import validate_repo

EXPECTED_COUNTS = {"IA": 120, "CA": 120, "PE": 120, "DE": 50, "LM": 50, "EX": 50}


def load_rule_files():
    return sorted((REPO_ROOT / "usecases").rglob("usecase.yaml"))


def test_catalog_has_510_rules_with_expected_distribution():
    docs = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in load_rule_files()]
    assert len(docs) == 510
    counts = {}
    for doc in docs:
        block = doc["id"].split("-")[1]
        counts[block] = counts.get(block, 0) + 1
    assert counts == EXPECTED_COUNTS
    assert len({doc["id"] for doc in docs}) == 510
    assert len({doc["guid"] for doc in docs}) == 510
    assert all(doc.get("required_data_connectors") for doc in docs)
    assert all(doc.get("tables") for doc in docs)


def test_every_rule_has_paired_fixture():
    fixtures = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted((REPO_ROOT / "tests" / "fixtures").glob("*.json"))}
    rules = {yaml.safe_load(p.read_text(encoding="utf-8"))["id"]: yaml.safe_load(p.read_text(encoding="utf-8")) for p in load_rule_files()}
    assert len(fixtures) == 510
    assert set(fixtures) == set(rules)
    for rid, fx in fixtures.items():
        assert fx["rule_id"] == rid
        assert fx["table"] in rules[rid]["tables"]
        assert fx["schema"].startswith("(") and fx["schema"].endswith(")")
        assert isinstance(fx["positive_rows"], list) and len(fx["positive_rows"]) >= 1
        assert isinstance(fx["negative_rows"], list) and len(fx["negative_rows"]) >= 1


def test_manifests_cover_510_rows():
    rows = []
    for path in sorted((REPO_ROOT / "manifests").glob("*.csv")):
        with path.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            assert reader.fieldnames == ["id", "domain", "slug", "name", "platform", "kind"]
            rows.extend(list(reader))
    assert len(rows) == 510
    assert len({row["id"] for row in rows}) == 510


def test_actual_catalog_passes_offline_strict_validation(capsys):
    assert validate_repo(REPO_ROOT, None, strict=True) == 0
    out = capsys.readouterr().out
    assert "510 passed | 0 failed | 0 errors" in out


def test_generated_docs_are_current_and_complete():
    rendered = render_docs(REPO_ROOT)
    playbook_dir = REPO_ROOT / "docs" / "playbooks"
    playbooks = [p for p in rendered if p.parent == playbook_dir]
    assert len(playbooks) == 510
    catalog = rendered[REPO_ROOT / "docs" / "CATALOG.md"]
    assert "Total Rules: **510**" in catalog
    assert catalog.count("| [Playbook]") == 510
    layer = json.loads(rendered[REPO_ROOT / "docs" / "mitre_navigator_layer.json"])
    assert layer["name"] == "KestrelVault Coverage"
    assert layer["versions"] == {"attack": "15", "navigator": "5.0", "layer": "4.5"}
    metadata = {item["name"]: int(item["value"]) for item in layer["metadata"]}
    rules = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in load_rule_files()]
    expected_metadata = {key: 0 for key in ["InitialAccess", "CredentialAccess", "Persistence", "DefenseEvasion", "LateralMovement", "Exfiltration"]}
    for rule in rules:
        for tactic in rule["tactics"]:
            expected_metadata[tactic] += 1
    assert metadata == expected_metadata
    assert metadata["InitialAccess"] >= 120 and metadata["DefenseEvasion"] >= 50
    assert len(layer["techniques"]) >= 100
    assert layer["gradient"]["maxValue"] >= 1
    assert all(
        item["enabled"] is True and item["score"] >= 1 and item["techniqueID"].startswith("T")
        for item in layer["techniques"]
    )
    manifest = json.loads(rendered[REPO_ROOT / "docs" / "catalog.json"])
    assert manifest["total"] == 510
    assert manifest["schemaVersion"] == 2
    assert len(manifest["rules"]) == 510
    assert all(r["techniques"] for r in manifest["rules"])
    assert sum(manifest["deploymentTiers"].values()) == 510
    assert manifest["deploymentTiers"]["core"] >= 50
    assert len(manifest["techniques"]) == len(layer["techniques"])
    assert build_docs(REPO_ROOT, check=True) == 0


def test_handcrafted_anchors_present():
    anchors = {
        "KV-CA-003", "KV-CA-052", "KV-CA-079", "KV-CA-082", "KV-CA-095", "KV-CA-103",
        "KV-IA-031", "KV-IA-046", "KV-IA-079", "KV-IA-080", "KV-PE-008", "KV-PE-033",
        "KV-PE-036", "KV-PE-060", "KV-PE-063", "KV-PE-080", "KV-PE-104", "KV-PE-112",
        "KV-DE-001", "KV-LM-002", "KV-EX-001",
    }
    ids = {yaml.safe_load(p.read_text(encoding="utf-8"))["id"] for p in load_rule_files()}
    assert anchors <= ids
