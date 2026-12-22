from __future__ import annotations

import json
from pathlib import Path

import pytest
import requests

from tools import kv_verify
from tools.kv_verify import DEFAULT_MIN_SCORE, quality_score, validate_repo


class FakeResponse:
    def __init__(self, payload=None, status_code=200, text=None):
        self._payload = payload or {}
        self.status_code = status_code
        self.text = text if text is not None else json.dumps(self._payload)

    def json(self):
        return self._payload


def test_quality_score_full_rule_is_100(rule_factory):
    score, parts = quality_score(rule_factory())
    assert score == 100
    assert set(parts.values()) >= {5, 10}


def test_quality_score_partial_rule():
    doc = {
        "name": "Short name",
        "description": "Short description under forty characters.",
        "tactics": ["InitialAccess"],
        "entity_mappings": [{"field_mappings": [{"column_name": "UserPrincipalName"}]}],
        "tuning": {"watchlists": [], "exclusion_guidance": "Short guidance."},
        "response": {"triage_steps": ["One step."], "containment_steps": ["One step."]},
        "query": "SigninLogs | project UserPrincipalName",
        "rule_kind": "Scheduled",
    }
    score, _ = quality_score(doc)
    assert 0 < score < 70


def test_valid_rule_passes_strict(tmp_path, temp_repo, rule_factory, capsys):
    root = temp_repo([rule_factory()])
    assert validate_repo(root, None, strict=True) == 0
    out = capsys.readouterr().out
    assert "[PASS] KV-TS-001" in out
    assert "quality=100/100" in out


def test_duplicate_id_and_guid_fail(tmp_path, temp_repo, rule_factory, capsys):
    root = temp_repo([rule_factory(), rule_factory()])
    assert validate_repo(root, None, strict=True) == 1
    out = capsys.readouterr().out
    assert "Duplicate ID: KV-TS-001" in out
    assert "Duplicate GUID:" in out


def test_stub_detection(temp_repo, rule_factory, capsys):
    stub = "SigninLogs | where TimeGenerated > ago(1h) | project TimeGenerated, UserPrincipalName, IPAddress"
    doc = rule_factory(
        query=stub,
        tables=["SigninLogs"],
        required_data_connectors=["Microsoft Entra ID"],
        tuning={"watchlists": [], "exclusion_guidance": "Exclude approved test networks after documented review by the security team."},
    )
    root = temp_repo([doc])
    assert validate_repo(root, None, strict=True) == 1
    out = capsys.readouterr().out
    assert "Stub query detected" in out


def test_schedule_guards_and_nrt_bans(temp_repo, rule_factory, capsys):
    scheduled_without_schedule = rule_factory()
    scheduled_without_schedule.pop("schedule")
    nrt = rule_factory(
        "KV-TS-002",
        rule_kind="NRT",
        query=(
            "let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);\n"
            "SigninLogs | where TimeGenerated > ago(1h) | join kind=inner (AuditLogs) on UserPrincipalName | union SigninLogs | project UserPrincipalName, IPAddress, TimeGenerated\n"
        ),
        tables=["SigninLogs", "AuditLogs"],
    )
    nrt["schedule"] = scheduled_without_schedule.get("schedule") or {"query_frequency": "PT15M", "query_period": "PT1H", "trigger_operator": "GreaterThan", "trigger_threshold": 0}
    root = temp_repo([scheduled_without_schedule, nrt])
    assert validate_repo(root, None, strict=True) == 1
    out = capsys.readouterr().out
    assert "Schedule guard: Scheduled rules require a schedule block" in out
    assert "Schedule guard: NRT rules must not define a schedule block" in out
    assert "NRT syntax violation: _GetWatchlist" in out
    assert "ago() filter" in out
    assert "NRT syntax violation" in out and "join" in out and "union" in out


def test_watchlist_and_table_consistency(temp_repo, rule_factory, capsys):
    doc = rule_factory(
        tables=["SigninLogs", "AuditLogs"],
        tuning={"watchlists": ["kv_missing_alias"], "exclusion_guidance": "Add approved corporate NAT and administrator jump-host egress addresses to the watchlist after review."},
        required_data_connectors=["Microsoft Entra ID"],
    )
    root = temp_repo([doc])
    assert validate_repo(root, None, strict=True) == 1
    out = capsys.readouterr().out
    assert "Table consistency: declared table AuditLogs does not appear in query" in out
    assert "Watchlist mismatch:" in out
    assert "Undeclared watchlist schema: kv_missing_alias" in out


def test_quality_gate_min_score(temp_repo, rule_factory, capsys):
    doc = rule_factory(
        query=(
            "let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);\n"
            "SigninLogs | where TimeGenerated > ago(1h) | where IPAddress !in (TrustedIPs) | project TimeGenerated, UserPrincipalName, IPAddress\n"
        ),
    )
    doc["response"] = {"triage_steps": ["One step."], "containment_steps": ["One step."]}
    root = temp_repo([doc])
    assert validate_repo(root, None, strict=True, min_score=95) == 1
    out = capsys.readouterr().out
    assert "is below minimum 95" in out
    assert validate_repo(root, None, strict=True, min_score=70) == 0


def test_analyzer_parsing_and_missing_entity_errors(temp_repo, rule_factory, monkeypatch, capsys):
    def fake_post(url, json=None, timeout=None):
        assert url.endswith("/api/analyze")
        assert json["environment"] == "sentinel"
        assert "watchlists" in json["local_data"]
        return FakeResponse({
            "parsing_errors": [{"message": "Unknown table or column"}],
            "output_columns": {"TimeGenerated": "datetime"},
            "referenced_tables": ["SigninLogs"],
        })

    monkeypatch.setattr(kv_verify.requests, "post", fake_post)
    root = temp_repo([rule_factory()])
    assert validate_repo(root, "http://analyzer.test", strict=True) == 1
    out = capsys.readouterr().out
    assert "Unknown table or column" in out
    assert "Missing entity column: UserPrincipalName" in out
    assert "Missing entity column: IPAddress" in out


def test_analyzer_undeclared_referenced_table_and_http_failure(temp_repo, rule_factory, monkeypatch, capsys):
    calls = {"n": 0}

    def fake_post(url, json=None, timeout=None):
        calls["n"] += 1
        if calls["n"] == 1:
            return FakeResponse({"parsing_errors": [], "output_columns": {"TimeGenerated": "datetime", "UserPrincipalName": "string", "IPAddress": "string"}, "referenced_tables": ["SigninLogs", "AuditLogs"]})
        return FakeResponse({}, status_code=500, text="boom")

    monkeypatch.setattr(kv_verify.requests, "post", fake_post)
    root = temp_repo([rule_factory("KV-TS-001"), rule_factory("KV-TS-002")])
    assert validate_repo(root, "http://analyzer.test", strict=True) == 1
    out = capsys.readouterr().out
    assert "Undeclared referenced table: AuditLogs" in out
    assert "KQLAnalyzer HTTP 500" in out


def test_analyzer_connection_failure(temp_repo, rule_factory, monkeypatch, capsys):
    def fake_post(*args, **kwargs):
        raise requests.ConnectionError("connection refused")

    monkeypatch.setattr(kv_verify.requests, "post", fake_post)
    root = temp_repo([rule_factory()])
    assert validate_repo(root, "http://127.0.0.1:9", strict=True) == 1
    out = capsys.readouterr().out
    assert "KQLAnalyzer request failed" in out


def test_report_json_and_non_strict_exit(temp_repo, rule_factory, tmp_path, capsys):
    doc = rule_factory()
    doc["id"] = "bad-id"
    root = temp_repo([doc])
    report = tmp_path / "report.json"
    assert validate_repo(root, None, strict=False, report=report) == 0
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["summary"]["total"] == 1
    assert data["summary"]["failed"] == 1
    assert "quality_breakdown" in data["rules"][0]


def test_default_min_score_constant():
    assert DEFAULT_MIN_SCORE == 70


def test_json_output_mode_offline_and_with_analyzer(tmp_path, temp_repo, rule_factory, monkeypatch, capsys):
    from conftest import write_repo

    bad_doc = rule_factory("KV-TS-002")
    bad_doc["id"] = "bad-id"
    root = temp_repo([rule_factory("KV-TS-001"), bad_doc])
    assert validate_repo(root, None, strict=True, json_output=True) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["total"] == 2
    assert payload["passed"] == 1
    assert payload["failed"] == 1
    assert payload["errors"] >= 1
    assert payload["warnings"] == 0
    assert isinstance(payload["average_quality"], float)
    assert len(payload["rules"]) == 2
    for entry in payload["rules"]:
        assert set(entry.keys()) == {"id", "path", "status", "quality", "errors"}
    assert payload["rules"][0]["id"] == "KV-TS-001"
    assert payload["rules"][0]["status"] == "PASS"
    assert payload["rules"][1]["status"] == "FAIL"

    def fake_post(url, json=None, timeout=None):
        return FakeResponse({
            "parsing_errors": [],
            "output_columns": {"TimeGenerated": "datetime", "UserPrincipalName": "string", "IPAddress": "string"},
            "referenced_tables": ["SigninLogs"],
        })

    monkeypatch.setattr(kv_verify.requests, "post", fake_post)
    clean_root = write_repo(tmp_path / "clean", [rule_factory("KV-TS-001")])
    assert validate_repo(clean_root, "http://analyzer.test", strict=True, json_output=True) == 0
    analyzed = json.loads(capsys.readouterr().out)
    assert analyzed["total"] == 1
    assert analyzed["passed"] == 1
    assert analyzed["failed"] == 0
    assert analyzed["errors"] == 0


def test_json_output_on_existing_catalog(capsys):
    from conftest import REPO_ROOT

    assert validate_repo(REPO_ROOT, None, strict=True, json_output=True) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["total"] == 510
    assert payload["passed"] == 510
    assert payload["failed"] == 0
    assert payload["errors"] == 0
    assert payload["warnings"] == 0
    assert len(payload["rules"]) == 510
    assert set(payload["rules"][0].keys()) == {"id", "path", "status", "quality", "errors"}


def test_techniques_schema_validation(temp_repo, rule_factory, capsys):
    valid = rule_factory("KV-TS-001", techniques=["T1078", "T1078.004"])
    invalid = rule_factory("KV-TS-002", techniques=["NOT-A-TECHNIQUE"])
    root = temp_repo([valid, invalid])
    assert validate_repo(root, None, strict=True, json_output=True) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["rules"][0]["status"] == "PASS"
    assert payload["rules"][1]["status"] == "FAIL"
    assert any("NOT-A-TECHNIQUE" in err for err in payload["rules"][1]["errors"])


def test_workers_concurrent_analyzer_deterministic_order(temp_repo, rule_factory, monkeypatch, capsys):
    def fake_post(url, json=None, timeout=None):
        return FakeResponse({
            "parsing_errors": [],
            "output_columns": {"TimeGenerated": "datetime", "UserPrincipalName": "string", "IPAddress": "string"},
            "referenced_tables": ["SigninLogs"],
        })

    monkeypatch.setattr(kv_verify.requests, "post", fake_post)
    docs = [rule_factory(f"KV-TS-{i:03d}") for i in range(1, 6)]
    root = temp_repo(docs)
    assert validate_repo(root, "http://analyzer.test", strict=True, json_output=True, workers=3) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["total"] == 5
    assert payload["passed"] == 5
    assert [r["id"] for r in payload["rules"]] == [f"KV-TS-{i:03d}" for i in range(1, 6)]


def test_hygiene_warnings_non_blocking_and_tier_validation(temp_repo, nrt_factory, capsys):
    warned = nrt_factory(
        "KV-TS-001",
        deployment_tier="core",
        query="DeviceProcessEvents | where FileName =~ \"powershell.exe\" | project Timestamp = now(), DeviceName, AccountName",
        entity_mappings=[
            {"entity_type": "Host", "field_mappings": [{"identifier": "HostName", "column_name": "DeviceName"}]},
            {"entity_type": "Account", "field_mappings": [{"identifier": "FullName", "column_name": "AccountName"}]},
        ],
    )
    root = temp_repo([warned])
    assert validate_repo(root, None, strict=True, json_output=True) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] == 1
    assert payload["errors"] == 0
    assert payload["warnings"] == 2


