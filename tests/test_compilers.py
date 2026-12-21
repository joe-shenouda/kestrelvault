from __future__ import annotations

import json

import yaml

from conftest import REPO_ROOT
from tools.compile_defender_xdr import compile_defender, to_xdr_payload
from tools.compile_sentinel import build_arm, compile_sentinel


def test_build_arm_scheduled(rule_factory):
    rule = rule_factory()
    arm = build_arm(rule)
    assert arm["type"] == "Microsoft.OperationalInsights/workspaces/providers/alertRules"
    assert arm["apiVersion"] == "2023-11-01"
    assert arm["kind"] == "Scheduled"
    assert arm["name"] == "[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/aaaaaaaa-aaaa-4aaa-8aaa-000000000001')]"
    props = arm["properties"]
    assert props["displayName"] == "[KV-TS-001] Suspicious Sign-In Activity Test Rule"
    assert props["enabled"] is True
    assert props["queryFrequency"] == "PT15M"
    assert props["queryPeriod"] == "PT1H"
    assert props["triggerOperator"] == "GreaterThan"
    assert props["triggerThreshold"] == 0
    assert props["entityMappings"][0]["entityType"] == "Account"
    assert props["entityMappings"][0]["fieldMappings"][0] == {"identifier": "FullName", "columnName": "UserPrincipalName"}


def test_build_arm_nrt_omits_schedule_and_respects_status(nrt_factory):
    rule = nrt_factory()
    rule["status"] = "experimental"
    arm = build_arm(rule)
    assert arm["kind"] == "NRT"
    assert arm["properties"]["enabled"] is False
    for key in ("queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold"):
        assert key not in arm["properties"]


def test_to_xdr_payload_contract(rule_factory, nrt_factory):
    payload = to_xdr_payload(rule_factory())
    assert payload["displayName"] == "[KV-TS-001] Suspicious Sign-In Activity Test Rule"
    assert payload["isEnabled"] is True
    assert payload["schedule"] == {"period": "1H"}
    assert payload["queryCondition"]["queryText"].startswith("let TrustedIPs")
    alert = payload["detectionAction"]["alertTemplate"]
    assert alert["severity"] == "high"
    assert alert["category"] == "InitialAccess"
    assert alert["recommendedActions"] == "Revoke active sessions for the affected account. | Block the confirmed malicious source address and document the outcome."
    nrt_payload = to_xdr_payload(nrt_factory())
    assert nrt_payload["schedule"] == {"period": "0"}


def test_compile_temp_repo_and_stale_cleanup(tmp_path, temp_repo, rule_factory, nrt_factory):
    sentinel = rule_factory("KV-TS-001")
    m365 = nrt_factory("KV-TS-002")
    merged = rule_factory(
        "KV-TS-003",
        name="Unified XDR Test Detection Rule Here",
        platform="m365_with_sentinel",
        status="experimental",
        severity="Medium",
        tactics=["DefenseEvasion"],
    )
    root = temp_repo([sentinel, m365, merged])
    out_dir = tmp_path / "merged_out"
    assert compile_sentinel(root) == 0
    bundle = json.loads((root / "deploy" / "compiled" / "sentinel_arm" / "kestrelvault_sentinel_bundle.json").read_text(encoding="utf-8"))
    assert len(bundle["resources"]) == 2
    assert bundle["contentVersion"] == "1.0.0.0"
    assert bundle["resources"][0]["properties"]["displayName"].startswith("[KV-TS-001]")
    assert bundle["resources"][1]["kind"] == "Scheduled"
    assert bundle["resources"][1]["properties"]["enabled"] is False
    yaml_bundle = yaml.safe_load((root / "deploy" / "compiled" / "sentinel_yaml" / "kestrelvault_sentinel_bundle.yaml").read_text(encoding="utf-8"))
    assert yaml_bundle["ruleCount"] == 2

    out_dir.mkdir(parents=True)
    (out_dir / "stale.json").write_text("{}", encoding="utf-8")
    assert compile_defender(root, out_dir=out_dir) == 0
    files = sorted(p.name for p in out_dir.glob("*.json"))
    assert files == ["kv-ts-002.json", "kv-ts-003.json"]
    merged_payload = json.loads((out_dir / "kv-ts-003.json").read_text(encoding="utf-8"))
    assert merged_payload["isEnabled"] is False
    assert merged_payload["schedule"] == {"period": "1H"}


def test_actual_catalog_compiler_counts():
    rules = []
    for yf in sorted((REPO_ROOT / "usecases").rglob("usecase.yaml")):
        rules.append(yaml.safe_load(yf.read_text(encoding="utf-8")))
    sentinel_rules = [r for r in rules if r["platform"] in ("sentinel", "m365_with_sentinel")]
    defender_rules = [r for r in rules if r["platform"] in ("m365", "m365_with_sentinel")]
    assert len(rules) == 510
    assert len(sentinel_rules) == 339
    assert len(defender_rules) == 281
    assert all(build_arm(r)["name"].startswith("[concat(parameters('workspaceName')") for r in sentinel_rules)
    assert all(to_xdr_payload(r)["schedule"]["period"] in ("0", "1H") for r in defender_rules)
