from __future__ import annotations

import json

import yaml

from conftest import REPO_ROOT
from tools.compile_defender_xdr import compile_defender, resolve_xdr_period, to_xdr_payload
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


def test_build_arm_techniques_and_custom_details(rule_factory):
    rule = rule_factory(
        techniques=["T1528", "T1078.004", "T1078.002"],
        custom_details={"SourceASN": "AutonomousSystemNumber", "AppName": "AppDisplayName"},
    )
    arm = build_arm(rule)
    props = arm["properties"]
    assert props["techniques"] == ["T1528", "T1078"]
    assert props["subTechniques"] == ["T1078.004", "T1078.002"]
    assert props["customDetails"] == {"SourceASN": "AutonomousSystemNumber", "AppName": "AppDisplayName"}


def test_build_arm_nrt_omits_schedule_and_respects_status(nrt_factory):
    rule = nrt_factory()
    rule["status"] = "experimental"
    arm = build_arm(rule)
    assert arm["kind"] == "NRT"
    assert arm["properties"]["enabled"] is False
    for key in ("queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold", "techniques", "subTechniques", "customDetails"):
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
    assert "mitreTechniques" not in alert
    nrt_payload = to_xdr_payload(nrt_factory())
    assert nrt_payload["schedule"] == {"period": "0"}


def test_xdr_period_mapping_and_mitre_techniques(rule_factory, nrt_factory):
    assert resolve_xdr_period(nrt_factory()) == "0"
    for freq, expected in [
        ("PT15M", "1H"),
        ("PT1H", "1H"),
        ("PT3H", "3H"),
        ("PT6H", "12H"),
        ("PT12H", "12H"),
        ("PT24H", "24H"),
        ("P1D", "24H"),
    ]:
        doc = rule_factory()
        doc["schedule"]["query_frequency"] = freq
        assert resolve_xdr_period(doc) == expected
    tagged = rule_factory(techniques=["T1550.004", "T1528"])
    tagged["schedule"]["query_frequency"] = "PT3H"
    payload = to_xdr_payload(tagged)
    assert payload["schedule"] == {"period": "3H"}
    assert payload["detectionAction"]["alertTemplate"]["mitreTechniques"] == ["T1550.004", "T1528"]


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
    assert all(to_xdr_payload(r)["schedule"]["period"] in ("0", "1H", "3H", "12H", "24H") for r in defender_rules)


def test_sentinel_suppression_incident_config_and_safe_rollout(tmp_path, temp_repo, rule_factory, nrt_factory):
    core_rule = rule_factory("KV-TS-001", deployment_tier="core")
    tuning_rule = rule_factory("KV-TS-002", deployment_tier="tuning_required")
    tuning_rule["schedule"]["query_frequency"] = "PT1H"
    tuning_rule["schedule"]["query_period"] = "PT1H"

    arm_overlap = build_arm(core_rule)
    assert arm_overlap["properties"]["suppressionEnabled"] is True
    assert arm_overlap["properties"]["suppressionDuration"] == "PT1H"
    assert arm_overlap["properties"]["incidentConfiguration"]["groupingConfiguration"]["matchingMethod"] == "AllEntities"

    arm_no_overlap = build_arm(tuning_rule, force_disabled=True)
    assert arm_no_overlap["properties"]["enabled"] is False
    assert arm_no_overlap["properties"]["suppressionEnabled"] is False

    root = temp_repo([core_rule, tuning_rule, nrt_factory("KV-TS-003", deployment_tier="core")])
    assert compile_sentinel(root, tiers={"core"}, force_disabled=True) == 0
    bundle = json.loads((root / "deploy" / "compiled" / "sentinel_arm" / "kestrelvault_sentinel_bundle.json").read_text(encoding="utf-8"))
    assert len(bundle["resources"]) == 1
    assert bundle["resources"][0]["properties"]["enabled"] is False

    out_dir = tmp_path / "xdr_core"
    assert compile_defender(root, out_dir=out_dir, tiers={"core"}, force_disabled=True) == 0
    xdr_files = sorted(p.name for p in out_dir.glob("*.json"))
    assert xdr_files == ["kv-ts-003.json"]
    xdr_doc = json.loads((out_dir / "kv-ts-003.json").read_text(encoding="utf-8"))
    assert xdr_doc["isEnabled"] is False
    assets = xdr_doc["detectionAction"]["alertTemplate"]["impactedAssets"]
    assert any(a["@odata.type"] == "#microsoft.graph.security.impactedDeviceAsset" for a in assets)
    assert any(a["@odata.type"] == "#microsoft.graph.security.impactedUserAsset" for a in assets)

