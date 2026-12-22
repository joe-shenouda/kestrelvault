from __future__ import annotations

import io
import json
import urllib.error

import pytest

from tools.kv_deploy_defender import (
    GraphClient,
    deploy,
    derive_rule_id,
    load_payloads,
    normalize_payload,
    period_to_frequency,
)


def compiled_payload(rule_id: str = "KV-PE-001", name: str = "Test Rule", enabled: bool = True, period: str = "1H") -> dict:
    return {
        "displayName": f"[{rule_id}] {name}",
        "isEnabled": enabled,
        "queryCondition": {"queryText": "DeviceEvents | take 1"},
        "schedule": {"period": period},
        "detectionAction": {
            "alertTemplate": {
                "title": f"[{rule_id}] {name}",
                "description": "Detects test behaviour for validation.",
                "severity": "High",
                "category": "Persistence",
                "recommendedActions": "Contain host. | Rotate credentials.",
            }
        },
    }


def test_period_to_frequency():
    assert period_to_frequency("0") == "PT0S"
    assert period_to_frequency("1H") == "PT1H"
    assert period_to_frequency("24H") == "PT24H"
    assert period_to_frequency("PT15M") == "PT15M"
    assert period_to_frequency("") == "PT1H"


def test_derive_rule_id():
    assert derive_rule_id("[KV-PE-001] Test") == "kv-pe-001"
    assert derive_rule_id("My Detection Rule!") == "my-detection-rule"
    assert derive_rule_id("Anything", explicit_id="custom-id") == "custom-id"


def test_normalize_payload_maps_canonical_to_graph_beta():
    rule = normalize_payload(compiled_payload())
    assert rule["@odata.type"] == "#microsoft.graph.security.detectionRule"
    assert rule["id"] == "kv-pe-001"
    assert rule["displayName"] == "[KV-PE-001] Test Rule"
    assert rule["description"] == "Detects test behaviour for validation."
    assert rule["status"] == "enabled"
    assert "isEnabled" not in rule
    assert rule["queryCondition"] == {"queryText": "DeviceEvents | take 1"}
    assert rule["schedule"] == {"frequency": "PT1H"}
    alert = rule["detectionAction"]["alertTemplate"]
    assert alert["severity"] == "high"
    assert alert["title"] == "[KV-PE-001] Test Rule"
    assert alert["recommendedActions"] == "Contain host. | Rotate credentials."

    nrt = normalize_payload(compiled_payload("KV-PE-002", "NRT Rule", enabled=False, period="0"))
    assert nrt["id"] == "kv-pe-002"
    assert nrt["status"] == "disabled"
    assert nrt["schedule"] == {"frequency": "PT0S"}
    assert "mitreTechniques" not in nrt["detectionAction"]["alertTemplate"]

    tagged = compiled_payload("KV-PE-008", "Tagged Rule")
    tagged["detectionAction"]["alertTemplate"]["mitreTechniques"] = ["T1098.001"]
    tagged["detectionAction"]["alertTemplate"]["impactedAssets"] = [
        {"@odata.type": "#microsoft.graph.security.impactedUserAsset", "identifier": "userPrincipalName"}
    ]
    normalized_tagged = normalize_payload(tagged)
    assert normalized_tagged["detectionAction"]["alertTemplate"]["mitreTechniques"] == ["T1098.001"]
    assert normalized_tagged["detectionAction"]["alertTemplate"]["impactedAssets"] == [
        {"@odata.type": "#microsoft.graph.security.impactedUserAsset", "identifier": "userPrincipalName"}
    ]


def test_normalize_payload_validation_errors():
    with pytest.raises(ValueError):
        normalize_payload({})
    with pytest.raises(ValueError):
        normalize_payload({"displayName": "Broken", "queryCondition": {"queryText": "x"}, "detectionAction": {"alertTemplate": {"title": "x"}}})


class FakeHttpResponse:
    def __init__(self, body: dict, status: int = 200):
        self._body = json.dumps(body).encode("utf-8")
        self.status = status
        self.code = status

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, req, timeout=30):
        body = req.data.decode("utf-8") if req.data else None
        self.calls.append({"method": req.get_method(), "url": req.full_url, "headers": dict(req.header_items()), "body": json.loads(body) if body else None})
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return FakeHttpResponse(response)


def test_deploy_creates_and_updates_rules():
    responses = [
        {"value": [{"id": "kv-pe-001", "displayName": "[KV-PE-001] Test Rule"}]},
        {"id": "kv-pe-001"},
        {"id": "kv-pe-002"},
    ]
    opener = FakeOpener(responses)
    client = GraphClient("secret-token-value", base_url="https://graph.example/beta", opener=opener)
    payloads = [compiled_payload(), compiled_payload("KV-PE-002", "Another Rule", enabled=False, period="0")]
    assert deploy(payloads, client) == 0
    assert [call["method"] for call in opener.calls] == ["GET", "PATCH", "POST"]
    assert opener.calls[0]["url"] == "https://graph.example/beta/security/rules/detectionRules"
    assert opener.calls[1]["url"] == "https://graph.example/beta/security/rules/detectionRules/kv-pe-001"
    assert opener.calls[1]["body"]["status"] == "enabled"
    assert opener.calls[1]["body"]["schedule"] == {"frequency": "PT1H"}
    assert opener.calls[2]["url"] == "https://graph.example/beta/security/rules/detectionRules"
    assert opener.calls[2]["body"]["id"] == "kv-pe-002"
    assert opener.calls[2]["body"]["status"] == "disabled"
    assert opener.calls[2]["body"]["schedule"] == {"frequency": "PT0S"}
    assert opener.calls[0]["headers"].get("Authorization") == "Bearer secret-token-value"


def test_deploy_dry_run_does_not_use_network(capsys):
    assert deploy([compiled_payload()], None, dry_run=True) == 0
    out = capsys.readouterr().out
    assert "[DRY-RUN]" in out
    assert "kv-pe-001" in out
    assert "1 payloads normalized" in out


def test_graph_client_http_error_surfaces_without_token():
    req = urllib.request.Request("https://graph.example/beta/security/rules/detectionRules")

    def failing_opener(req, timeout=30):
        raise urllib.error.HTTPError(req.full_url, 500, "Server Error", {}, io.BytesIO(b'{"error":"boom"}'))

    client = GraphClient("secret-token-value", base_url="https://graph.example/beta", opener=failing_opener)
    with pytest.raises(RuntimeError) as excinfo:
        client.request("GET", "/security/rules/detectionRules")
    message = str(excinfo.value)
    assert "HTTP 500" in message
    assert "boom" in message
    assert "secret-token-value" not in message


def test_load_payloads_dry_run_cli(tmp_path, monkeypatch, capsys):
    payload_dir = tmp_path / "payloads"
    payload_dir.mkdir()
    (payload_dir / "kv-pe-001.json").write_text(json.dumps(compiled_payload()), encoding="utf-8")
    assert len(load_payloads(payload_dir)) == 1
    from tools import kv_deploy_defender

    monkeypatch.setattr("sys.argv", ["kv_deploy_defender.py", "--payload-dir", str(payload_dir), "--dry-run"])
    assert kv_deploy_defender.main() == 0
    assert "[DRY-RUN]" in capsys.readouterr().out

    monkeypatch.setattr("sys.argv", ["kv_deploy_defender.py", "--payload-dir", str(payload_dir)])
    monkeypatch.delenv("KV_GRAPH_TOKEN", raising=False)
    assert kv_deploy_defender.main() == 2
