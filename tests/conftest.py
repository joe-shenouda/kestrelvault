from __future__ import annotations

import copy
import json
import shutil
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

SCHEMA_PATH = REPO_ROOT / "schemas" / "usecase.schema.json"
WATCHLIST_PATH = REPO_ROOT / "lib" / "watchlists" / "watchlist_schemas.json"


def make_rule_doc(rule_id: str = "KV-TS-001", **overrides):
    num = int(rule_id.split("-")[-1])
    doc = {
        "id": rule_id,
        "guid": f"aaaaaaaa-aaaa-4aaa-8aaa-{num:012d}",
        "name": "Suspicious Sign-In Activity Test Rule",
        "version": "1.0.0",
        "status": "production",
        "description": "Detects suspicious test sign-in activity from untrusted networks while excluding approved egress addresses for analyst validation.",
        "platform": "sentinel",
        "rule_kind": "Scheduled",
        "severity": "High",
        "tactics": ["InitialAccess", "CredentialAccess"],
        "required_data_connectors": ["Microsoft Entra ID"],
        "tables": ["SigninLogs"],
        "schedule": {
            "query_frequency": "PT15M",
            "query_period": "PT1H",
            "trigger_operator": "GreaterThan",
            "trigger_threshold": 0,
        },
        "query": (
            "let TrustedIPs = _GetWatchlist('kv_trusted_ips') | project IPAddress = tostring(IPAddress);\n"
            "SigninLogs\n"
            "| where TimeGenerated > ago(1h) and ResultType == \"0\"\n"
            "| where IPAddress !in (TrustedIPs)\n"
            "| project TimeGenerated, UserPrincipalName, IPAddress\n"
        ),
        "entity_mappings": [
            {"entity_type": "Account", "field_mappings": [{"identifier": "FullName", "column_name": "UserPrincipalName"}]},
            {"entity_type": "IP", "field_mappings": [{"identifier": "Address", "column_name": "IPAddress"}]},
        ],
        "tuning": {
            "watchlists": ["kv_trusted_ips"],
            "exclusion_guidance": "Add approved corporate NAT and administrator jump-host egress addresses to the watchlist after review.",
        },
        "response": {
            "triage_steps": [
                "Confirm with the account owner whether the sign-in was expected.",
                "Correlate the mapped account and IP with audit and endpoint telemetry.",
            ],
            "containment_steps": [
                "Revoke active sessions for the affected account.",
                "Block the confirmed malicious source address and document the outcome.",
            ],
        },
    }
    doc.update(overrides)
    return doc


def make_nrt_doc(rule_id: str = "KV-TS-002", **overrides):
    doc = make_rule_doc(
        rule_id,
        name="Suspicious Endpoint Script Activity Test Rule",
        platform="m365",
        rule_kind="NRT",
        required_data_connectors=["Microsoft Defender XDR"],
        tables=["DeviceProcessEvents"],
        query=(
            "DeviceProcessEvents\n"
            "| where FileName =~ \"powershell.exe\"\n"
            "| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName\n"
        ),
        entity_mappings=[
            {"entity_type": "Host", "field_mappings": [{"identifier": "HostName", "column_name": "DeviceName"}]},
            {"entity_type": "Account", "field_mappings": [{"identifier": "Name", "column_name": "AccountName"}]},
        ],
        tuning={
            "watchlists": [],
            "exclusion_guidance": "Exclude signed administration scripts running from approved management hosts after validation.",
        },
    )
    doc.pop("schedule", None)
    doc.update(overrides)
    return doc


def write_repo(tmp_path: Path, docs: list[dict]) -> Path:
    root = tmp_path / "repo"
    (root / "schemas").mkdir(parents=True, exist_ok=True)
    (root / "lib" / "watchlists").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(SCHEMA_PATH, root / "schemas" / "usecase.schema.json")
    shutil.copyfile(WATCHLIST_PATH, root / "lib" / "watchlists" / "watchlist_schemas.json")
    for idx, doc in enumerate(docs):
        folder = root / "usecases" / "test" / f"case_{idx}_{doc.get('id', 'unknown').lower()}"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "usecase.yaml").write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return root


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture
def rule_factory():
    return make_rule_doc


@pytest.fixture
def nrt_factory():
    return make_nrt_doc


@pytest.fixture
def temp_repo(tmp_path):
    def _build(docs: list[dict]) -> Path:
        return write_repo(tmp_path, docs)

    return _build


@pytest.fixture
def copy_rule():
    def _copy(doc: dict) -> dict:
        return copy.deepcopy(doc)

    return _copy
