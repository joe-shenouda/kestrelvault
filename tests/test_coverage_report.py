from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from conftest import REPO_ROOT
from tools.kv_coverage_report import (
    load_rules_from_catalog,
    load_rules_from_usecases,
    render_markdown,
    summarize_coverage,
)

SCRIPT = REPO_ROOT / "tools" / "kv_coverage_report.py"


def test_coverage_report_catalog_totals_and_counts():
    rules = load_rules_from_usecases(REPO_ROOT)
    summary = summarize_coverage(rules)
    assert summary["total"] == 510
    assert summary["tagged_with_techniques"] == 510

    tactics = dict(summary["tactics"])
    assert tactics["InitialAccess"] >= 120
    assert tactics["CredentialAccess"] >= 120
    assert tactics["Persistence"] >= 120
    assert tactics["DefenseEvasion"] == 50
    assert tactics["LateralMovement"] == 50
    assert tactics["Exfiltration"] == 50

    platforms = dict(summary["platforms"])
    assert platforms == {"sentinel": 229, "m365": 171, "m365_with_sentinel": 110}

    tiers = dict(summary["deployment_tiers"])
    assert sum(tiers.values()) == 510
    assert tiers["core"] >= 50

    connectors = dict(summary["connectors"])
    assert connectors["Microsoft Entra ID"] > 0
    assert connectors["Microsoft Defender XDR"] > 0

    techniques = dict(summary["techniques"])
    assert len(techniques) >= 100
    assert techniques["T1562.001"] >= 2
    assert techniques["T1098"] >= 2

    markdown = render_markdown(summary)
    assert "# KestrelVault Coverage Report" in markdown
    assert "**Total rules:** 510" in markdown
    assert "## Rules by Deployment Tier" in markdown
    assert "| InitialAccess |" in markdown
    assert "| Microsoft Entra ID |" in markdown
    assert "| `T1562.001` |" in markdown


def test_coverage_report_matches_catalog_json():
    from_yaml = summarize_coverage(load_rules_from_usecases(REPO_ROOT))
    from_json = summarize_coverage(load_rules_from_catalog(REPO_ROOT / "docs" / "catalog.json"))
    assert from_yaml == from_json


def test_coverage_report_cli_out_and_parse_error(tmp_path):
    out_file = tmp_path / "COVERAGE.md"
    ok = subprocess.run(
        [sys.executable, str(SCRIPT), "--repo-root", str(REPO_ROOT), "--out", str(out_file)],
        text=True,
        capture_output=True,
        timeout=60,
    )
    assert ok.returncode == 0, ok.stderr
    assert out_file.exists()
    content = out_file.read_text(encoding="utf-8")
    assert "**Total rules:** 510" in content
    assert "## Rules by MITRE ATT&CK Technique" in content

    bad_repo = tmp_path / "broken_repo"
    bad_rule = bad_repo / "usecases" / "initial_access" / "kv-bad-001"
    bad_rule.mkdir(parents=True)
    (bad_rule / "usecase.yaml").write_text(":::invalid: [yaml\n", encoding="utf-8")
    bad = subprocess.run(
        [sys.executable, str(SCRIPT), "--repo-root", str(bad_repo)],
        text=True,
        capture_output=True,
        timeout=60,
    )
    assert bad.returncode != 0
    assert "[FAIL]" in bad.stderr
