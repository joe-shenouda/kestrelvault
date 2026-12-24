#!/usr/bin/env python3
"""Read-only local stdio MCP server for querying the KestrelVault detection catalog.

Zero third-party runtime dependencies beyond stdlib + PyYAML (already in requirements.txt).
All tools are strictly read-only, offline, and closed-world.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, TextIO

SERVER_NAME = "kestrelvault"
SERVER_VERSION = "1.1.0"
PROTOCOL_VERSION = "2024-11-05"

READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "kv_search_rules",
        "title": "Search KestrelVault Detections",
        "description": "Search the 510-rule KestrelVault catalog by text, tactic, platform, deployment tier, severity, MITRE technique, or data connector.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Substring matched against id, name, tables, techniques, and connectors."},
                "tactic": {"type": "string"},
                "platform": {"type": "string", "enum": ["sentinel", "defender_xdr"]},
                "deployment_tier": {"type": "string", "enum": ["core", "standard", "tuning_required"]},
                "severity": {"type": "string", "enum": ["Critical", "High", "Medium", "Low", "Informational"]},
                "technique": {"type": "string", "description": "MITRE ATT&CK technique ID (e.g. T1550.004 or T1528)."},
                "connector": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
            },
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "kv_get_rule",
        "title": "Get KestrelVault Detection Details",
        "description": "Return catalog metadata, raw usecase.yaml (including KQL), and analyst playbook text for a rule ID (e.g. KV-CA-001).",
        "inputSchema": {
            "type": "object",
            "properties": {"rule_id": {"type": "string"}},
            "required": ["rule_id"],
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "kv_coverage_by_connector",
        "title": "Summarize Coverage by Data Connector",
        "description": "Return rule counts grouped by required data connector, optionally filtered by platform.",
        "inputSchema": {
            "type": "object",
            "properties": {"platform": {"type": "string", "enum": ["sentinel", "defender_xdr"]}},
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "kv_recommend_tier_pack",
        "title": "Recommend Staged Deployment Pack",
        "description": "Recommend KestrelVault rules for a target deployment tier, platform, and list of available data connectors.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tier": {"type": "string", "enum": ["core", "standard", "tuning_required"], "default": "core"},
                "platform": {"type": "string", "enum": ["sentinel", "defender_xdr"]},
                "connectors": {"type": "array", "items": {"type": "string"}},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
            },
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "kv_mitre_technique_lookup",
        "title": "Lookup MITRE ATT&CK Coverage",
        "description": "Return all KestrelVault rules mapped to a MITRE ATT&CK technique or sub-technique prefix (e.g. T1550).",
        "inputSchema": {
            "type": "object",
            "properties": {"technique_id": {"type": "string"}},
            "required": ["technique_id"],
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
]


class KestrelVaultCatalog:
    def __init__(self, repo_root: Path) -> None:
        self.root = repo_root.resolve()
        cat_path = self.root / "docs" / "catalog.json"
        data = json.loads(cat_path.read_text(encoding="utf-8"))
        self.rules: list[dict[str, Any]] = list(data.get("rules", []))
        self.by_id: dict[str, dict[str, Any]] = {str(r["id"]).upper(): r for r in self.rules if "id" in r}

    def search(self, args: dict[str, Any]) -> dict[str, Any]:
        q = str(args.get("query") or "").strip().lower()
        tactic = str(args.get("tactic") or "").strip().lower()
        platform = str(args.get("platform") or "").strip().lower()
        tier = str(args.get("deployment_tier") or "").strip().lower()
        severity = str(args.get("severity") or "").strip().lower()
        technique = str(args.get("technique") or "").strip().upper()
        connector = str(args.get("connector") or "").strip().lower()
        limit = max(1, min(100, int(args.get("limit") or 25)))

        hits: list[dict[str, Any]] = []
        for r in self.rules:
            if platform and str(r.get("platform", "")).lower() != platform:
                continue
            if tier and str(r.get("deployment_tier", "")).lower() != tier:
                continue
            if severity and str(r.get("severity", "")).lower() != severity:
                continue
            if tactic and not any(tactic in str(t).lower() for t in (r.get("tactics") or [])):
                continue
            if technique and not any(str(t).upper().startswith(technique) for t in (r.get("techniques") or [])):
                continue
            if connector and not any(connector in str(c).lower() for c in (r.get("required_data_connectors") or [])):
                continue
            if q:
                hay = " ".join([
                    str(r.get("id", "")),
                    str(r.get("name", "")),
                    *map(str, r.get("tables") or []),
                    *map(str, r.get("techniques") or []),
                    *map(str, r.get("required_data_connectors") or []),
                ]).lower()
                if q not in hay:
                    continue
            hits.append(r)

        return {"total_matches": len(hits), "returned": min(len(hits), limit), "rules": hits[:limit]}

    def get_rule(self, rule_id: str) -> dict[str, Any]:
        rid = str(rule_id or "").strip().upper()
        rule = self.by_id.get(rid)
        if not rule:
            return {"found": False, "rule_id": rid, "error": f"Rule {rid!r} not found in catalog"}
        out: dict[str, Any] = {"found": True, "catalog": rule}
        rel_yaml = rule.get("path")
        if rel_yaml:
            yp = (self.root / rel_yaml).resolve()
            if yp.is_file() and str(yp).startswith(str(self.root)):
                out["usecase_yaml"] = yp.read_text(encoding="utf-8")
        rel_pb = rule.get("playbook")
        if rel_pb:
            pp = (self.root / rel_pb).resolve()
            if pp.is_file() and str(pp).startswith(str(self.root)):
                out["playbook_markdown"] = pp.read_text(encoding="utf-8")
        return out

    def coverage_by_connector(self, platform: str | None = None) -> dict[str, Any]:
        plat = (platform or "").strip().lower()
        counts: Counter[str] = Counter()
        total_rules = 0
        for r in self.rules:
            if plat and str(r.get("platform", "")).lower() != plat:
                continue
            total_rules += 1
            for c in r.get("required_data_connectors") or []:
                counts[str(c)] += 1
        return {
            "platform": plat or "all",
            "total_rules": total_rules,
            "connectors": [{"connector": k, "rules": v} for k, v in counts.most_common()],
        }

    def recommend_tier_pack(self, args: dict[str, Any]) -> dict[str, Any]:
        tier = str(args.get("tier") or "core").strip().lower()
        platform = str(args.get("platform") or "").strip().lower()
        connectors = [str(c).strip().lower() for c in (args.get("connectors") or []) if str(c).strip()]
        limit = max(1, min(100, int(args.get("limit") or 30)))
        matched: list[dict[str, Any]] = []
        for r in self.rules:
            if str(r.get("deployment_tier", "")).lower() != tier:
                continue
            if platform and str(r.get("platform", "")).lower() != platform:
                continue
            if connectors:
                r_conns = [str(c).lower() for c in (r.get("required_data_connectors") or [])]
                if not any(any(want in rc for rc in r_conns) for want in connectors):
                    continue
            matched.append(r)
        return {
            "tier": tier,
            "platform": platform or "all",
            "connectors_filter": connectors,
            "total_matches": len(matched),
            "rules": matched[:limit],
        }

    def mitre_lookup(self, technique_id: str) -> dict[str, Any]:
        tid = str(technique_id or "").strip().upper()
        matched = [
            r for r in self.rules
            if any(str(t).upper() == tid or str(t).upper().startswith(tid + ".") for t in (r.get("techniques") or []))
        ]
        return {"technique_id": tid, "count": len(matched), "rules": matched}


def dispatch_request(req: dict[str, Any], catalog: KestrelVaultCatalog) -> dict[str, Any] | None:
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") if isinstance(req.get("params"), dict) else {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if name == "kv_search_rules":
            payload = catalog.search(args)
        elif name == "kv_get_rule":
            payload = catalog.get_rule(str(args.get("rule_id", "")))
        elif name == "kv_coverage_by_connector":
            payload = catalog.coverage_by_connector(args.get("platform"))
        elif name == "kv_recommend_tier_pack":
            payload = catalog.recommend_tier_pack(args)
        elif name == "kv_mitre_technique_lookup":
            payload = catalog.mitre_lookup(str(args.get("technique_id", "")))
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}]},
        }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio(repo_root: Path, *, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> int:
    catalog = KestrelVaultCatalog(repo_root)
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n")
            stdout.flush()
            continue
        if not isinstance(req, dict):
            stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}) + "\n")
            stdout.flush()
            continue
        resp = dispatch_request(req, catalog)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="KestrelVault read-only local stdio MCP server.")
    ap.add_argument("--repo-root", default=".", help="Path to KestrelVault repository root.")
    args = ap.parse_args()
    return serve_stdio(Path(args.repo_root).resolve())


if __name__ == "__main__":
    sys.exit(main())
