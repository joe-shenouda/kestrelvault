#!/usr/bin/env python3
"""Deploy compiled Defender XDR payloads to Microsoft Graph Security custom detections.

The compiler emits the canonical KestrelVault payload shape. This helper translates that
shape to the current Graph beta detectionRule contract (id, status, schedule.frequency)
and upserts rules idempotently.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

DEFAULT_BASE_URL = "https://graph.microsoft.com/beta"
REQUIRED_ALERT_FIELDS = ("title", "description", "severity", "category")


def derive_rule_id(display_name: str, explicit_id: str | None = None) -> str:
    if explicit_id:
        return explicit_id
    match = re.match(r"^\[([A-Za-z0-9-]+)\]", display_name.strip())
    raw = match.group(1) if match else display_name
    slug = re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")
    return slug[:120] or "kestrelvault-rule"


def period_to_frequency(period: str) -> str:
    value = str(period or "1H").strip()
    if value.upper() in {"0", "PT0S", "P0D"}:
        return "PT0S"
    if value.upper().startswith("P"):
        return value.upper()
    return "PT" + value.upper()


def normalize_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Translate a compiled payload into the current Graph beta detectionRule shape."""
    display_name = str(payload.get("displayName") or "").strip()
    if not display_name:
        raise ValueError("Payload is missing displayName")
    if "queryCondition" not in payload or "queryText" not in payload.get("queryCondition", {}):
        raise ValueError(f"{display_name}: payload is missing queryCondition.queryText")
    detection_action = payload.get("detectionAction") or {}
    alert = detection_action.get("alertTemplate") or {}
    missing = [field for field in REQUIRED_ALERT_FIELDS if not alert.get(field)]
    if missing:
        raise ValueError(f"{display_name}: alertTemplate missing fields: {', '.join(missing)}")
    schedule = payload.get("schedule") or {}
    frequency = period_to_frequency(schedule.get("period", "1H"))
    enabled = bool(payload.get("isEnabled", True))
    rule_id = derive_rule_id(display_name, payload.get("id"))
    alert_template: dict[str, Any] = {
        "title": alert["title"],
        "description": alert["description"],
        "severity": str(alert["severity"]).lower(),
        "category": alert["category"],
        "recommendedActions": alert.get("recommendedActions"),
    }
    if alert.get("mitreTechniques"):
        alert_template["mitreTechniques"] = list(alert["mitreTechniques"])
    if alert.get("impactedAssets"):
        alert_template["impactedAssets"] = list(alert["impactedAssets"])
    normalized = {
        "@odata.type": "#microsoft.graph.security.detectionRule",
        "id": rule_id,
        "displayName": display_name,
        "description": str(alert.get("description") or ""),
        "status": "enabled" if enabled else "disabled",
        "queryCondition": {"queryText": payload["queryCondition"]["queryText"]},
        "schedule": {"frequency": frequency},
        "detectionAction": {"alertTemplate": alert_template},
    }
    return normalized


class GraphClient:
    def __init__(
        self,
        token: str,
        base_url: str = DEFAULT_BASE_URL,
        timeout: int = 30,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        self.token = token
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._opener = opener or urllib.request.urlopen

    def request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> tuple[int, Any]:
        url = path if path.startswith("http") else self.base_url + path
        headers = {
            "Authorization": "Bearer " + self.token,
            "Accept": "application/json",
            "User-Agent": "kestrelvault-deploy",
        }
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", "replace") if hasattr(resp, "read") else ""
                return getattr(resp, "status", getattr(resp, "code", 200)), (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")[:500] if hasattr(exc, "read") else ""
            raise RuntimeError(f"Graph {method} {url} failed with HTTP {exc.code}: {body}") from None

    def list_rules(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        path: str | None = "/security/rules/detectionRules"
        pages = 0
        while path and pages < 100:
            _, body = self.request("GET", path)
            if isinstance(body, dict):
                results.extend(item for item in body.get("value", []) if isinstance(item, dict))
                next_link = body.get("@odata.nextLink")
                path = next_link if isinstance(next_link, str) and next_link else None
            else:
                break
            pages += 1
        return results


def load_payloads(payload_dir: Path) -> list[dict[str, Any]]:
    if not payload_dir.exists():
        raise RuntimeError(f"Payload directory does not exist: {payload_dir}")
    payloads = []
    for path in sorted(payload_dir.glob("*.json")):
        payload = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(payload, dict):
            payloads.append(payload)
    if not payloads:
        raise RuntimeError(f"No JSON payloads found in {payload_dir}")
    return payloads


def deploy(payloads: list[dict[str, Any]], client: GraphClient | None, dry_run: bool = False) -> int:
    normalized = [normalize_payload(payload) for payload in payloads]
    if dry_run:
        for rule in normalized:
            print(f"[DRY-RUN] {rule['id']} | {rule['status']} | {rule['schedule']['frequency']} | {rule['displayName']}")
        print(f"Dry run complete: {len(normalized)} payloads normalized; no tenant changes made.")
        return 0
    if client is None:
        raise RuntimeError("Graph client is required unless --dry-run is set")
    existing = client.list_rules()
    by_id = {str(item.get("id")): item for item in existing if item.get("id") is not None}
    by_name = {str(item.get("displayName")): item for item in existing if item.get("displayName")}
    created = updated = 0
    for rule in normalized:
        current = by_id.get(rule["id"]) or by_name.get(rule["displayName"])
        if current:
            current_id = str(current.get("id") or rule["id"])
            client.request("PATCH", "/security/rules/detectionRules/" + urllib.parse.quote(current_id, safe=""), rule)
            print(f"[UPDATE] {rule['id']} -> {rule['displayName']}")
            updated += 1
        else:
            client.request("POST", "/security/rules/detectionRules", rule)
            print(f"[CREATE] {rule['id']} -> {rule['displayName']}")
            created += 1
    print(f"Defender XDR deployment complete: {created} created, {updated} updated.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Deploy compiled Defender XDR custom detections.")
    parser.add_argument("--payload-dir", default="deploy/compiled/defender_xdr_json")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--base-url", default=os.getenv("KV_GRAPH_BASE_URL", DEFAULT_BASE_URL))
    args = parser.parse_args()
    try:
        payloads = load_payloads(Path(args.payload_dir))
        if args.dry_run:
            return deploy(payloads, None, dry_run=True)
        token = (os.getenv("KV_GRAPH_TOKEN") or "").strip()
        if not token:
            print("KV_GRAPH_TOKEN is not set; use --dry-run or run through the CD workflow.", file=sys.stderr)
            return 2
        return deploy(payloads, GraphClient(token, base_url=args.base_url), dry_run=False)
    except Exception as exc:  # noqa: BLE001 - surfaced as deployment failure
        print(f"Defender XDR deployment failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
