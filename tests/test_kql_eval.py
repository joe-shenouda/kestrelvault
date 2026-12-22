from __future__ import annotations

import json

from conftest import REPO_ROOT, make_nrt_doc, make_rule_doc
from tools.kv_kql_eval import eval_query, load_watchlist_csvs, verify_fixture_behavior


def test_eval_query_nrt_process_and_negation():
    query = (
        'DeviceProcessEvents\n'
        '| where FileName in~ ("powershell.exe", "pwsh.exe")\n'
        '| where ProcessCommandLine has "Set-MpPreference" and ProcessCommandLine has_any ("DisableRealtimeMonitoring", "DisableIOAVProtection")\n'
        '| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine\n'
    )
    schema = "(Timestamp:datetime, DeviceName:string, AccountName:string, FileName:string, ProcessCommandLine:string)"
    pos = ['datetime(2026-01-01T10:00:00Z), "wkst-01", "attacker", "powershell.exe", "powershell.exe -c Set-MpPreference -DisableRealtimeMonitoring $true"']
    neg = ['datetime(2026-01-01T10:05:00Z), "wkst-01", "admin", "powershell.exe", "powershell.exe -c Get-MpComputerStatus"']
    assert len(eval_query(query, "DeviceProcessEvents", schema, pos)) == 1
    assert len(eval_query(query, "DeviceProcessEvents", schema, neg)) == 0


def test_eval_query_summarize_dcount_and_watchlist():
    query = (
        "let TrustedASNs = _GetWatchlist('kv_trusted_asns') | project ASN = tostring(AutonomousSystemNumber);\n"
        "SigninLogs\n"
        '| where TimeGenerated > ago(1h) and ResultType == "0" and isnotempty(OriginalRequestId)\n'
        "| extend ASN = tostring(AutonomousSystemNumber)\n"
        "| where ASN !in (TrustedASNs)\n"
        "| summarize DistinctASNs = dcount(ASN), IPs = make_set(IPAddress, 5) by UserPrincipalName, OriginalRequestId\n"
        "| where DistinctASNs > 1\n"
        "| extend PrimaryIP = tostring(IPs[0])\n"
        "| project UserPrincipalName, OriginalRequestId, DistinctASNs, PrimaryIP\n"
    )
    schema = "(TimeGenerated:datetime, UserPrincipalName:string, IPAddress:string, ResultType:string, AutonomousSystemNumber:string, OriginalRequestId:string)"
    watchlists = {"kv_trusted_asns": [{"AutonomousSystemNumber": "64512"}]}
    pos = [
        'datetime(2026-01-01T10:00:00Z), "u@contoso.com", "203.0.113.10", "0", "65001", "req-1"',
        'datetime(2026-01-01T10:02:00Z), "u@contoso.com", "198.51.100.20", "0", "65002", "req-1"',
    ]
    neg = [
        'datetime(2026-01-01T10:00:00Z), "u@contoso.com", "192.0.2.10", "0", "64512", "req-2"',
        'datetime(2026-01-01T10:02:00Z), "u@contoso.com", "198.51.100.20", "0", "65002", "req-2"',
    ]
    hits = eval_query(query, "SigninLogs", schema, pos, watchlists)
    assert len(hits) == 1
    assert hits[0]["DistinctASNs"] == 2
    assert hits[0]["PrimaryIP"] == "203.0.113.10"
    assert eval_query(query, "SigninLogs", schema, neg, watchlists) == []


def test_verify_fixture_behavior_flags_false_positive_and_missed_positive():
    rule = make_nrt_doc("KV-TS-002")
    bad_fx = {
        "rule_id": "KV-TS-002",
        "table": "DeviceProcessEvents",
        "schema": "(Timestamp:datetime, DeviceName:string, AccountName:string, FileName:string, ProcessCommandLine:string, InitiatingProcessFileName:string)",
        "positive_rows": ['datetime(2026-01-01T10:00:00Z), "wkst-01", "jdoe", "notepad.exe", "notepad.exe", "explorer.exe"'],
        "negative_rows": ['datetime(2026-01-01T10:05:00Z), "wkst-01", "jdoe", "powershell.exe", "powershell.exe", "cmd.exe"'],
    }
    errs = verify_fixture_behavior(rule, bad_fx)
    assert any("returned 0 rows on positive_rows" in e for e in errs)
    assert any("falsely matched" in e for e in errs)


def test_eval_query_mv_expand_trim_and_self_join():
    mv_query = (
        'let SensitiveRoles = dynamic(["Global Administrator"]);\n'
        "AuditLogs\n"
        '| where TimeGenerated > ago(1h) and Result == "success"\n'
        "| mv-expand Prop = TargetResources[0].modifiedProperties\n"
        '| where tostring(Prop.displayName) == "Role.DisplayName"\n'
        "| extend RoleName = trim('\"', tostring(Prop.newValue))\n"
        "| where RoleName in~ (SensitiveRoles)\n"
        "| project TimeGenerated, RoleName\n"
    )
    mv_schema = "(TimeGenerated:datetime, Result:string, TargetResources:dynamic)"
    mv_pos = ['datetime(2026-01-01T10:00:00Z), "success", dynamic([{"modifiedProperties":[{"displayName":"Role.DisplayName","newValue":"\\"Global Administrator\\""}]}])']
    mv_neg = ['datetime(2026-01-01T10:05:00Z), "success", dynamic([{"modifiedProperties":[{"displayName":"Role.DisplayName","newValue":"\\"Reader\\""}]}])']
    assert len(eval_query(mv_query, "AuditLogs", mv_schema, mv_pos)) == 1
    assert eval_query(mv_query, "AuditLogs", mv_schema, mv_neg) == []

    join_query = (
        "let Fails = SigninLogs | where ResultType == \"500121\" | summarize C = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by UserPrincipalName | where C >= 2;\n"
        "let Wins = SigninLogs | where ResultType == \"0\" | project WinTime = TimeGenerated, UserPrincipalName;\n"
        "Fails | join kind=inner (Wins) on UserPrincipalName | where WinTime between (First .. (Last + 30m)) | project UserPrincipalName, C, WinTime\n"
    )
    j_schema = "(TimeGenerated:datetime, UserPrincipalName:string, ResultType:string)"
    j_pos = [
        'datetime(2026-01-01T10:00:00Z), "u@contoso.com", "500121"',
        'datetime(2026-01-01T10:01:00Z), "u@contoso.com", "500121"',
        'datetime(2026-01-01T10:05:00Z), "u@contoso.com", "0"',
    ]
    j_neg = [
        'datetime(2026-01-01T10:00:00Z), "u@contoso.com", "500121"',
        'datetime(2026-01-01T10:05:00Z), "u@contoso.com", "0"',
    ]
    assert len(eval_query(join_query, "SigninLogs", j_schema, j_pos)) == 1
    assert eval_query(join_query, "SigninLogs", j_schema, j_neg) == []


def test_eval_query_ipv4_is_private_and_left_right_join():
    ip_q = (
        "DeviceLogonEvents\n"
        '| where ActionType =~ "LogonSuccess" and ipv4_is_private(RemoteIP) == false\n'
        "| project Timestamp, DeviceName, RemoteIP\n"
    )
    ip_schema = "(Timestamp:datetime, DeviceName:string, ActionType:string, RemoteIP:string)"
    assert len(eval_query(ip_q, "DeviceLogonEvents", ip_schema, ['datetime(2026-01-01T10:00:00Z), "srv-1", "LogonSuccess", "198.51.100.77"'])) == 1
    assert eval_query(ip_q, "DeviceLogonEvents", ip_schema, ['datetime(2026-01-01T10:00:00Z), "srv-1", "LogonSuccess", "10.10.20.15"']) == []

    lr_q = (
        'let A = AuditLogs | where OperationName == "Add user" | project T1 = TimeGenerated, NewUpn = tolower(User);\n'
        'let B = AuditLogs | where OperationName == "Add role" | project T2 = TimeGenerated, Target = tolower(User);\n'
        "A | join kind=inner (B) on $left.NewUpn == $right.Target | where T2 > T1 | project NewUpn, T1, T2\n"
    )
    lr_schema = "(TimeGenerated:datetime, OperationName:string, User:string)"
    lr_pos = [
        'datetime(2026-01-01T10:00:00Z), "Add user", "Backdoor@contoso.com"',
        'datetime(2026-01-01T10:05:00Z), "Add role", "backdoor@contoso.com"',
    ]
    lr_neg = ['datetime(2026-01-01T10:00:00Z), "Add user", "newhire@contoso.com"']
    assert len(eval_query(lr_q, "AuditLogs", lr_schema, lr_pos)) == 1
    assert eval_query(lr_q, "AuditLogs", lr_schema, lr_neg) == []


def test_eval_query_datetime_part_and_array_length():
    q = (
        "SigninLogs\n"
        '| where datetime_part("Hour", TimeGenerated) < 7 or datetime_part("Hour", TimeGenerated) >= 19\n'
        "| summarize Countries = make_set(Country, 5) by UserPrincipalName\n"
        "| where array_length(Countries) > 1\n"
        "| project UserPrincipalName, Countries\n"
    )
    schema = "(TimeGenerated:datetime, UserPrincipalName:string, Country:string)"
    pos = [
        'datetime(2026-01-01T02:00:00Z), "vip@contoso.com", "NL"',
        'datetime(2026-01-01T02:10:00Z), "vip@contoso.com", "RU"',
    ]
    neg = [
        'datetime(2026-01-01T10:00:00Z), "vip@contoso.com", "NL"',
        'datetime(2026-01-01T10:10:00Z), "vip@contoso.com", "RU"',
    ]
    assert len(eval_query(q, "SigninLogs", schema, pos)) == 1
    assert eval_query(q, "SigninLogs", schema, neg) == []


def test_all_repo_behavioral_fixtures_pass():
    import yaml

    watchlists = load_watchlist_csvs(REPO_ROOT)
    rules = {}
    for yf in sorted((REPO_ROOT / "usecases").rglob("usecase.yaml")):
        doc = yaml.safe_load(yf.read_text(encoding="utf-8"))
        rules[doc["id"]] = doc
    checked = 0
    for fx_path in sorted((REPO_ROOT / "tests" / "fixtures").glob("*.json")):
        fx = json.loads(fx_path.read_text(encoding="utf-8"))
        if fx.get("behavioral") is True:
            checked += 1
            errs = verify_fixture_behavior(rules[fx["rule_id"]], fx, watchlists)
            assert errs == [], f"{fx['rule_id']}: {errs}"
    assert checked >= 490
