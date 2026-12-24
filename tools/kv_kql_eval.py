#!/usr/bin/env python3
"""Deterministic local KQL behavioral evaluator for KestrelVault fixture verification.

Executes KQL detection pipelines (let bindings, _GetWatchlist CSV lookup, where,
extend, summarize, project, distinct, top, take, sort) over fixture datatable rows
so tests verify that positive_rows fire and negative_rows do not fire.
"""
from __future__ import annotations

import csv
import datetime as dt
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

DURATION_RE = re.compile(r"^(\d+(?:\.\d+)?)(d|h|m|s|ms)$", re.IGNORECASE)
DATETIME_RE = re.compile(r"^datetime\(\s*([^)]+?)\s*\)$", re.IGNORECASE)
WORD_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")
WATCHLIST_LET_RE = re.compile(
    r"^let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*_GetWatchlist\(\s*['\"]([A-Za-z0-9_]+)['\"]\s*\)\s*(?:\|\s*project\s+(.+))?$",
    re.IGNORECASE | re.DOTALL,
)


def parse_schema(schema: str) -> list[tuple[str, str]]:
    inner = schema.strip()
    if inner.startswith("(") and inner.endswith(")"):
        inner = inner[1:-1]
    cols: list[tuple[str, str]] = []
    for part in _split_top_level(inner, ","):
        part = part.strip()
        if not part:
            continue
        name, _, col_type = part.partition(":")
        cols.append((name.strip(), (col_type.strip() or "string").lower()))
    return cols


def parse_kql_literal(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return ""
    if s.lower() == "true":
        return True
    if s.lower() == "false":
        return False
    if s.lower() == "null":
        return None
    if s.startswith('@"') and s.endswith('"'):
        return s[2:-1].replace('""', '"')
    if s.startswith("@'") and s.endswith("'"):
        return s[2:-1].replace("''", "'")
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        quote = s[0]
        body = s[1:-1]
        if quote == '"':
            try:
                return json.loads(s)
            except ValueError:
                return body.replace('\\"', '"').replace("\\\\", "\\")
        return body.replace("\\'", "'").replace("\\\\", "\\")
    dm = DATETIME_RE.match(s)
    if dm:
        iso = dm.group(1).strip().strip('"').strip("'")
        if iso.endswith("Z"):
            iso = iso[:-1] + "+00:00"
        return dt.datetime.fromisoformat(iso)
    if s.lower().startswith("dynamic(") and s.endswith(")"):
        inner = s[8:-1].strip()
        try:
            return json.loads(inner)
        except ValueError:
            return inner
    dur = DURATION_RE.match(s)
    if dur:
        return _parse_timedelta(s)
    try:
        return int(s) if "." not in s else float(s)
    except ValueError:
        return s


def parse_fixture_rows(schema: str, rows: list[str]) -> list[dict[str, Any]]:
    cols = parse_schema(schema)
    parsed_rows: list[dict[str, Any]] = []
    for row_str in rows:
        vals = _split_top_level(row_str, ",")
        if len(vals) != len(cols):
            raise ValueError(f"Fixture row has {len(vals)} values but schema declares {len(cols)} columns")
        rec: dict[str, Any] = {}
        for (col_name, col_type), raw_val in zip(cols, vals):
            val = parse_kql_literal(raw_val)
            if col_type == "dynamic" and isinstance(val, str):
                try:
                    val = json.loads(val)
                except ValueError:
                    pass
            rec[col_name] = val
        parsed_rows.append(rec)
    return parsed_rows


def load_watchlist_csvs(root: Path) -> dict[str, list[dict[str, str]]]:
    csv_dir = root / "lib" / "watchlists" / "csv"
    data: dict[str, list[dict[str, str]]] = {}
    if not csv_dir.exists():
        return data
    for path in sorted(csv_dir.glob("*.csv")):
        with path.open("r", encoding="utf-8", newline="") as fh:
            data[path.stem] = list(csv.DictReader(fh))
    return data


def _parse_timedelta(token: str) -> dt.timedelta:
    m = DURATION_RE.match(token.strip())
    if not m:
        raise ValueError(f"Unsupported KQL duration: {token}")
    amount = float(m.group(1))
    unit = m.group(2).lower()
    if unit == "d":
        return dt.timedelta(days=amount)
    if unit == "h":
        return dt.timedelta(hours=amount)
    if unit == "m":
        return dt.timedelta(minutes=amount)
    if unit == "s":
        return dt.timedelta(seconds=amount)
    return dt.timedelta(milliseconds=amount)


def _split_top_level(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_quote: str | None = None
    is_verbatim = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote:
            buf.append(ch)
            if is_verbatim:
                if ch == in_quote:
                    if i + 1 < n and text[i + 1] == in_quote:
                        buf.append(text[i + 1])
                        i += 2
                        continue
                    in_quote = None
                    is_verbatim = False
            else:
                if ch == "\\" and i + 1 < n:
                    buf.append(text[i + 1])
                    i += 2
                    continue
                if ch == in_quote:
                    in_quote = None
            i += 1
            continue
        if ch == "@" and i + 1 < n and text[i + 1] in ('"', "'"):
            in_quote = text[i + 1]
            is_verbatim = True
            buf.append(ch)
            buf.append(text[i + 1])
            i += 2
            continue
        if ch in ('"', "'"):
            in_quote = ch
            is_verbatim = False
            buf.append(ch)
            i += 1
            continue
        if ch in "([{":
            depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
            i += 1
            continue
        if depth == 0 and text.startswith(sep, i):
            parts.append("".join(buf))
            buf = []
            i += len(sep)
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def _strip_comments(query: str) -> str:
    out_lines: list[str] = []
    for line in query.splitlines():
        in_quote: str | None = None
        i = 0
        cut = len(line)
        while i < len(line):
            ch = line[i]
            if in_quote:
                if ch == "\\" and i + 1 < len(line):
                    i += 2
                    continue
                if ch == in_quote:
                    in_quote = None
            else:
                if ch in ('"', "'"):
                    in_quote = ch
                elif ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
                    cut = i
                    break
            i += 1
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def _split_keyword_top_level(expr: str, keyword: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_quote: str | None = None
    is_verbatim = False
    kw_len = len(keyword)
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if in_quote:
            buf.append(ch)
            if is_verbatim:
                if ch == in_quote:
                    if i + 1 < n and expr[i + 1] == in_quote:
                        buf.append(expr[i + 1])
                        i += 2
                        continue
                    in_quote = None
                    is_verbatim = False
            else:
                if ch == "\\" and i + 1 < n:
                    buf.append(expr[i + 1])
                    i += 2
                    continue
                if ch == in_quote:
                    in_quote = None
            i += 1
            continue
        if ch == "@" and i + 1 < n and expr[i + 1] in ('"', "'"):
            in_quote = expr[i + 1]
            is_verbatim = True
            buf.append(ch)
            buf.append(expr[i + 1])
            i += 2
            continue
        if ch in ('"', "'"):
            in_quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch in "([{":
            depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
            i += 1
            continue
        if depth == 0 and expr[i : i + kw_len].lower() == keyword.lower():
            prev_ok = i == 0 or not (expr[i - 1].isalnum() or expr[i - 1] == "_")
            next_idx = i + kw_len
            next_ok = next_idx >= n or not (expr[next_idx].isalnum() or expr[next_idx] == "_")
            if prev_ok and next_ok:
                parts.append("".join(buf).strip())
                buf = []
                i = next_idx
                continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf).strip())
    return parts


def _unwrap_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        in_quote: str | None = None
        wraps_whole = True
        for i, ch in enumerate(s):
            if in_quote:
                if ch == "\\" and i + 1 < len(s):
                    continue
                if ch == in_quote:
                    in_quote = None
                continue
            if ch in ('"', "'"):
                in_quote = ch
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(s) - 1:
                    wraps_whole = False
                    break
        if not wraps_whole:
            break
        s = s[1:-1].strip()
    return s


def _kql_has(haystack: Any, needle: Any, case_sensitive: bool = False) -> bool:
    if isinstance(haystack, (list, set, tuple)):
        return any(_kql_has(item, needle, case_sensitive) for item in haystack)
    h = "" if haystack is None else str(haystack)
    n = "" if needle is None else str(needle)
    if not case_sensitive:
        h, n = h.lower(), n.lower()
    if not n:
        return h == ""
    prefix = r"(?<![A-Za-z0-9_])" if (n[0].isalnum() or n[0] == "_") else ""
    suffix = r"(?![A-Za-z0-9_])" if (n[-1].isalnum() or n[-1] == "_") else ""
    pattern = prefix + re.escape(n) + suffix
    if re.search(pattern, h):
        return True
    return n in WORD_TOKEN_RE.findall(h)


def _lookup_value(expr: str, row: dict[str, Any], env: dict[str, Any], now_dt: dt.datetime) -> Any:
    s = _unwrap_parens(expr)
    if not s:
        return None
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")) or (
        s.startswith('@"') and s.endswith('"')
    ) or (s.startswith("@'") and s.endswith("'")):
        return parse_kql_literal(s)
    if s.lower() in ("true", "false", "null"):
        return parse_kql_literal(s)
    if DATETIME_RE.match(s) or DURATION_RE.match(s):
        return parse_kql_literal(s)
    if re.fullmatch(r"-?\d+(?:\.\d+)?", s):
        return int(s) if "." not in s else float(s)

    # Function calls
    fm = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\((.*)\)$", s, re.DOTALL)
    if fm:
        fn = fm.group(1).lower()
        arg_str = fm.group(2).strip()
        args = [_lookup_value(a, row, env, now_dt) for a in _split_top_level(arg_str, ",")] if arg_str else []
        if fn == "now":
            return now_dt
        if fn == "ago":
            delta = args[0] if isinstance(args[0], dt.timedelta) else _parse_timedelta(str(args[0]))
            return now_dt - delta
        if fn == "tostring":
            val = args[0] if args else None
            if isinstance(val, bool):
                return "true" if val else "false"
            if isinstance(val, (dict, list)):
                return json.dumps(val, separators=(",", ":"))
            return "" if val is None else str(val)
        if fn == "tolower":
            return str(args[0] or "").lower()
        if fn == "toupper":
            return str(args[0] or "").upper()
        if fn == "trim":
            if len(args) >= 2:
                chars = str(args[0] or "")
                return str(args[1] or "").strip(chars)
            return str(args[0] or "").strip() if args else ""
        if fn == "strlen":
            return len(str(args[0] or ""))
        if fn == "isempty":
            val = args[0] if args else None
            return val is None or val == "" or val == []
        if fn == "isnotempty":
            val = args[0] if args else None
            return not (val is None or val == "" or val == [])
        if fn == "coalesce":
            for a in args:
                if a is not None and a != "":
                    return a
            return None
        if fn == "ipv4_is_private":
            raw_ip = str(args[0] or "").strip() if args else ""
            try:
                addr = ipaddress.IPv4Address(raw_ip)
                return (
                    addr in ipaddress.IPv4Network("10.0.0.0/8")
                    or addr in ipaddress.IPv4Network("172.16.0.0/12")
                    or addr in ipaddress.IPv4Network("192.168.0.0/16")
                )
            except ValueError:
                return False
        if fn == "datetime_part":
            if len(args) >= 2 and isinstance(args[1], dt.datetime):
                part = str(args[0] or "").lower()
                dval = args[1]
                part_map = {
                    "year": dval.year,
                    "month": dval.month,
                    "day": dval.day,
                    "hour": dval.hour,
                    "minute": dval.minute,
                    "second": dval.second,
                    "dayofweek": (dval.weekday() + 1) % 7,
                }
                return part_map.get(part)
            return None
        if fn == "array_length":
            val = args[0] if args else None
            return len(val) if isinstance(val, list) else 0
        if fn == "dynamic":
            return parse_kql_literal(s)
        if fn == "not":
            return not bool(eval_expr(arg_str, row, env, now_dt))

    # Top-level + / - arithmetic (e.g. LastFail + 30m)
    for arith_op in (" + ", " - "):
        aparts = _split_top_level(s, arith_op)
        if len(aparts) == 2 and aparts[0].strip() and aparts[1].strip():
            av = _lookup_value(aparts[0], row, env, now_dt)
            bv = _lookup_value(aparts[1], row, env, now_dt)
            if av is not None and bv is not None:
                try:
                    return (av + bv) if arith_op.strip() == "+" else (av - bv)
                except TypeError:
                    pass

    # Unified chained indexed and dotted dynamic property access
    # e.g. TargetResources[0].modifiedProperties, InitiatedBy.user.userPrincipalName, IPs[0]
    path_m = re.fullmatch(
        r"([A-Za-z_][A-Za-z0-9_]*)((?:(?:\.[A-Za-z_][A-Za-z0-9_]*)|(?:\[[^\]]+\]))+)",
        s,
    )
    if path_m:
        root_name = path_m.group(1)
        cur = row.get(root_name) if root_name in row else env.get(root_name)
        for seg_m in re.finditer(r"\.([A-Za-z_][A-Za-z0-9_]*)|\[([^\]]+)\]", path_m.group(2)):
            if cur is None:
                return None
            prop, idx_raw = seg_m.group(1), seg_m.group(2)
            if prop is not None:
                cur = cur.get(prop) if isinstance(cur, dict) else None
            else:
                key = parse_kql_literal(idx_raw)
                if isinstance(cur, list) and isinstance(key, int):
                    cur = cur[key] if 0 <= key < len(cur) else None
                elif isinstance(cur, dict):
                    cur = cur.get(key)
                else:
                    return None
        return cur

    if s in row:
        return row[s]
    if s in env:
        return env[s]
    return None


def _parse_list_operand(raw: str, row: dict[str, Any], env: dict[str, Any], now_dt: dt.datetime) -> list[Any]:
    inner = _unwrap_parens(raw)
    if inner in env and isinstance(env[inner], list):
        return list(env[inner])
    items = _split_top_level(inner, ",")
    out: list[Any] = []
    for it in items:
        it = it.strip()
        if not it:
            continue
        val = _lookup_value(it, row, env, now_dt)
        if isinstance(val, list):
            out.extend(val)
        else:
            out.append(val)
    return out


_BINARY_OPS: list[tuple[str, str]] = [
    ("matches regex", "matches_regex"),
    ("between", "between"),
    ("!has_any", "!has_any"),
    ("has_any", "has_any"),
    ("has_all", "has_all"),
    ("!contains_cs", "!contains_cs"),
    ("contains_cs", "contains_cs"),
    ("!contains", "!contains"),
    ("contains", "contains"),
    ("!startswith", "!startswith"),
    ("startswith", "startswith"),
    ("!endswith", "!endswith"),
    ("endswith", "endswith"),
    ("!has_cs", "!has_cs"),
    ("has_cs", "has_cs"),
    ("!has", "!has"),
    ("has", "has"),
    ("!in~", "!in~"),
    ("in~", "in~"),
    ("!in", "!in"),
    ("in", "in"),
    ("==", "=="),
    ("!=", "!="),
    ("=~", "=~"),
    ("!~", "!~"),
    (">=", ">="),
    ("<=", "<="),
    (">", ">"),
    ("<", "<"),
]


def _find_binary_op(expr: str) -> tuple[str, str, str] | None:
    depth = 0
    in_quote: str | None = None
    is_verbatim = False
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if in_quote:
            if is_verbatim:
                if ch == in_quote:
                    if i + 1 < n and expr[i + 1] == in_quote:
                        i += 2
                        continue
                    in_quote = None
                    is_verbatim = False
            else:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == in_quote:
                    in_quote = None
            i += 1
            continue
        if ch == "@" and i + 1 < n and expr[i + 1] in ('"', "'"):
            in_quote = expr[i + 1]
            is_verbatim = True
            i += 2
            continue
        if ch in ('"', "'"):
            in_quote = ch
            i += 1
            continue
        if ch in "([{":
            depth += 1
            i += 1
            continue
        if ch in ")]}":
            depth = max(0, depth - 1)
            i += 1
            continue
        if depth == 0:
            for op_text, op_key in _BINARY_OPS:
                ol = len(op_text)
                if expr[i : i + ol].lower() == op_text:
                    is_word_op = op_text[-1].isalpha()
                    prev_ok = (i == 0) or (not is_word_op) or not (expr[i - 1].isalnum() or expr[i - 1] == "_")
                    next_idx = i + ol
                    next_ok = (next_idx >= n) or (not is_word_op) or not (expr[next_idx].isalnum() or expr[next_idx] == "_")
                    if op_text.startswith("!"):
                        prev_ok = i == 0 or expr[i - 1].isspace() or expr[i - 1] == "("
                    if prev_ok and next_ok and i > 0:
                        return expr[:i].strip(), op_key, expr[next_idx:].strip()
        i += 1
    return None


def eval_expr(expr: str, row: dict[str, Any], env: dict[str, Any], now_dt: dt.datetime) -> Any:
    s = _unwrap_parens(expr)
    if not s:
        return False

    or_parts = _split_keyword_top_level(s, "or")
    if len(or_parts) > 1:
        return any(bool(eval_expr(p, row, env, now_dt)) for p in or_parts)

    and_parts = _split_keyword_top_level(s, "and")
    if len(and_parts) > 1:
        return all(bool(eval_expr(p, row, env, now_dt)) for p in and_parts)

    if re.match(r"^not\s*\(", s, re.IGNORECASE) and s.endswith(")"):
        return not bool(eval_expr(s[s.find("(") + 1 : -1], row, env, now_dt))

    bin_op = _find_binary_op(s)
    if bin_op is not None:
        left_s, op, right_s = bin_op
        lv = _lookup_value(left_s, row, env, now_dt)
        if op == "between":
            bounds = _split_top_level(_unwrap_parens(right_s), "..")
            if len(bounds) != 2 or lv is None:
                return False
            lo = _lookup_value(bounds[0], row, env, now_dt)
            hi = _lookup_value(bounds[1], row, env, now_dt)
            if lo is None or hi is None:
                return False
            return lo <= lv <= hi
        if op in ("has_any", "!has_any", "has_all"):
            items = _parse_list_operand(right_s, row, env, now_dt)
            if op == "has_any":
                return any(_kql_has(lv, it) for it in items)
            if op == "!has_any":
                return not any(_kql_has(lv, it) for it in items)
            return all(_kql_has(lv, it) for it in items)
        if op in ("in", "!in", "in~", "!in~"):
            items = _parse_list_operand(right_s, row, env, now_dt)
            if op in ("in~", "!in~"):
                ls = "" if lv is None else str(lv).lower()
                hit = any(ls == ("" if it is None else str(it).lower()) for it in items)
                return hit if op == "in~" else (not hit)
            hit = lv in items or ("" if lv is None else str(lv)) in [("" if it is None else str(it)) for it in items]
            return hit if op == "in" else (not hit)
        rv = _lookup_value(right_s, row, env, now_dt)
        if op == "matches_regex":
            pat = str(rv or "")
            flags = 0
            if "(?i)" in pat:
                pat = pat.replace("(?i)", "")
                flags |= re.IGNORECASE
            return bool(re.search(pat, str(lv or ""), flags))
        if op == "has":
            return _kql_has(lv, rv, case_sensitive=False)
        if op == "!has":
            return not _kql_has(lv, rv, case_sensitive=False)
        if op == "has_cs":
            return _kql_has(lv, rv, case_sensitive=True)
        if op == "!has_cs":
            return not _kql_has(lv, rv, case_sensitive=True)
        if op == "contains":
            return str(rv or "").lower() in str(lv or "").lower()
        if op == "!contains":
            return str(rv or "").lower() not in str(lv or "").lower()
        if op == "contains_cs":
            return str(rv or "") in str(lv or "")
        if op == "!contains_cs":
            return str(rv or "") not in str(lv or "")
        if op == "startswith":
            return str(lv or "").lower().startswith(str(rv or "").lower())
        if op == "!startswith":
            return not str(lv or "").lower().startswith(str(rv or "").lower())
        if op == "endswith":
            return str(lv or "").lower().endswith(str(rv or "").lower())
        if op == "!endswith":
            return not str(lv or "").lower().endswith(str(rv or "").lower())
        if op == "=~":
            return str(lv if lv is not None else "").lower() == str(rv if rv is not None else "").lower()
        if op == "!~":
            return str(lv if lv is not None else "").lower() != str(rv if rv is not None else "").lower()
        if op == "==":
            return lv == rv or (str(lv) == str(rv) and type(lv) is type(rv))
        if op == "!=":
            return lv != rv
        if lv is None or rv is None:
            return False
        if op == ">":
            return lv > rv
        if op == ">=":
            return lv >= rv
        if op == "<":
            return lv < rv
        if op == "<=":
            return lv <= rv

    return _lookup_value(s, row, env, now_dt)


def _eval_aggregate(agg_expr: str, group_rows: list[dict[str, Any]], env: dict[str, Any], now_dt: dt.datetime) -> Any:
    s = agg_expr.strip()
    fm = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\((.*)\)$", s, re.DOTALL)
    if not fm:
        return eval_expr(s, group_rows[0], env, now_dt) if group_rows else None
    fn = fm.group(1).lower()
    arg_str = fm.group(2).strip()
    if fn == "count":
        return len(group_rows)
    if fn == "countif":
        return sum(1 for r in group_rows if bool(eval_expr(arg_str, r, env, now_dt)))
    args = _split_top_level(arg_str, ",")
    col_expr = args[0].strip()
    vals = [eval_expr(col_expr, r, env, now_dt) for r in group_rows]
    if fn == "dcount":
        return len({v for v in vals if v is not None and v != ""})
    if fn == "make_set":
        limit = int(args[1].strip()) if len(args) > 1 else None
        seen: list[Any] = []
        for v in vals:
            if v not in seen:
                seen.append(v)
                if limit is not None and len(seen) >= limit:
                    break
        return seen
    if fn == "make_list":
        return vals
    if fn == "max":
        non_null = [v for v in vals if v is not None]
        return max(non_null) if non_null else None
    if fn == "min":
        non_null = [v for v in vals if v is not None]
        return min(non_null) if non_null else None
    if fn == "sum":
        return sum(v for v in vals if isinstance(v, (int, float)))
    if fn == "any":
        return vals[0] if vals else None
    raise ValueError(f"Unsupported KQL aggregation: {fn}")


def _run_pipeline(
    stmt: str,
    table_name: str,
    base_rows: list[dict[str, Any]],
    env: dict[str, Any],
    now_dt: dt.datetime,
) -> list[dict[str, Any]]:
    stages = [part.strip() for part in _split_top_level(stmt, "|") if part.strip()]
    if not stages:
        raise ValueError("Missing query table stage")
    source_table = stages[0].strip()
    if source_table.lower() == table_name.lower():
        current: list[dict[str, Any]] = [dict(r) for r in base_rows]
    elif source_table in env and isinstance(env[source_table], list) and all(isinstance(x, dict) for x in env[source_table]):
        current = [dict(r) for r in env[source_table]]
    else:
        raise ValueError(f"Behavioral eval only supports single-table queries on '{table_name}' (got '{source_table}')")

    for stage in stages[1:]:
        head, _, rest = stage.partition(" ")
        op = head.strip().lower()
        body = rest.strip()
        if op == "where":
            current = [r for r in current if bool(eval_expr(body, r, env, now_dt))]
        elif op == "extend":
            assignments = _split_top_level(body, ",")
            for r in current:
                for assign in assignments:
                    assign = assign.strip()
                    if not assign or "=" not in assign:
                        continue
                    lhs, _, rhs = assign.partition("=")
                    r[lhs.strip()] = eval_expr(rhs.strip(), r, env, now_dt)
        elif op == "mv-expand":
            spec = body.strip()
            if "=" in spec:
                lhs, _, rhs = spec.partition("=")
                alias, expr = lhs.strip(), rhs.strip()
            else:
                alias, expr = spec, spec
            expanded: list[dict[str, Any]] = []
            for r in current:
                val = eval_expr(expr, r, env, now_dt)
                if isinstance(val, list):
                    for item in val:
                        nr = dict(r)
                        nr[alias] = item
                        expanded.append(nr)
                elif val is not None:
                    nr = dict(r)
                    nr[alias] = val
                    expanded.append(nr)
            current = expanded
        elif op == "join":
            jm = re.match(
                r"^(?:kind\s*=\s*([A-Za-z]+)\s+)?\((.+)\)\s+on\s+(.+)$",
                body,
                re.IGNORECASE | re.DOTALL,
            )
            if not jm:
                raise ValueError(f"Unsupported join syntax: {body}")
            kind = (jm.group(1) or "innerunique").lower()
            right_expr = jm.group(2).strip()
            on_specs = [c.strip() for c in _split_top_level(jm.group(3), ",") if c.strip()]
            on_pairs: list[tuple[str, str]] = []
            for spec in on_specs:
                eq_m = re.match(
                    r"^\$left\.([A-Za-z_][A-Za-z0-9_]*)\s*==\s*\$right\.([A-Za-z_][A-Za-z0-9_]*)$",
                    spec,
                    re.IGNORECASE,
                )
                if eq_m:
                    on_pairs.append((eq_m.group(1), eq_m.group(2)))
                else:
                    on_pairs.append((spec, spec))
            right_rows = _run_pipeline(right_expr, table_name, base_rows, env, now_dt)
            joined: list[dict[str, Any]] = []
            for lr in current:
                matched = False
                for rr in right_rows:
                    if all(lr.get(lc) == rr.get(rc) for lc, rc in on_pairs):
                        matched = True
                        merged = dict(lr)
                        for k, v in rr.items():
                            if k not in merged:
                                merged[k] = v
                        joined.append(merged)
                if not matched and kind == "leftouter":
                    joined.append(dict(lr))
            current = joined
        elif op == "summarize":
            by_parts = _split_keyword_top_level(body, "by")
            agg_part = by_parts[0]
            group_part = by_parts[1] if len(by_parts) > 1 else ""
            group_specs = [g.strip() for g in _split_top_level(group_part, ",") if g.strip()] if group_part else []
            agg_specs = [a.strip() for a in _split_top_level(agg_part, ",") if a.strip()]
            groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
            group_labels: dict[tuple[Any, ...], dict[str, Any]] = {}
            for r in current:
                gdict: dict[str, Any] = {}
                key_items: list[Any] = []
                for gs in group_specs:
                    if "=" in gs:
                        lhs, _, rhs = gs.partition("=")
                        gname = lhs.strip()
                        gval = eval_expr(rhs.strip(), r, env, now_dt)
                    else:
                        gname = gs
                        gval = eval_expr(gs, r, env, now_dt)
                    gdict[gname] = gval
                    key_items.append(gval if isinstance(gval, (str, int, float, bool, type(None))) else str(gval))
                key = tuple(key_items)
                groups.setdefault(key, []).append(r)
                group_labels[key] = gdict
            next_rows: list[dict[str, Any]] = []
            for key, grows in groups.items():
                out_row = dict(group_labels[key])
                for aspec in agg_specs:
                    if "=" in aspec:
                        lhs, _, rhs = aspec.partition("=")
                        aname, aexpr = lhs.strip(), rhs.strip()
                    else:
                        aname, aexpr = aspec, aspec
                    out_row[aname] = _eval_aggregate(aexpr, grows, env, now_dt)
                next_rows.append(out_row)
            current = next_rows
        elif op == "project":
            cols = [c.strip() for c in _split_top_level(body, ",") if c.strip()]
            projected: list[dict[str, Any]] = []
            for r in current:
                out_row: dict[str, Any] = {}
                for c in cols:
                    if "=" in c and not any(tok in c.split("=")[0] for tok in ("!", "<", ">")):
                        lhs, _, rhs = c.partition("=")
                        out_row[lhs.strip()] = eval_expr(rhs.strip(), r, env, now_dt)
                    else:
                        out_row[c] = _lookup_value(c, r, env, now_dt)
                projected.append(out_row)
            current = projected
        elif op == "distinct":
            cols = [c.strip() for c in _split_top_level(body, ",") if c.strip()]
            seen_keys: set[tuple[Any, ...]] = set()
            dedup: list[dict[str, Any]] = []
            for r in current:
                proj = {c: _lookup_value(c, r, env, now_dt) for c in cols} if cols and cols != ["*"] else dict(r)
                key = tuple(str(v) for v in proj.values())
                if key not in seen_keys:
                    seen_keys.add(key)
                    dedup.append(proj)
            current = dedup
        elif op == "take" or op == "limit":
            n_val = int(body.split()[0])
            current = current[:n_val]
        elif op in ("sort", "order"):
            sort_body = re.sub(r"^by\s+", "", body, flags=re.IGNORECASE).strip()
            parts = sort_body.split()
            col = parts[0].rstrip(",")
            reverse = len(parts) < 2 or parts[1].lower() != "asc"
            current = sorted(current, key=lambda r: (r.get(col) is None, r.get(col)), reverse=reverse)
        elif op == "top":
            tm = re.match(r"^(\d+)\s+by\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+(asc|desc))?", body, re.IGNORECASE)
            if tm:
                n_val = int(tm.group(1))
                col = tm.group(2)
                reverse = (tm.group(3) or "desc").lower() != "asc"
                current = sorted(current, key=lambda r: (r.get(col) is None, r.get(col)), reverse=reverse)[:n_val]
        elif op == "join":
            jm = re.match(
                r"^(?:kind\s*=\s*([A-Za-z_]+)\s+)?(?:\((.+)\)|([A-Za-z_][A-Za-z0-9_]*))\s+on\s+(.+)$",
                body,
                re.IGNORECASE | re.DOTALL,
            )
            if not jm:
                raise ValueError(f"Unsupported join syntax in behavioral evaluator: {body!r}")
            kind = (jm.group(1) or "innerunique").lower()
            rhs_sub, rhs_name, on_clause = jm.group(2), jm.group(3), jm.group(4).strip()
            if rhs_sub is not None:
                rhs_first = _split_top_level(rhs_sub.strip(), "|")[0].strip()
                rhs_base = env.get(rhs_first) if (rhs_first in env and isinstance(env[rhs_first], list)) else rows
                right_rows = _run_pipeline(rhs_sub.strip(), rhs_first, rhs_base, env, now_dt)
            else:
                right_rows = list(env.get(rhs_name, [])) if isinstance(env.get(rhs_name), list) else []
            key_pairs: list[tuple[str, str]] = []
            for kp in _split_top_level(on_clause, ","):
                kp = kp.strip()
                eq_m = re.match(r"^\$left\.([A-Za-z_][A-Za-z0-9_]*)\s*==\s*\$right\.([A-Za-z_][A-Za-z0-9_]*)$", kp, re.IGNORECASE)
                if eq_m:
                    key_pairs.append((eq_m.group(1), eq_m.group(2)))
                else:
                    key_pairs.append((kp, kp))
            right_index: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
            for rr in right_rows:
                rkey = tuple(rr.get(rk) for _, rk in key_pairs)
                right_index.setdefault(rkey, []).append(rr)
            joined: list[dict[str, Any]] = []
            for lr in current:
                lkey = tuple(lr.get(lk) for lk, _ in key_pairs)
                matches = right_index.get(lkey, [])
                if kind == "leftanti":
                    if not matches:
                        joined.append(dict(lr))
                elif kind == "leftsemi":
                    if matches:
                        joined.append(dict(lr))
                elif kind == "leftouter":
                    if not matches:
                        joined.append(dict(lr))
                    else:
                        for mr in matches:
                            merged = dict(lr)
                            for k, v in mr.items():
                                merged[k if k not in merged else f"{k}1"] = v
                            joined.append(merged)
                else:  # inner / innerunique
                    for mr in matches:
                        merged = dict(lr)
                        for k, v in mr.items():
                            merged[k if k not in merged else f"{k}1"] = v
                        joined.append(merged)
                        if kind == "innerunique":
                            break
            current = joined
        elif op == "union":
            u_body = re.sub(r"^(?:kind\s*=\s*\w+\s+|isfuzzy\s*=\s*\w+\s+|withsource\s*=\s*\w+\s+)*", "", body, flags=re.IGNORECASE).strip()
            combined = list(current)
            for part in _split_top_level(u_body, ","):
                p = part.strip()
                if p.startswith("(") and p.endswith(")"):
                    inner = p[1:-1].strip()
                    first = _split_top_level(inner, "|")[0].strip()
                    base = env.get(first) if (first in env and isinstance(env[first], list)) else rows
                    combined.extend(_run_pipeline(inner, first, base, env, now_dt))
                elif p in env and isinstance(env[p], list):
                    combined.extend(env[p])
            current = combined
        else:
            raise ValueError(f"Unsupported KQL operator in behavioral evaluator: '{op}'")
    return current


def eval_query(
    rule_query: str,
    table_name: str,
    schema: str,
    fixture_rows: list[str],
    watchlists: dict[str, list[dict[str, str]]] | None = None,
    extra_tables: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Execute a KQL rule query over fixture rows (and optional extra_tables for joins/unions)."""
    cleaned = _strip_comments(rule_query).strip()
    statements = [st.strip() for st in _split_top_level(cleaned, ";") if st.strip()]
    if not statements:
        raise ValueError("Empty KQL query")

    rows = parse_fixture_rows(schema, fixture_rows)
    wl_data = watchlists or {}

    parsed_extra: dict[str, list[dict[str, Any]]] = {}
    for et_name, et_spec in (extra_tables or {}).items():
        if isinstance(et_spec, dict) and "schema" in et_spec and "rows" in et_spec:
            parsed_extra[et_name] = parse_fixture_rows(str(et_spec["schema"]), list(et_spec["rows"]))
        elif isinstance(et_spec, list):
            parsed_extra[et_name] = list(et_spec)

    # Anchor now() / ago() deterministically to max fixture timestamp + 1 minute
    all_rows_for_ts = [*rows, *(r for tbl in parsed_extra.values() for r in tbl)]
    timestamps = [
        v for r in all_rows_for_ts for v in r.values() if isinstance(v, dt.datetime)
    ]
    now_dt = (max(timestamps) + dt.timedelta(minutes=1)) if timestamps else dt.datetime(2026, 1, 1, 10, 1, tzinfo=dt.timezone.utc)

    env: dict[str, Any] = dict(parsed_extra)
    main_stmt = statements[-1]
    for st in statements[:-1]:
        wm = WATCHLIST_LET_RE.match(st)
        if wm:
            var_name, wl_alias, proj = wm.group(1), wm.group(2), wm.group(3)
            wl_rows = wl_data.get(wl_alias, [])
            if proj:
                first_col = _split_top_level(proj, ",")[0].strip()
                to_lower = False
                if "=" in first_col:
                    _, _, rhs = first_col.partition("=")
                    rhs = rhs.strip()
                    low_m = re.match(r"^tolower\(\s*(.+)\s*\)$", rhs, re.IGNORECASE)
                    if low_m:
                        to_lower = True
                        rhs = low_m.group(1).strip()
                    src_m = re.match(r"^tostring\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)$", rhs, re.IGNORECASE)
                    src_col = src_m.group(1) if src_m else rhs
                else:
                    src_col = first_col
                vals = [str(r.get(src_col, "")) for r in wl_rows if r.get(src_col) is not None]
                env[var_name] = [v.lower() for v in vals] if to_lower else vals
            else:
                env[var_name] = wl_rows
            continue
        lm = re.match(r"^let\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", st, re.IGNORECASE | re.DOTALL)
        if lm:
            var_name, rhs = lm.group(1), lm.group(2).strip()
            if "|" in rhs:
                first_stage = _split_top_level(rhs, "|")[0].strip()
                if first_stage.lower() == table_name.lower():
                    env[var_name] = _run_pipeline(rhs, table_name, rows, env, now_dt)
                    continue
                if first_stage in env and isinstance(env[first_stage], list):
                    env[var_name] = _run_pipeline(rhs, first_stage, env[first_stage], env, now_dt)
                    continue
            env[var_name] = parse_kql_literal(rhs)

    return _run_pipeline(main_stmt, table_name, rows, env, now_dt)


def verify_fixture_behavior(
    rule: dict[str, Any],
    fixture: dict[str, Any],
    watchlists: dict[str, list[dict[str, str]]] | None = None,
) -> list[str]:
    """Verify positive_rows match (>=1 row with populated entities) and negative_rows do not match."""
    errors: list[str] = []
    rid = rule.get("id", fixture.get("rule_id", "unknown"))
    table = str(fixture["table"])
    schema = str(fixture["schema"])
    extra_pos = fixture.get("extra_tables_positive") or fixture.get("extra_tables")
    extra_neg = fixture.get("extra_tables_negative") or fixture.get("extra_tables")
    try:
        pos_hits = eval_query(rule["query"], table, schema, fixture["positive_rows"], watchlists, extra_tables=extra_pos)
    except Exception as exc:  # noqa: BLE001
        return [f"{rid} (behavioral positive): evaluation error: {exc}"]
    if not pos_hits:
        errors.append(f"{rid} (behavioral positive): query returned 0 rows on positive_rows")
    else:
        for mapping in rule.get("entity_mappings") or []:
            for field in mapping.get("field_mappings") or []:
                col = field.get("column_name")
                if col and not any(hit.get(col) not in (None, "") for hit in pos_hits):
                    errors.append(f"{rid} (behavioral positive): mapped entity column '{col}' is empty in output")

    try:
        neg_hits = eval_query(rule["query"], table, schema, fixture["negative_rows"], watchlists, extra_tables=extra_neg)
    except Exception as exc:  # noqa: BLE001
        return errors + [f"{rid} (behavioral negative): evaluation error: {exc}"]
    if neg_hits:
        errors.append(f"{rid} (behavioral negative): query falsely matched {len(neg_hits)} row(s) on negative_rows")
    return errors
