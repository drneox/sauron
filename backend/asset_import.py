# Copyright 2026 Carlos Ganoza
# SPDX-License-Identifier: Apache-2.0
"""Parse and plan assets added by hand to a company: IPs, domains, subdomains, paths.

Pure functions, no database: `main` feeds them what the company already has and
applies what they plan. A value is read like this:

    93.184.216.34             public IPv4 address
    example.com               a domain; a subdomain when it sits under one the company has
    app.example.com/admin     a path on one of the company's hosts (scheme and query ignored)

For a CSV, a `tipo` column (dominio, subdominio, ip, ruta) is optional, the header
too, and `,` or `;` both work; with one column the kind is detected from the value.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import re
from dataclasses import dataclass
from typing import Callable

MAX_ROWS = 500
MAX_CHARS = 200_000
MAX_PATH = 900

_DOMAIN_WORDS = {"domain", "dominio", "subdomain", "subdominio"}
_IP_WORDS = {"ip", "ipv4"}
_PATH_WORDS = {"path", "ruta", "endpoint", "url"}
_KIND_WORDS = _DOMAIN_WORDS | _IP_WORDS | _PATH_WORDS
_KIND_HEADERS = {"tipo", "type", "kind"}
_VALUE_HEADERS = {"valor", "value", "activo", "asset", "host"}
_HEADER_WORDS = _KIND_HEADERS | _VALUE_HEADERS | _KIND_WORDS


@dataclass
class Row:
    line: int
    kind: str | None      # "domain" | "ip" | "path" (domain still covers subdomains here)
    value: str            # normalised; "host/path" for a path
    error: str | None = None
    host: str = ""        # paths only
    path: str = ""        # paths only


class TooManyRows(ValueError):
    pass


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _split_url(raw: str) -> tuple[str, str]:
    """(host, path) of `raw`, scheme, query and fragment dropped. path is '' or starts with '/'."""
    v = raw.strip()
    v = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", v)
    host, sep, rest = v.partition("/")
    path = re.split(r"[?#]", sep + rest, maxsplit=1)[0] if sep else ""
    return host.strip().lower(), path


def _split(text: str) -> list[tuple[int, list[str]]]:
    text = text.lstrip("\ufeff")
    sample = text.split("\n", 1)[0]
    delimiter = ";" if sample.count(";") > sample.count(",") else ","
    out = []
    for lineno, cells in enumerate(csv.reader(io.StringIO(text), delimiter=delimiter), start=1):
        cells = [c.strip() for c in cells]
        if not any(cells) or cells[0].startswith("#"):
            continue
        out.append((lineno, cells))
    return out


def parse_value(line: int, raw: str, declared: str | None, normalize_domain: Callable[[str], str],
                public_ipv4: Callable[[str], str | None]) -> Row:
    """One value, on its own: the kind is `declared` (domain|ip|path) or detected."""
    host, path = _split_url(raw)
    has_path = path not in ("", "/")
    detected = "path" if has_path else "ip" if _is_ip(host) else "domain"
    kind = declared or detected
    if declared == "domain" and detected != "domain":
        return Row(line, kind, raw, "kind_mismatch")
    if declared == "ip" and detected != "ip":
        return Row(line, kind, raw, "invalid_ip")
    if declared == "path" and detected != "path":
        return Row(line, kind, raw, "invalid_path")
    if kind == "ip":
        value = public_ipv4(host)
        return Row(line, kind, value) if value else Row(line, kind, raw, "invalid_ip")
    if kind == "path":
        if not host:
            return Row(line, kind, raw, "path_needs_host")
        try:
            host = normalize_domain(host)
        except ValueError:
            return Row(line, kind, raw, "invalid_domain")
        if len(path) > MAX_PATH:
            return Row(line, kind, raw, "invalid_path")
        return Row(line, kind, host + path, host=host, path=path)
    try:
        return Row(line, kind, normalize_domain(host))
    except ValueError:
        return Row(line, kind, raw, "invalid_domain")


def parse(text: str, normalize_domain: Callable[[str], str],
          public_ipv4: Callable[[str], str | None]) -> list[Row]:
    """The rows of the file, each either valid (`error` None) or carrying why not.
    `normalize_domain` raises ValueError on a bad name; `public_ipv4` returns None
    for anything that is not a public IPv4."""
    lines = _split(text)
    kind_col, value_col = None, 0
    if lines:
        first = [c.lower() for c in lines[0][1]]
        looks_like_data = any(_is_ip(c) or "." in c or "/" in c for c in first)
        if not looks_like_data and set(first) & _HEADER_WORDS:
            for i, c in enumerate(first):
                if c in _KIND_HEADERS:
                    kind_col = i
                elif c in _VALUE_HEADERS | _KIND_WORDS:
                    value_col = i
            lines = lines[1:]
        elif len(first) >= 2 and first[0] in _KIND_WORDS:
            kind_col, value_col = 0, 1
    if len(lines) > MAX_ROWS:
        raise TooManyRows(f"at most {MAX_ROWS} rows per file")

    rows: list[Row] = []
    seen: set[tuple[str, str]] = set()
    for lineno, cells in lines:
        raw = cells[value_col] if value_col < len(cells) else ""
        if not raw:
            rows.append(Row(lineno, None, "", "empty"))
            continue
        declared = None
        if kind_col is not None and kind_col < len(cells):
            word = cells[kind_col].lower()
            declared = ("domain" if word in _DOMAIN_WORDS else "ip" if word in _IP_WORDS
                        else "path" if word in _PATH_WORDS else None)
        row = parse_value(lineno, raw, declared, normalize_domain, public_ipv4)
        if row.error:
            rows.append(row)
            continue
        if (row.kind, row.value) in seen:
            rows.append(Row(lineno, row.kind, row.value, "duplicate_in_file"))
            continue
        seen.add((row.kind, row.value))
        rows.append(row)
    return rows


def owner_of(host: str, owners: set[str]) -> str | None:
    """The longest of `owners` that `host` is, or sits under."""
    best = None
    for d in owners:
        if (host == d or host.endswith("." + d)) and (best is None or len(d) > len(best)):
            best = d
    return best


# Where an IP lives when no domain owns it: a hidden holder domain per company
HOLDER_DOMAIN = "without.domain"


def plan(rows: list[Row], *, domains: set[str], known_ips: set[str],
         known_subdomains: set[str], known_paths: set[tuple[str, str]]) -> list[dict]:
    """What each row would do for a company that has `domains` (its apexes) and the
    given known assets. Each result: line, kind (domain|subdomain|ip|path), value,
    status (new|exists|error), error, parent (the company domain it hangs from; an IP
    hangs from HOLDER_DOMAIN: nothing resolves to it, it belongs to the company only)."""
    # An apex is a new domain that sits under no other domain of the company or of the file
    candidates = {r.value for r in rows if not r.error and r.kind == "domain"} - domains
    pool = domains | candidates
    new_apexes = {c for c in candidates if owner_of(c, pool - {c}) is None}
    owners = domains | new_apexes

    out = []
    for r in rows:
        base = {"line": r.line, "kind": r.kind, "value": r.value, "status": "error",
                "error": r.error, "parent": None}
        if r.error:
            out.append(base)
            continue
        if r.kind == "ip":
            if r.value in known_ips:
                out.append({**base, "status": "exists", "error": None})
            else:
                out.append({**base, "status": "new", "error": None, "parent": HOLDER_DOMAIN})
        elif r.kind == "path":
            owner = owner_of(r.host, owners)
            if owner is None:
                out.append({**base, "error": "host_not_in_company"})
            else:
                exists = (r.host, r.path) in known_paths
                out.append({**base, "status": "exists" if exists else "new", "error": None, "parent": owner})
        else:
            if r.value in owners:
                out.append({**base, "status": "exists" if r.value in domains else "new", "error": None})
            else:
                owner = owner_of(r.value, owners)
                if owner is None:       # unreachable for a candidate, kept for safety
                    out.append({**base, "status": "new", "error": None})
                else:
                    exists = r.value in known_subdomains
                    out.append({**base, "kind": "subdomain", "status": "exists" if exists else "new",
                                "error": None, "parent": owner})
    return out
