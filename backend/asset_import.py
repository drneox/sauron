# Copyright 2026 Carlos Ganoza
# SPDX-License-Identifier: Apache-2.0
"""Parse a CSV of assets to add to a company: domains and public IPv4 addresses.

Pure functions, no database: `main` decides what already exists and what gets
created. Accepted shapes (header optional, `,` or `;` as separator):

    tipo,valor            domain,example.com / ip,203.0.113.10
    valor                 one column, the kind is detected from the value
"""
from __future__ import annotations

import csv
import io
import ipaddress
from dataclasses import dataclass
from typing import Callable

MAX_ROWS = 500
MAX_CHARS = 200_000

_DOMAIN_WORDS = {"domain", "dominio"}
_IP_WORDS = {"ip", "ipv4"}
_KIND_HEADERS = {"tipo", "type", "kind"}
_VALUE_HEADERS = {"valor", "value", "activo", "asset", "host"}
_HEADER_WORDS = _KIND_HEADERS | _VALUE_HEADERS | _DOMAIN_WORDS | _IP_WORDS


@dataclass
class Row:
    line: int
    kind: str | None      # "domain" | "ip"
    value: str
    error: str | None = None   # invalid_ip | invalid_domain | kind_mismatch | duplicate_in_file | empty


class TooManyRows(ValueError):
    pass


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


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


def parse(text: str, normalize_domain: Callable[[str], str],
          public_ipv4: Callable[[str], str | None]) -> list[Row]:
    """The rows of the file, each either valid (`error` None) or carrying why not.
    `normalize_domain` raises ValueError on a bad name; `public_ipv4` returns None
    for anything that is not a public IPv4."""
    lines = _split(text)
    kind_col, value_col = None, 0
    if lines:
        first = [c.lower() for c in lines[0][1]]
        looks_like_data = any(_is_ip(c) or "." in c for c in first)
        if not looks_like_data and set(first) & _HEADER_WORDS:
            for i, c in enumerate(first):
                if c in _KIND_HEADERS:
                    kind_col = i
                elif c in _VALUE_HEADERS | _DOMAIN_WORDS | _IP_WORDS:
                    value_col = i
            lines = lines[1:]
        elif len(first) >= 2 and first[0] in (_DOMAIN_WORDS | _IP_WORDS):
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
            declared = "domain" if word in _DOMAIN_WORDS else "ip" if word in _IP_WORDS else None
        detected = "ip" if _is_ip(raw.strip()) else "domain"
        kind = declared or detected
        if declared == "domain" and detected == "ip":
            rows.append(Row(lineno, kind, raw, "kind_mismatch"))
            continue
        if kind == "ip":
            value = public_ipv4(raw)
            if value is None:
                rows.append(Row(lineno, kind, raw, "invalid_ip"))
                continue
        else:
            try:
                value = normalize_domain(raw)
            except ValueError:
                rows.append(Row(lineno, kind, raw, "invalid_domain"))
                continue
        if (kind, value) in seen:
            rows.append(Row(lineno, kind, value, "duplicate_in_file"))
            continue
        seen.add((kind, value))
        rows.append(Row(lineno, kind, value))
    return rows
