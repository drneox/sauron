"""
Dependency manifests a site serves by mistake (composer.lock, package-lock.json…).

The exposed-files module already reports them as an exposure; their content
also names the exact version of every dependency the application ships, which
the technology inventory can use for the CVE cross. Only exact versions are
taken: a range ("^1.2.0") says what the developer accepts, not what runs.

Each package becomes a technology named "<package> (npm)" or
"<package> (composer)", the way WordPress plugins are "<slug> (WP plugin)".
"""
from __future__ import annotations

import json
import re

MAX_PACKAGES = 150
MANIFEST_PATHS = ("/composer.lock", "/composer.json", "/package-lock.json", "/package.json", "/yarn.lock")
_EXACT = re.compile(r"^v?(\d+(?:\.\d+)+(?:[-+][\w.\-]+)?)$")
_PKG_TECH = re.compile(r"^(?P<package>\S+) \((?P<ecosystem>npm|composer)\)$")


def tech_name(package: str, ecosystem: str) -> str:
    return f"{package} ({ecosystem})"


def parse_tech(name: str) -> tuple[str, str] | None:
    """(package, ecosystem) of a manifest technology name, None for any other name."""
    m = _PKG_TECH.match(name or "")
    return (m.group("package"), m.group("ecosystem")) if m else None


def _exact(version: object) -> str | None:
    m = _EXACT.match(str(version or "").strip())
    return m.group(1) if m else None


def _add(out: dict[str, str], package: object, version: object) -> None:
    name = str(package or "").strip().lower()
    exact = _exact(version)
    if name and exact and name not in out and len(out) < MAX_PACKAGES and " " not in name:
        out[name] = exact


def _composer_lock(data: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in data.get("packages") or []:           # what runs in production first
        if isinstance(item, dict):
            _add(out, item.get("name"), item.get("version"))
    for item in data.get("packages-dev") or []:
        if isinstance(item, dict):
            _add(out, item.get("name"), item.get("version"))
    return out


def _requirements(data: dict, *sections: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for section in sections:
        for name, version in (data.get(section) or {}).items():
            if name not in ("php",) and not str(name).startswith("ext-"):
                _add(out, name, version)
    return out


def _package_lock(data: dict) -> dict[str, str]:
    """Direct dependencies with the version the lock resolved for them."""
    out: dict[str, str] = {}
    packages = data.get("packages")
    if isinstance(packages, dict):                     # lockfile v2 / v3
        root = packages.get("") or {}
        direct = [*(root.get("dependencies") or {}), *(root.get("devDependencies") or {})]
        for name in direct:
            _add(out, name, (packages.get(f"node_modules/{name}") or {}).get("version"))
        return out
    for name, item in (data.get("dependencies") or {}).items():   # lockfile v1
        if isinstance(item, dict) and not item.get("dev"):
            _add(out, name, item.get("version"))
    return out


_YARN_ENTRY = re.compile(r'^"?((?:@[\w.\-]+/)?[\w.\-]+)@[^\n]*:\n\s+version:?\s+"?([^"\n]+)"?', re.MULTILINE)


def _yarn_lock(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, version in _YARN_ENTRY.findall(text):
        _add(out, name, version)
    return out


def parse(path: str, text: str) -> list[dict]:
    """[{package, version, ecosystem}] with an exact version, from the manifest served at `path`."""
    path = (path or "").lower()
    ecosystem = "composer" if path.startswith("/composer") else "npm"
    try:
        if path == "/yarn.lock":
            found = _yarn_lock(text or "")
        else:
            data = json.loads(text or "")
            if not isinstance(data, dict):
                return []
            if path == "/composer.lock":
                found = _composer_lock(data)
            elif path == "/composer.json":
                found = _requirements(data, "require", "require-dev")
            elif path == "/package-lock.json":
                found = _package_lock(data)
            elif path == "/package.json":
                found = _requirements(data, "dependencies", "devDependencies")
            else:
                return []
    except (ValueError, TypeError, AttributeError):
        return []
    return [{"package": name, "version": version, "ecosystem": ecosystem}
            for name, version in found.items()]
