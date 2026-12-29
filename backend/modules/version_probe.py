"""
Version probe — nuclei's own technology templates, for the technologies a host
shows without a version.

The fingerprint often knows *what* runs on a host (Apache, PHP, a WordPress
plugin) but not *which version*: the page hides it. nuclei ships hundreds of
read-only detection templates (http/technologies/) whose extractors read the
version where each product gives it away: a header, a version endpoint, a
plugin's readme.txt (Stable tag). Only the templates of the technologies
already detected on the host are run, never the whole set.

Safety: a template is used only if every request is a GET or HEAD, it needs no
out-of-band server (interactsh) and it is informational. nuclei runs with -ni
(no interactsh) and -duc (no update check). Nothing here changes a finding by
itself: the versions fill in the technology inventory, which the CVE cross
reads.
"""
from __future__ import annotations

import json
import logging
import re
import threading
from pathlib import Path
from typing import Any

from modules import tools_runner
from modules.common import user_agent

logger = logging.getLogger(__name__)

TEMPLATES_ROOT = Path.home() / "nuclei-templates" / "http"
# Detection templates (products, WordPress plugins and themes) and panel templates (Grafana,
# Jenkins, GitLab… say their version on the login page)
TEMPLATE_DIRS = ("technologies", "exposed-panels")
INDEX_CACHE = Path.home() / ".cache" / "sauron" / "version_probe_index.json"
MAX_TEMPLATES = 30          # per host and run
MAX_REQUESTS = 5            # a template asking for more is not a version read
RUN_TIMEOUT = 90            # seconds, whole run
_SAFE_METHODS = {"GET", "HEAD"}
_VERSION_RE = re.compile(r"\d+(?:\.\d+)+[\w.\-+]*")
_NAME_NOISE = re.compile(r"\b(detect(ion)?|version|panel|login|page|server detect)\b", re.IGNORECASE)
_ID_SUFFIX = re.compile(r"(-version)?(-detect(ion)?)?(-version)?$")

_index: dict[str, list[dict]] | None = None
_index_lock = threading.Lock()


def key(name: str) -> str:
    """"Next.js", "nextjs" and "next-js" are the same technology to compare by name."""
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def _requests_safe(spec: dict) -> bool:
    """Every request of the template is a plain GET/HEAD with no out-of-band trick."""
    blocks = spec.get("http") or spec.get("requests")
    if not isinstance(blocks, list) or not blocks:
        return False     # network, javascript, headless, code: not this probe
    for block in blocks:
        if not isinstance(block, dict):
            return False
        if block.get("raw"):
            for raw in block["raw"]:
                first = str(raw).lstrip().split(" ", 1)[0].upper()
                if first not in _SAFE_METHODS:
                    return False
        elif str(block.get("method") or "GET").upper() not in _SAFE_METHODS:
            return False
        if block.get("body") or block.get("fuzzing") or block.get("attack") not in (None, "batteringram"):
            return False
        payloads = block.get("payloads") or {}
        # WordPress templates load the latest version from a helper file; anything else is a wordlist
        if any(not str(v).startswith("helpers/") for v in payloads.values()):
            return False
        if not any(isinstance(e, dict) and not e.get("internal") for e in block.get("extractors") or []):
            return False
    return True


def _keys_of(spec: dict) -> set[str]:
    """Names the template answers for, normalized like the detected technologies."""
    info = spec.get("info") or {}
    meta = info.get("metadata") or {}
    keys: set[str] = set()
    if meta.get("plugin_namespace"):
        keys.add(key(f"{meta['plugin_namespace']} (WP plugin)"))
        return keys
    if meta.get("theme_namespace"):
        keys.add(key(f"{meta['theme_namespace']} (WP theme)"))
        return keys
    if meta.get("product"):
        keys.add(key(str(meta["product"])))
    cpe = ((info.get("classification") or {}).get("cpe") or "").split(":")
    if len(cpe) > 4 and cpe[4] not in ("*", ""):
        keys.add(key(cpe[4]))
    keys.add(key(_ID_SUFFIX.sub("", str(spec.get("id") or ""))))
    name = _NAME_NOISE.sub(" ", str(info.get("name") or ""))
    keys.add(key(name))
    return {k for k in keys if len(k) >= 3}


def build_index(roots: list[Path] | None = None) -> dict[str, list[dict]]:
    """{technology key: [{id, path}]} of the safe version-reading templates under `roots`."""
    import yaml   # PyYAML ships with the backend; imported here so a missing one only skips the probe
    out: dict[str, list[dict]] = {}
    roots = roots if roots is not None else [TEMPLATES_ROOT / d for d in TEMPLATE_DIRS]
    paths = sorted(p for root in roots if root.is_dir() for p in root.rglob("*.yaml"))
    for path in paths:
        try:
            text = path.read_text(errors="ignore")
            if "interactsh" in text:
                continue
            spec = yaml.safe_load(text)
        except Exception:
            continue
        if not isinstance(spec, dict) or not spec.get("id"):
            continue
        info = spec.get("info") or {}
        if str(info.get("severity") or "info").lower() != "info":
            continue
        try:
            if int((info.get("metadata") or {}).get("max-request") or 1) > MAX_REQUESTS:
                continue
        except (TypeError, ValueError):
            pass
        if not _requests_safe(spec):
            continue
        entry = {"id": str(spec["id"]), "path": str(path)}
        for k in _keys_of(spec):
            out.setdefault(k, []).append(entry)
    return out


def _stamp() -> str:
    """Changes when the templates do: their release, or the folders' modification times."""
    config = Path.home() / ".config" / "nuclei" / ".templates-config.json"
    try:
        release = json.loads(config.read_text()).get("nuclei-templates-version") or ""
    except Exception:
        release = ""
    mtimes = [str(int((TEMPLATES_ROOT / d).stat().st_mtime)) for d in TEMPLATE_DIRS
              if (TEMPLATES_ROOT / d).is_dir()]
    return "|".join([release, *mtimes])


def index() -> dict[str, list[dict]]:
    """The template index, built once (some seconds) and kept on disk until the templates change."""
    global _index
    with _index_lock:
        if _index is not None:
            return _index
        stamp = _stamp()
        try:
            cached = json.loads(INDEX_CACHE.read_text())
            if cached.get("stamp") == stamp:
                _index = cached["index"]
        except Exception:
            pass
        if _index is None:
            _index = build_index()
            try:
                INDEX_CACHE.parent.mkdir(parents=True, exist_ok=True)
                INDEX_CACHE.write_text(json.dumps({"stamp": stamp, "index": _index}))
            except Exception as exc:
                logger.debug(f"[version_probe] index cache not written: {exc}")
            logger.info(f"[version_probe] {len({e['id'] for v in _index.values() for e in v})} templates indexed")
        return _index


def _lookup_keys(tech: str) -> list[str]:
    """The technology's own key plus the other spellings httpx/Wappalyzer give it (IIS is
    "Microsoft IIS", Apache is "Apache HTTP Server")."""
    from modules.tech_fingerprint import HTTPX_ALIASES
    keys = [key(tech)]
    keys += [key(alias) for alias, canonical in HTTPX_ALIASES.items() if canonical == tech]
    canonical = HTTPX_ALIASES.get(tech.lower())
    if canonical:
        keys.append(key(canonical))
    return list(dict.fromkeys(keys))


def pick(technologies: list[str], idx: dict[str, list[dict]] | None = None,
         limit: int = MAX_TEMPLATES) -> dict[str, dict]:
    """{template id: {path, techs}}: the templates that may give the version of these
    technologies, at most `limit` of them."""
    idx = index() if idx is None else idx
    chosen: dict[str, dict] = {}
    for tech in technologies:
        entries = [e for k in _lookup_keys(tech) for e in idx.get(k, [])]
        for entry in entries:
            if entry["id"] not in chosen:
                if len(chosen) >= limit:
                    continue
                chosen[entry["id"]] = {"path": entry["path"], "techs": []}
            if tech not in chosen[entry["id"]]["techs"]:
                chosen[entry["id"]]["techs"].append(tech)
    return chosen


def version_from(extracted: list[Any]) -> str | None:
    """First thing that looks like a version in what a template extracted."""
    for value in extracted or []:
        m = _VERSION_RE.search(str(value))
        if m:
            return m.group(0).rstrip(".-")
    return None


def parse_output(stdout: str, by_id: dict[str, list[str]]) -> dict[str, dict[str, str]]:
    """{technology: {version, template}} from nuclei's JSONL output."""
    out: dict[str, dict[str, str]] = {}
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        template = str(item.get("template-id") or "")
        version = version_from(item.get("extracted-results") or [])
        if not version:
            continue
        for tech in by_id.get(template, []):
            out.setdefault(tech, {"version": version, "template": template})
    return out


def run(base_url: str, technologies: list[str]) -> tuple[dict[str, dict[str, str]], str]:
    """({technology: {version, template}}, status) for the given technologies on `base_url`.
    status: ok / skipped / no_templates / error. Never raises."""
    if not technologies:
        return {}, "skipped"
    if not tools_runner.tool_enabled("nuclei") or not tools_runner.which_tool("nuclei"):
        return {}, "skipped"
    try:
        chosen = pick(technologies)
    except Exception as exc:
        logger.debug(f"[version_probe] index failed: {exc}")
        return {}, "error"
    if not chosen:
        return {}, "no_templates"
    args: list[str] = ["-u", base_url]
    for entry in chosen.values():
        args += ["-t", entry["path"]]
    args += ["-jsonl", "-silent", "-no-color", "-ni", "-duc", "-timeout", "5", "-retries", "0",
             "-rate-limit", "20", "-concurrency", "5", "-H", f"User-Agent: {user_agent()}"]
    stdout, stderr, rc = tools_runner.run_tool("nuclei", args, RUN_TIMEOUT)
    if rc not in (0, 124) and not stdout:
        logger.debug(f"[version_probe] nuclei rc={rc}: {(stderr or '')[:200]}")
        return {}, "error"
    return parse_output(stdout, {tid: e["techs"] for tid, e in chosen.items()}), "ok"
