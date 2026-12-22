"""
browser_detect.py — technologies as a real browser sees them, via the `detector`
service (Wappalyzer's own engine and fingerprints, JavaScript included).

The static fingerprint (headers, HTML, httpx) cannot read what only exists after
the page runs, such as window.next.version. The detector runs the page in a
headless Chromium inside its own container; this module only asks it.

Rules: off unless the setting is on; never raises; always bounded in time; at most
BROWSER_SLOTS calls in flight; and when the detector does not answer it is left
alone for a while, so a missing container costs one failed connection, not a
timeout per host. A blocking call: the tech module runs in a worker thread inside
a queued scan, alongside the other modules of its tier.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any

import httpx

from modules import tools_runner

logger = logging.getLogger(__name__)

DETECTOR_URL = os.environ.get("DETECTOR_URL", "http://detector:8080").rstrip("/")
REQUEST_TIMEOUT = 75          # the detector gives up at ~50s; this is the ceiling over it
BROWSER_SLOTS = 2             # calls in flight from this process (the detector caps itself too)
COOLDOWN_SECONDS = 120        # no calls after an unreachable detector

_slots = threading.BoundedSemaphore(BROWSER_SLOTS)
_down_until = 0.0
_lock = threading.Lock()


def _mark_down() -> None:
    global _down_until
    with _lock:
        _down_until = time.monotonic() + COOLDOWN_SECONDS


def _is_down() -> bool:
    with _lock:
        return time.monotonic() < _down_until


def parse(technologies: list[dict] | None) -> dict[str, str | None]:
    """The detector's list -> {name: version|None}."""
    out: dict[str, str | None] = {}
    for item in technologies or []:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"].strip():
            continue
        version = item.get("version")
        out[item["name"].strip()] = version.strip() if isinstance(version, str) and version.strip() else None
    return out


def detect(url: str) -> tuple[dict[str, str | None], str]:
    """({name: version|None}, status). status: ok | skipped | unavailable | timeout | error.
    Never raises."""
    if not tools_runner.browser_detect_enabled():
        return {}, "skipped"
    if _is_down():
        return {}, "unavailable"
    if not _slots.acquire(timeout=REQUEST_TIMEOUT):
        return {}, "timeout"
    try:
        resp = httpx.post(f"{DETECTOR_URL}/detect", json={"url": url}, timeout=REQUEST_TIMEOUT)
        resp.raise_for_status()
        body: Any = resp.json()
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.UnsupportedProtocol):
        _mark_down()
        logger.warning("Browser detector unreachable; leaving it alone for %ss", COOLDOWN_SECONDS)
        return {}, "unavailable"
    except httpx.TimeoutException:
        return {}, "timeout"
    except Exception as e:           # a bad answer must never break the scan
        logger.warning("Browser detector failed: %s", type(e).__name__)
        return {}, "error"
    finally:
        _slots.release()
    if not isinstance(body, dict) or body.get("status") != "ok":
        status = body.get("status") if isinstance(body, dict) else None
        return {}, status if status in ("timeout", "error") else "error"
    return parse(body.get("technologies")), "ok"
