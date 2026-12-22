"""Is the host up? One light probe: does the name resolve, and does it answer HTTP(S).

Any HTTP answer counts as up (a 403 or a 502 is a server that is there); only no DNS or no
answer at all reads as down. It never raises and it changes nothing: a host that is down
is only marked so — what to do with its findings is a person's call."""
from __future__ import annotations

import logging
import socket
from datetime import datetime, timezone
from typing import Any

from modules.common import SSRFBlocked, fetch

logger = logging.getLogger(__name__)

PROBE_TIMEOUT = 8


def run(domain: str) -> dict[str, Any]:
    host = (domain or "").strip().lower()
    result: dict[str, Any] = {
        "status": "ok", "alive": False, "dns": False, "ips": [], "http_status": None, "scheme": None,
        "reason": "no_dns", "checked_at": datetime.now(timezone.utc).isoformat(),
        "risk": "low", "findings": [],
    }
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError):
        return result
    result["dns"] = True
    result["ips"] = sorted({i[4][0] for i in infos})[:6]
    result["reason"] = "no_response"
    for scheme in ("https", "http"):
        try:
            resp = fetch(f"{scheme}://{host}/", timeout=PROBE_TIMEOUT, max_bytes=20_000)
        except SSRFBlocked:
            result["reason"] = "non_public"     # it resolves to a private address: nothing to see from here
            return result
        except Exception:
            continue
        result.update(alive=True, http_status=resp.status_code, scheme=scheme, reason="ok")
        return result
    return result
