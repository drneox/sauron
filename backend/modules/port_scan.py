"""
Port Scanner Module
Primary engine: naabu binary (top-100 ports, fast parallel SYN/connect scan),
when installed and tools_naabu is on. Fallback: socket-based scanning of
COMMON_PORTS. Either way, open ports are enriched with banner grabbing and
unauthenticated-service probes by this module — the result contract is the
same regardless of engine.
"""
import asyncio
import re
import socket
import concurrent.futures
import logging
from typing import Any

from modules import tools_runner

logger = logging.getLogger(__name__)

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPC",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP/TLS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    2375: "Docker API",
    2376: "Docker API (TLS)",
    3000: "Dev server / Grafana",
    3306: "MySQL",
    3389: "RDP",
    4848: "GlassFish Admin",
    5432: "PostgreSQL",
    5601: "Kibana",
    5900: "VNC",
    6379: "Redis",
    7474: "Neo4j",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    8888: "Jupyter / HTTP-Alt",
    9000: "Portainer / PHP-FPM",
    9200: "Elasticsearch",
    9300: "Elasticsearch transport",
    11211: "Memcached",
    15672: "RabbitMQ Management",
    27017: "MongoDB",
    28017: "MongoDB HTTP",
}

RISKY_PORTS = {
    23, 135, 139, 445, 1433, 2375, 3306, 3389,
    4848, 5432, 5900, 6379, 7474, 8888, 9200,
    9300, 11211, 15672, 27017, 28017, 25, 111,
}

# Every port that produces a finding: the risky set plus SSH, which is reported
# on its own (see run()) but kept out of RISKY_PORTS so a single SSH does not trip
# the "2+ risky ports => high" rule. The UI colors ports from this set.
FLAGGED_PORTS = RISKY_PORTS | {22}

# Inherent severity of exposing each flagged port, for coloring inventories.
# (The module's own risk still depends on the whole scan: two or more risky
# ports raise it to high, and an unauthenticated service makes it critical.)
CRITICAL_PORTS = {23, 2375}    # Telnet, Docker API
MEDIUM_PORTS = {22}            # SSH: remote administration reachable from the internet


def port_severity(port: int) -> str | None:
    """critical / high / medium for a flagged port, None for anything else."""
    if port in CRITICAL_PORTS:
        return "critical"
    if port in MEDIUM_PORTS:
        return "medium"
    return "high" if port in RISKY_PORTS else None


# Probes to detect unauthenticated access on specific ports
# (port, probe_bytes_or_None, unauth_marker_in_response)
_UNAUTH_PROBES: dict[int, tuple[bytes | None, str]] = {
    6379:  (b"PING\r\n",            "+PONG"),           # Redis: responds to PING
    27017: (None,                    "ismaster"),        # MongoDB: banner contains ismaster
    9200:  (None,                    '"cluster_name"'),  # Elasticsearch: JSON banner
    11211: (b"stats\r\n",           "STAT"),            # Memcached: stats command
    2375:  (b"GET /info HTTP/1.0\r\nHost: localhost\r\n\r\n", '"Containers"'),  # Docker API
    9000:  (b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n",     "Portainer"),    # Portainer
    5601:  (b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n",     "kibana"),       # Kibana
    8888:  (b"GET /api HTTP/1.0\r\nHost: localhost\r\n\r\n",  "kernels"),      # Jupyter
    15672: (b"GET /api/overview HTTP/1.0\r\nHost: localhost\r\n\r\n", "rabbitmq"), # RabbitMQ
}



def _scan_port(host: str, port: int, timeout: float = 1.5) -> dict | None:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        if result == 0:
            service = COMMON_PORTS.get(port, "Unknown")
            banner  = _grab_banner(host, port)
            unauth  = _check_unauth(host, port, banner or "")
            return {
                "port":              port,
                "service":           service,
                "state":             "open",
                "banner":            banner,
                "risky":             port in RISKY_PORTS,
                "unauthenticated":   unauth,
            }
    except Exception:
        pass
    return None


def _grab_banner(host: str, port: int, timeout: float = 1.0) -> str | None:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        if port in (80, 8080, 8888, 9000, 5601, 15672):
            sock.sendall(b"GET / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
        banner = sock.recv(512).decode("utf-8", errors="ignore").strip()
        sock.close()
        return banner[:300] if banner else None
    except Exception:
        return None


def _check_unauth(host: str, port: int, existing_banner: str) -> bool:
    """Send a targeted probe and check if the service responds without auth."""
    if port not in _UNAUTH_PROBES:
        return False
    probe, marker = _UNAUTH_PROBES[port]
    # If banner already contains the marker (e.g. Redis +PONG) we're done
    if marker.lower() in existing_banner.lower():
        return True
    if probe is None:
        return False
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2.0)
        sock.connect((host, port))
        sock.sendall(probe)
        resp = sock.recv(512).decode("utf-8", errors="ignore")
        sock.close()
        return marker.lower() in resp.lower()
    except Exception:
        return False


def _enrich_port(host: str, port: int) -> dict:
    """Build the standard open-port entry for a port already proven open
    (e.g. by naabu): banner grab + unauthenticated-access probe."""
    banner = _grab_banner(host, port)
    return {
        "port":            port,
        "service":         COMMON_PORTS.get(port, "Unknown"),
        "state":           "open",
        "banner":          banner,
        "risky":           port in RISKY_PORTS,
        "unauthenticated": _check_unauth(host, port, banner or ""),
    }


# What a service says about itself when a client connects: (product, regex on the banner whose
# group 1, when present, is the version). Only what the banner states; no OS or version is
# guessed from the port number.
BANNER_PRODUCTS: list[tuple[str, re.Pattern]] = [
    ("OpenSSH", re.compile(r"^SSH-[\d.]+-OpenSSH_([\w.]+)", re.IGNORECASE)),
    ("Dropbear SSH", re.compile(r"^SSH-[\d.]+-dropbear_([\w.]+)", re.IGNORECASE)),
    ("vsftpd", re.compile(r"^220[ -].*?\bvsFTPd ([\d.]+)", re.IGNORECASE)),
    ("ProFTPD", re.compile(r"^220[ -].*?\bProFTPD ([\d.]+\w*)", re.IGNORECASE)),
    ("Pure-FTPd", re.compile(r"^220[ -].*?\bPure-FTPd\b()", re.IGNORECASE)),
    ("FileZilla Server", re.compile(r"^220[ -].*?\bFileZilla Server(?: version)? ([\d.]+)", re.IGNORECASE)),
    ("Exim", re.compile(r"^220[ -].*?\bExim ([\d.]+)", re.IGNORECASE)),
    ("Postfix", re.compile(r"^220[ -].*?\bESMTP Postfix\b()", re.IGNORECASE)),
    ("Sendmail", re.compile(r"^220[ -].*?\bSendmail ([\d.]+)", re.IGNORECASE)),
    ("Dovecot", re.compile(r"^(?:\* OK|\+OK) .*?\bDovecot\b()", re.IGNORECASE)),
    ("SmarterMail", re.compile(r"^(?:\* OK|\+OK|220[ -]).*?\bSmarterMail\b()", re.IGNORECASE)),
    # A MySQL / MariaDB that refuses this client still names itself (no version then)
    ("MariaDB", re.compile(r"is not allowed to connect to this MariaDB server()", re.IGNORECASE)),
    ("MySQL", re.compile(r"is not allowed to connect to this MySQL server()", re.IGNORECASE)),
]
# MySQL / MariaDB greet with a handshake packet: protocol 10 (0x0a), then the server version
# (MariaDB before 11 prefixes "5.5.5-" to its own version: "5.5.5-10.5.12-MariaDB-0ubuntu0.21.04.1")
_MYSQL_HANDSHAKE = re.compile(r"\n(?:5\.5\.5-)?(\d+\.\d+\.\d+)([^\x00\s]{0,80})\x00")
_HTTP_SERVER = re.compile(r"^server:\s*(.+)$", re.IGNORECASE | re.MULTILINE)


def banner_services(open_ports: list[dict]) -> list[dict]:
    """[{port, product, version|None, source}] the open ports' banners name. The HTTP ones are
    read from the Server header of the alternate web ports (80/443 are the tech module's)."""
    from modules.tech_fingerprint import server_technology   # avoids a cycle at import time
    out: list[dict] = []
    for p in open_ports:
        banner = p.get("banner") or ""
        if not banner:
            continue
        found: tuple[str, str | None] | None = None
        mysql = _MYSQL_HANDSHAKE.search(banner[:120])
        if mysql:
            found = ("MariaDB" if "mariadb" in mysql.group(2).lower() else "MySQL", mysql.group(1))
        elif banner.upper().startswith("HTTP/"):
            server = _HTTP_SERVER.search(banner)
            if server and p["port"] not in (80, 443):
                found = server_technology(server.group(1).strip())
        else:
            first = banner.splitlines()[0].strip()
            for product, regex in BANNER_PRODUCTS:
                m = regex.search(first)
                if m:
                    found = (product, (m.group(1) or None) if m.groups() else None)
                    break
        if found and found[0]:
            out.append({"port": p["port"], "product": found[0], "version": found[1],
                        "source": f"banner:{p['port']}"})
    return out


def _naabu_open_ports(host: str) -> list[int] | None:
    """Open ports via the naabu binary, or None to fall back to sockets."""
    try:
        result = asyncio.run(tools_runner.naabu_scan(host))
    except Exception as e:
        logger.debug(f"[ports] naabu failed for {host}: {e} — falling back to sockets")
        return None
    if result.get("status") != "ok":
        logger.debug(f"[ports] naabu unavailable for {host}: "
                     f"{result.get('reason') or result.get('error')} — falling back to sockets")
        return None
    return result.get("ports") or []


# A CDN/WAF edge (Imperva, Cloudflare...) or a tarpit completes the TCP
# handshake on almost any port and then never speaks: the "open" ports belong to
# the proxy, not to a service of the client. A host genuinely exposing this
# many of the common ports would also greet on at least some of them.
WALL_MIN_OPEN = 12
WALL_SILENT_RATIO = 0.8
_WEB_PORTS = (80, 443)


def drop_edge_wall(open_ports: list[dict]) -> tuple[list[dict], list[dict]]:
    """(kept, dropped). When nearly every open port is silent, only the web
    ports and the ports that actually answered with a banner are real."""
    if len(open_ports) < WALL_MIN_OPEN:
        return open_ports, []
    silent = [p for p in open_ports if not p.get("banner")]
    if len(silent) / len(open_ports) < WALL_SILENT_RATIO:
        return open_ports, []
    kept = [p for p in open_ports if p.get("banner") or p["port"] in _WEB_PORTS]
    dropped = [p for p in open_ports if p not in kept]
    return kept, dropped


_HTTP_5XX = re.compile(r"^HTTP/\d(?:\.\d)?\s+5\d\d\b")


def drop_proxy_echo(open_ports: list[dict]) -> tuple[list[dict], list[dict]]:
    """(kept, dropped). A front proxy (Imperva, CloudFront...) listens on 80,
    443 and a few alternates and answers them all with the same error page —
    e.g. 503 on 8080 and 8888. Such a port is the proxy again, not a Jupyter
    or an app server, so a non-standard port repeating port 80's 5xx status
    line is dropped instead of being named after its number."""
    front = next((p for p in open_ports if p["port"] == 80 and p.get("banner")), None)
    if front is None:
        return open_ports, []
    first = (front["banner"].splitlines() or [""])[0].strip()
    if not _HTTP_5XX.match(first):
        return open_ports, []
    echo = [p for p in open_ports
            if p["port"] not in _WEB_PORTS and (p.get("banner") or "").strip().splitlines()[:1] == [first]]
    kept = [p for p in open_ports if p not in echo]
    return kept, echo


def run(domain: str) -> dict[str, Any]:
    try:
        ip = socket.gethostbyname(domain)
    except socket.gaierror as e:
        return {
            "status": "error", "error": str(e),
            "open_ports": [], "ip": None, "total_open": 0,
            "risky_ports": 0, "unauthenticated_services": [],
            "risk": "low", "findings": [],
        }

    open_ports: list[dict] = []
    engine = "socket"
    naabu_ports = _naabu_open_ports(ip)
    if naabu_ports is not None:
        engine = "naabu"
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            open_ports = list(executor.map(lambda p: _enrich_port(ip, p), naabu_ports))
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=60) as executor:
            futures = {
                executor.submit(_scan_port, ip, port): port
                for port in COMMON_PORTS.keys()
            }
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    open_ports.append(result)

    open_ports.sort(key=lambda x: x["port"])
    open_ports, wall_dropped = drop_edge_wall(open_ports)
    open_ports, echo_dropped = drop_proxy_echo(open_ports)
    wall_dropped = wall_dropped + echo_dropped
    if wall_dropped:
        logger.info(f"[ports] {domain} ({ip}): {len(wall_dropped)} silent ports ignored "
                    "(CDN/WAF edge or tarpit accepting any connection)")
    risky   = [p for p in open_ports if p["risky"]]
    unauth  = [p for p in open_ports if p.get("unauthenticated")]

    risk = "low"
    findings: list[str] = []

    # Critical: unauthenticated dangerous services
    for p in unauth:
        svc = p["service"]
        findings.append(
            f"[CRITICAL] {svc} (port {p['port']}) is open and accessible WITHOUT authentication"
        )
        risk = "critical"

    # High: risky ports without unauth flag
    for p in risky:
        if p not in unauth:
            findings.append(
                f"Port {p['port']} ({p['service']}) is externally reachable — potentially dangerous"
            )
            if risk not in ("critical",):
                risk = "high" if len(risky) >= 2 else "medium"

    # Specific alerts
    for p in open_ports:
        port_num = p["port"]
        if port_num == 23:
            findings.append("Telnet (23) open — unencrypted, critical risk")
            risk = "critical"
        elif port_num == 2375:
            findings.append("Docker API (2375) open — allows full container control if unauthenticated")
            risk = "critical"
        elif port_num == 3389:
            findings.append("RDP (3389) exposed to internet — primary ransomware entry point")
        elif port_num == 22:
            # Remote administration reachable from the internet: a standard ASM
            # hardening finding (brute-force / credential-stuffing surface).
            # Kept out of RISKY_PORTS so it doesn't trip the "2+ risky ports => high" rule.
            banner = (p.get("banner") or "").strip()[:60]
            detail = f" — {banner}" if banner else ""
            m = re.search(r"OpenSSH_(\d+)\.(\d+)", banner)
            if m and (int(m.group(1)), int(m.group(2))) < (7, 4):
                detail += " (outdated OpenSSH)"
            findings.append(
                f"SSH (22) exposed to the internet{detail} — restrict by IP/VPN and enforce key-only auth"
            )
            if risk == "low":
                risk = "medium"
        elif port_num == 8888 and p.get("unauthenticated"):
            findings.append("Jupyter Notebook (8888) open without authentication — allows arbitrary code execution")
            risk = "critical"

    unauth_services = [
        {"port": p["port"], "service": p["service"], "banner": p.get("banner", "")[:100]}
        for p in unauth
    ]

    return {
        "status":                  "ok",
        "engine":                  engine,
        "ip":                      ip,
        "open_ports":              open_ports,
        "total_open":              len(open_ports),
        "risky_ports":             len(risky),
        "unauthenticated_services": unauth_services,
        # Ports that accepted the connection but never spoke — an edge proxy,
        # not the client's services. Not counted, not reported as findings.
        "edge_wall_ports":         [p["port"] for p in wall_dropped],
        # Products and versions the services' own banners state (OpenSSH_8.9p1, Exim 4.94…)
        "services":                banner_services(open_ports),
        "risk":                    risk,
        "findings":                findings,
    }

