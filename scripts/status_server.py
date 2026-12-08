#!/usr/bin/env python3
"""
status_server.py - Authenticated web dashboard and configuration interface.

Starts an HTTP server on STATUS_PORT (default 8080) with:
  - Session-based authentication (bcrypt htpasswd credentials, HMAC-signed cookies)
  - First-time setup wizard shown automatically when no admin users exist
  - Admin user management page (add, change password, delete)
  - Certificate status dashboard (auto-refreshes every 30 s)
  - JSON status API at /api/status (requires auth)

CLI management:
  docker exec -it cppm-acme-cert-manager cppm-users --help
  docker exec -it cppm-acme-cert-manager cppm-servers --help

Started as a background process by entrypoint.sh before exec supercronic.
"""

import datetime
import json
import logging
import os
import re
import socket
import subprocess
import sys
import threading
import time
import traceback
import zoneinfo
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse, quote as _url_quote

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

sys.path.insert(0, "/opt/cppm")
from acme_provider import cert_file_stem
from auth_utils import (
    HAS_BCRYPT, SESSION_LIFETIME, HTPASSWD_FILE,
    load_session_secret, make_session_token, verify_session_token,
    load_users, verify_password, save_user, delete_user, needs_setup,
)
from config_utils import (
    load_servers, get_server, add_server, update_server, delete_server,
    server_cert_dir, get_server_env_dict, certificate_members, list_certificate_profiles,
    list_profile_members, update_certificate_profile, delete_certificate_profile,
    rename_certificate_profile, create_profile, remove_profile, get_profile,
    list_dns_credentials, get_dns_credential, add_dns_credential,
    update_dns_credential, delete_dns_credential, rename_dns_credential,
    dns_credential_owner_ids,
    get_server_notifications, update_server_notifications,
    get_traefik_config, save_traefik_config, get_traefik_log,
    certificate_targets, le_dns_configured, le_dns_problems, SERVERS_FILE,
    acme_dns_resolvers, resolve_target_fields as _resolve_target_fields,
    TARGET_TYPES, linux_key_type, cert_slot_keys,
    server_display_name, server_host, server_services, parse_services,
)

# ── Version ───────────────────────────────────────────────────────────────────
def _read_version() -> str:
    for p in (
        Path("/opt/cppm/VERSION"),
        Path(__file__).parent / "VERSION",
        Path(__file__).parent.parent / "VERSION",
    ):
        try:
            return p.read_text(encoding="utf-8").strip()
        except OSError:
            pass
    return "unknown"

def _read_build() -> str:
    for p in (Path("/opt/cppm/BUILD"), Path(__file__).parent / "BUILD"):
        try:
            return p.read_text(encoding="utf-8").strip()
        except OSError:
            pass
    return "dev"

_APP_VERSION = _read_version()
_APP_BUILD   = _read_build()

# ── Configuration from environment ───────────────────────────────────────────
STATUS_PORT = int(os.environ.get("STATUS_PORT", "8080"))
TZ_NAME     = os.environ.get("TZ", "UTC")
COOKIE_NAME = "cppm_session"
# When False (default) the dashboard and /api/status are publicly readable.
# Set to true to require authentication even for the read-only status page.
REQUIRE_AUTH_FOR_STATUS = os.environ.get("REQUIRE_AUTH_FOR_STATUS", "false").lower() == "true"
# Subscriber nodes can lag publisher config replication and return 403 briefly.
STATUS_SYNC_ATTEMPTS = 7
STATUS_SYNC_RETRY_DELAY_SECONDS = 2
# Check nodes queries every node in parallel and stops waiting after this long.
CLUSTER_CHECK_DEADLINE_SECONDS = 20
_STILL_SYNCING_MESSAGE = (
    "Still syncing or slow to respond — no answer within "
    f"{CLUSTER_CHECK_DEADLINE_SECONDS} seconds. Check again in a minute."
)

# Bearer tokens for status/cluster checks are cached here, keyed by
# (host-or-node-address, client_id), and reused across the dashboard
# auto-refresh, the manual "Check nodes" button, and every node in a cluster
# check. These tokens exist only to make a read-only status call — unlike
# _check_cppm's connectivity test, nothing here depends on actually minting a
# fresh one — so re-authenticating every poll just inflates ClearPass's
# token table for no benefit. A 401 invalidates the cache entry immediately
# so an actually-revoked token is replaced right away rather than waited out.
# Each token's own /api/oauth "expires_in" caps how long it's kept (minus a
# safety margin, so it's dropped slightly before ClearPass would reject it
# anyway); CPPM_ACCESS_TOKEN_CACHE_MAX_SECONDS is a ceiling under that, not a
# guess at the lifetime.
_token_lock:  threading.Lock = threading.Lock()
_token_cache: dict           = {}   # {(host, client_id): (token, expiry_monotonic)}
TOKEN_CACHE_SECONDS = int(os.environ.get("CPPM_ACCESS_TOKEN_CACHE_MAX_SECONDS", "300"))
_TOKEN_EXPIRY_SAFETY_MARGIN_SECONDS = 30


def _get_cached_token(host: str, node_name: str, client_id: str, client_secret: str,
                      verify: bool, timeout: int = 10):
    """Return a cached bearer token for (host, client_id), minting one if needed.

    Returns None if ClearPass rejected the credentials (non-200 from
    /api/oauth). Connection/timeout errors are not caught here and propagate
    to the caller, so they aren't mistaken for an auth rejection.
    """
    key = (host, client_id)
    now = time.monotonic()
    with _token_lock:
        cached = _token_cache.get(key)
        if cached and cached[1] > now:
            return cached[0]
    import requests
    resp = requests.post(
        f"https://{host}/api/oauth",
        data={"grant_type": "client_credentials",
              "client_id": client_id, "client_secret": client_secret},
        timeout=timeout, verify=verify,
        headers={"Host": node_name} if node_name else {},
    )
    if resp.status_code != 200:
        return None
    body = resp.json()
    token = body.get("access_token", "")
    expires_in = body.get("expires_in")
    if isinstance(expires_in, (int, float)) and expires_in > 0:
        ttl = min(TOKEN_CACHE_SECONDS,
                  max(1, expires_in - _TOKEN_EXPIRY_SAFETY_MARGIN_SECONDS))
    else:
        ttl = TOKEN_CACHE_SECONDS
    with _token_lock:
        _token_cache[key] = (token, now + ttl)
    return token


def _invalidate_cached_token(host: str, client_id: str) -> None:
    with _token_lock:
        _token_cache.pop((host, client_id), None)


# Cloudflare has two separate token-verify endpoints — one for user (personal)
# tokens, one for account-owned tokens — and a token only ever matches one of
# them. Once a DNS health check has worked out which, keyed by the token
# itself, later checks go straight to that endpoint instead of re-trying (and
# re-failing) the wrong one on every _HEALTH_TTL refresh.
_cf_token_scope_lock: threading.Lock = threading.Lock()
_cf_token_scope: dict               = {}   # {token: "profile" | "account"}

_SESSION_SECRET: bytes = b""

# ── Module logger ─────────────────────────────────────────────────────────────
# Writes to stdout, which entrypoint.sh redirects to logs/status_server.log
# and which also appears in `docker compose logs`.
logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [status_server] %(levelname)s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    stream=sys.stdout,
    force=True,
)
_log = logging.getLogger("status_server")


def _init_session_secret() -> None:
    global _SESSION_SECRET
    _SESSION_SECRET = load_session_secret()


def _tz() -> datetime.tzinfo:
    try:
        return zoneinfo.ZoneInfo(TZ_NAME)
    except Exception:
        return datetime.timezone.utc


# ── Certificate parsing ───────────────────────────────────────────────────────

def parse_cert(path: Path) -> dict:
    if not path.exists():
        return {"exists": False}
    pem_bytes = path.read_bytes()
    result = {"exists": True, "pem": pem_bytes.decode("utf-8", errors="replace")}
    if not HAS_CRYPTOGRAPHY:
        return result
    try:
        cert = x509.load_pem_x509_certificate(pem_bytes)
        try:
            not_before = cert.not_valid_before_utc
            not_after  = cert.not_valid_after_utc
        except AttributeError:
            not_before = cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
            not_after  = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
        now      = datetime.datetime.now(datetime.timezone.utc)
        days_left = (not_after - now).days
        try:
            cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        except Exception:
            cn = cert.subject.rfc4514_string()
        sans = []
        try:
            san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = [n.value for n in san_ext.value]
        except Exception:
            pass
        try:
            issuer_cn = cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        except Exception:
            issuer_cn = cert.issuer.rfc4514_string()
        try:
            issuer_org = cert.issuer.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)[0].value
        except Exception:
            issuer_org = ""
        pub = cert.public_key()
        if isinstance(pub, ec.EllipticCurvePublicKey):
            key_type, key_size, key_curve = "ECDSA", pub.key_size, pub.curve.name
        elif isinstance(pub, rsa.RSAPublicKey):
            key_type, key_size, key_curve = "RSA", pub.key_size, None
        else:
            key_type, key_size, key_curve = type(pub).__name__, getattr(pub, "key_size", 0), None
        result.update({
            "cn": cn, "san": sans, "issuer_cn": issuer_cn, "issuer_org": issuer_org,
            "serial": format(cert.serial_number, "x").upper(),
            "not_before": not_before.isoformat(), "not_after": not_after.isoformat(),
            "days_left": days_left, "key_type": key_type, "key_size": key_size,
            "key_curve": key_curve,
        })
    except Exception as e:
        result["parse_error"] = str(e)
    return result


def parse_log(server: dict, max_entries: int = 40) -> list:
    log_path = server_cert_dir(server) / "status.log"
    if not log_path.exists():
        return []
    entries = []
    try:
        lines = log_path.read_text(errors="replace").splitlines()
        for line in reversed(lines):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split("|", 3)]
            if len(parts) == 4:
                entries.append({"ts": parts[0], "level": parts[1],
                                 "category": parts[2], "message": parts[3]})
            if len(entries) >= max_entries:
                break
    except Exception:
        pass
    return entries


def next_check_info() -> dict:
    tz  = _tz()
    now = datetime.datetime.now(tz)
    candidates = []
    for d in range(3):
        for h in (2, 14):
            dt = datetime.datetime(now.year, now.month, now.day, h, 0, 0, tzinfo=tz) \
                 + datetime.timedelta(days=d)
            if dt > now:
                candidates.append(dt)
    candidates.sort()
    if not candidates:
        return {}
    nxt   = candidates[0]
    delta = nxt - now
    secs  = int(delta.total_seconds())
    h, r  = divmod(secs, 3600)
    m     = r // 60
    return {
        "next_dt": nxt.isoformat(),
        "next_utc": nxt.astimezone(datetime.timezone.utc).isoformat(),
        "until": f"{h}h {m}m" if h else f"{m}m",
        "schedule": "02:00 and 14:00 daily",
        "threshold": "≤30 days remaining",
    }


_ALLOWED_RAW_LOGS = {"acme_renewal", "cppm_upload"}

def read_raw_log(server: dict, log_name: str, max_lines: int = 500) -> dict:
    """Return the last max_lines lines of a per-server raw log file."""
    if log_name not in _ALLOWED_RAW_LOGS:
        return {"lines": [], "exists": False, "truncated": False, "total": 0}
    path = server_cert_dir(server) / "logs" / f"{log_name}.log"
    if not path.exists():
        return {"lines": [], "exists": False, "truncated": False, "total": 0}
    try:
        lines = path.read_text(errors="replace").splitlines()
        total = len(lines)
        truncated = total > max_lines
        return {"lines": lines[-max_lines:], "exists": True,
                "truncated": truncated, "total": total}
    except Exception as exc:
        return {"lines": [f"Error reading log: {exc}"], "exists": True,
                "truncated": False, "total": 0}


def build_log_bundle(server: dict) -> bytes:
    """Zip this server's logs plus the container-level logs for support.

    One click gets a non-Linux-savvy user everything a support request
    usually needs, instead of walking them through `docker exec` + `cat`.
    """
    import io
    import zipfile

    cert_dir = server_cert_dir(server)
    base_dir = SERVERS_FILE.parent
    sid = str(server.get("id", "")).strip() or "server"

    files = [
        (cert_dir / "status.log",                 f"{sid}/status.log"),
        (cert_dir / "logs" / "acme_renewal.log",   f"{sid}/acme_renewal.log"),
        (cert_dir / "logs" / "cppm_upload.log",    f"{sid}/cppm_upload.log"),
        (base_dir / "status.log",                 "container/status.log"),
        (base_dir / "logs" / "startup.log",        "container/startup.log"),
        (base_dir / "logs" / "status_server.log",  "container/status_server.log"),
    ]

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, arcname in files:
            try:
                if path.exists():
                    zf.write(path, arcname)
                else:
                    zf.writestr(arcname + ".missing", "This log file does not exist yet.\n")
            except OSError as exc:
                zf.writestr(arcname + ".error", f"Could not read this log: {exc}\n")
    return buf.getvalue()


def build_server_status(server: dict) -> dict:
    """Build the full status dict for a single server configuration entry."""
    server   = _resolve_target_fields(server)
    tz       = _tz()
    domain   = server.get("domain", "")
    cert_dir = server_cert_dir(server)
    dns_credential = get_dns_credential(server.get("dns_credential_id", "")) or {}
    status = {
        "id":              server.get("id", ""),
        "label":           server.get("label", domain),
        "target_type":     server.get("target_type", "clearpass"),
        "host":            server_host(server),
        "cppm_host":       server.get("cppm_host", ""),
        "ssh_host":        server.get("ssh_host", ""),
        "services":        server_services(server),
        "dns_provider":    dns_credential.get("dns_provider", ""),
        "acme_server":     server.get("acme_server", ""),
        "domain":          domain,
        "callback_host":   server.get("cppm_callback_host", ""),
        "callback_port":   str(server.get("cppm_callback_port", "8765")),
        "certs": {
            "ecc": parse_cert(cert_dir / f"{cert_file_stem(domain)}.ecc.cer"),
            "rsa": parse_cert(cert_dir / f"{cert_file_stem(domain)}.rsa.cer"),
        },
        "targets": certificate_targets(server) or ["https_ecc", "https_rsa", "radius", "radsec"],
        "cluster_mode": bool(server.get("cppm_cluster_mode", False)),
        "cluster_nodes": [],
        "schedule":    next_check_info(),
        "activity":    parse_log(server, 40),
        "server_time": datetime.datetime.now(tz).isoformat(),
    }
    if status["cluster_mode"]:
        status["cluster_nodes"] = _fetch_cluster_node_status(server)
    return status


def _api_items(data) -> list[dict]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        embedded = data.get("_embedded")
        if isinstance(embedded, dict) and isinstance(embedded.get("items"), list):
            return [item for item in embedded["items"] if isinstance(item, dict)]
        if isinstance(data.get("items"), list):
            return [item for item in data["items"] if isinstance(item, dict)]
    return []


def _node_address(node: dict, primary_host: str = "") -> tuple[str, str]:
    """Return (display_name, reachable_address) for a cluster node.

    `display` is also sent as the `Host` header on the per-node HTTPS request
    (ClearPass vhost-matches on it), so a bare short name here instead of the
    FQDN ClearPass expects can get the request rejected outright. If
    ClearPass's own cluster API didn't return an fqdn/server_dns_name for
    this node, derive one from the short name plus the primary server's
    domain suffix rather than sending the short name as-is.
    """
    import ipaddress
    import socket

    display = next((str(node.get(k, "")).strip() for k in
            ("fqdn", "server_dns_name") if node.get(k)), "")
    if not display:
        short = next((str(node.get(k, "")).strip() for k in
                ("name", "hostname", "host") if node.get(k)), "")
        if short and "." not in short and "." in primary_host:
            display = f"{short}.{primary_host.split('.', 1)[1]}"
            _log.warning(
                "Cluster node %s has no FQDN set in ClearPass; derived '%s' from the "
                "primary server's domain for the Host header. For reliable cluster API "
                "calls, set this node's FQDN explicitly in ClearPass under "
                "Administration → Server Manager → Server Configuration.", short, display,
            )
        else:
            display = short
            if short and "." not in short:
                _log.warning(
                    "Cluster node %s has no FQDN and no domain suffix to derive one from; "
                    "requests to this node will use its short name as the Host header, "
                    "which ClearPass may reject as a vhost mismatch. Set this node's FQDN "
                    "in ClearPass under Administration → Server Manager → Server "
                    "Configuration.", short,
                )
    if not display:
        display = str(node.get("ip_address", "")).strip() or "Unknown node"

    for key in ("management_ip", "ip_address", "server_ip", "ip"):
        value = str(node.get(key, "")).strip()
        if value:
            try:
                ipaddress.ip_address(value)
                return display, value
            except ValueError:
                pass
    for key in ("hostname", "fqdn", "host", "server_name"):
        value = str(node.get(key, "")).strip()
        if value:
            try:
                resolved = socket.gethostbyname(value)
                return display, resolved
            except OSError:
                pass
    return display, ""


def _run_nodes_parallel(nodes: list, check, pending, deadline: float) -> list[dict]:
    """Check all nodes concurrently and return results in node order.

    Nodes still running at the deadline get pending(node) instead, so one slow
    subscriber cannot hold up the report for the rest of the cluster.
    """
    from concurrent.futures import ThreadPoolExecutor, wait
    if not nodes:
        return []
    def timed(node):
        started = time.monotonic()
        entry = check(node)
        entry["elapsed_seconds"] = round(time.monotonic() - started, 1)
        return entry

    pool = ThreadPoolExecutor(max_workers=len(nodes))
    futures = [pool.submit(timed, node) for node in nodes]
    wait(futures, timeout=max(0.0, deadline - time.monotonic()))
    pool.shutdown(wait=False, cancel_futures=True)
    return [f.result() if f.done() and f.exception() is None else pending(node)
            for node, f in zip(nodes, futures)]


def _subscriber_cert_with_retry(node_host: str, node_name: str, client_id: str,
                                client_secret: str, verify: bool, timeout: int,
                                deadline: float):
    """Authenticate directly to a subscriber node and fetch its server-cert list.

    ClearPass replicates API clients to subscribers with a lag, so a 403 right
    after a config change is retried up to STATUS_SYNC_ATTEMPTS times, stopping
    early at the deadline. The token comes from the shared cache
    (_get_cached_token) and is reused across GET retries, across calls for
    this same node, and across the dashboard/manual-check code paths: a
    fresh token carries no different authorization than the one before it,
    so re-authenticating every attempt only adds a wasted round trip (and a
    stream of "new access token" entries in ClearPass's own API trace)
    without making success any more likely. Re-authentication only happens
    if the token itself is rejected (401), which means it expired or the
    client was removed, not that replication is still catching up.
    Returns the last response, or None if the node never accepted the client.
    Also returns the number of attempts made.
    """
    import requests
    response = None
    attempts = 0
    for attempt in range(1, STATUS_SYNC_ATTEMPTS + 1):
        if time.monotonic() >= deadline:
            break
        attempts = attempt
        try:
            token = _get_cached_token(node_host, node_name, client_id, client_secret,
                                      verify, timeout)
        except Exception:
            token = None
        if token is None:
            if attempt < STATUS_SYNC_ATTEMPTS:
                time.sleep(STATUS_SYNC_RETRY_DELAY_SECONDS)
            continue
        response = requests.get(
            f"https://{node_host}/api/server-cert",
            headers={"Authorization": f"Bearer {token}", "Host": node_name},
            verify=verify, timeout=timeout, allow_redirects=False,
        )
        if response.status_code == 401:
            # Token expired or client was removed – get a new one next attempt.
            _invalidate_cached_token(node_host, client_id)
        elif response.status_code != 403:
            break
        if attempt < STATUS_SYNC_ATTEMPTS:
            time.sleep(STATUS_SYNC_RETRY_DELAY_SECONDS)
    return response, attempts


def _pending_probe_entry(node: dict, host: str) -> dict:
    node_name, node_host = _node_address(node, primary_host=host)
    return {"host": node_name, "address": node_host, "services": [],
            "status": "warn", "error": _STILL_SYNCING_MESSAGE,
            "syncing": True, "guidance": None, "guidance_type": "syncing"}


def _pending_dashboard_entry(node: dict, host: str) -> dict:
    node_name, node_host = _node_address(node, primary_host=host)
    return {"host": node_name, "address": node_host, "services": [],
            "syncing": True, "message": _STILL_SYNCING_MESSAGE}


def _probe_cluster_node(node: dict, host: str, pub_token: str, client_id: str,
                        client_secret: str, verify_ssl: bool, deadline: float) -> dict:
    """Check one cluster node's certificate services for the Check nodes button."""
    import requests
    node_name, node_host = _node_address(node, primary_host=host)
    entry: dict = {"host": node_name, "address": node_host,
                   "services": [], "status": "ok",
                   "error": None, "guidance": None, "guidance_type": None}

    if not node_host:
        entry["status"] = "error"
        entry["error"]  = "Node address does not resolve inside the container."
        entry["guidance"] = (
            "The container cannot resolve this node's hostname. "
            "Check that your docker-compose dns: setting includes an internal resolver, "
            "or use IP addresses for all ClearPass nodes."
        )
        entry["guidance_type"] = "dns"
        return entry

    sync_attempts = 0
    try:
        # Try publisher token first
        nr = requests.get(
            f"https://{node_host}/api/server-cert",
            headers={"Authorization": f"Bearer {pub_token}", "Host": node_name},
            verify=verify_ssl, timeout=10, allow_redirects=False,
        )
        if 300 <= nr.status_code < 400:
            nr = requests.get(
                f"https://{node_host}/api/server-cert",
                headers={"Authorization": f"Bearer {pub_token}", "Host": node_name},
                verify=verify_ssl, timeout=10, allow_redirects=False,
            )

        if nr.status_code == 403 and node_host != host:
            # Publisher token rejected by subscriber: authenticate to the node directly
            sub_nr, sync_attempts = _subscriber_cert_with_retry(
                node_host, node_name, client_id, client_secret, verify_ssl, 10, deadline)
            if sub_nr is None or sub_nr.status_code == 403:
                if time.monotonic() >= deadline:
                    return _pending_probe_entry(node, host)
                entry["status"] = "error"
                entry["error"]  = f"403 Forbidden — API client '{client_id}' is not authorised on this cluster node."
                entry["guidance"] = (
                    "The API client has not been synced to this subscriber node. "
                    "In ClearPass Admin UI → Administration → API Services → API Clients, "
                    "verify the client exists on every node and has Certificate Management permission. "
                    "Wait 2–5 minutes for cluster replication, then re-check."
                )
                entry["guidance_type"] = "permission"
                entry["sync_attempts"] = sync_attempts
                return entry
            nr = sub_nr

        if nr.status_code == 403:
            entry["status"] = "error"
            entry["error"]  = "403 Forbidden — Certificate Management permission is missing."
            entry["guidance"] = (
                "The API client's Operator Profile does not include Certificate Management access. "
                "In ClearPass Admin UI → Administration → API Services → API Clients, "
                "edit the client and ensure its Operator Profile includes Allow → All → Certificate Management."
            )
            entry["guidance_type"] = "permission"
            return entry

        nr.raise_for_status()

        services = []
        for item in _api_items(nr.json()):
            name = str(item.get("service_name", ""))
            if name in ("HTTPS(ECC)", "HTTPS(RSA)", "RADIUS", "RadSec"):
                services.append({
                    "service_name": name,
                    "service_id":   item.get("service_id"),
                    "status": "installed" if item.get("enabled", True) else "disabled",
                })
        entry["services"] = services
        if not services:
            entry["status"] = "warn"
            entry["error"]  = "Connected but no certificate services returned."
            entry["guidance"] = "This node may be a standby node or may not expose certificate service data."
            entry["guidance_type"] = "no_data"

    except Exception as exc:
        classified = _classify_conn_error(exc, node_host)
        entry["status"]   = "error"
        entry["error"]    = classified["message"]
        entry["guidance_type"] = "connection"
        if "DNS" in classified["message"] or "resolve" in classified["message"].lower():
            entry["guidance"] = (
                "The container cannot reach this cluster node by its configured address. "
                "Ensure the node IP is routable from the Docker container."
            )
            entry["guidance_type"] = "dns"
        else:
            entry["guidance"] = (
                "Check network connectivity between the Docker container and this cluster node. "
                "Ensure port 443 is open on the node's firewall."
            )
    entry["sync_attempts"] = sync_attempts
    return entry


def _check_dashboard_node(node: dict, host: str, pub_token: str, client_id: str,
                          client_secret: str, verify: bool, deadline: float) -> dict:
    """Fetch one cluster node's certificate services for the dashboard."""
    import requests
    node_name, node_host = _node_address(node, primary_host=host)
    if not node_host:
        return {"host": node_name, "services": [], "error": "Node address does not resolve"}

    sync_attempts = 0
    try:
        # ClearPass may redirect IP requests to its configured FQDN; retry
        # pinned to the management IP so the FQDN need not resolve.
        node_response = requests.get(
            f"https://{node_host}/api/server-cert",
            headers={"Authorization": f"Bearer {pub_token}", "Host": node_name},
            verify=verify, timeout=8, allow_redirects=False,
        )
        if 300 <= node_response.status_code < 400:
            node_response = requests.get(
                f"https://{node_host}/api/server-cert",
                headers={"Authorization": f"Bearer {pub_token}", "Host": node_name},
                verify=verify, timeout=8, allow_redirects=False,
            )

        if node_response.status_code == 403 and node_host != host:
            # Publisher token rejected by subscriber (common while the API client
            # is still replicating): authenticate directly to the subscriber.
            sub, sync_attempts = _subscriber_cert_with_retry(
                node_host, node_name, client_id, client_secret, verify, 8, deadline)
            if sub is None or sub.status_code == 403:
                if time.monotonic() >= deadline:
                    return _pending_dashboard_entry(node, host)
                return {
                    "host": node_name, "address": node_host, "services": [],
                    "sync_attempts": sync_attempts,
                    "error": (
                        f"403 Forbidden — API client '{client_id}' is not authorised on "
                        f"this cluster node ({node_host}). "
                        "Ensure the API client exists on the subscriber node and has "
                        "Certificate Management permission. "
                        "In ClearPass Policy Manager go to Administration → API Services → "
                        "API Clients, create or verify the client on every node, then "
                        "wait a few minutes for cluster sync."
                    ),
                }
            node_response = sub

        node_response.raise_for_status()

        services = []
        for item in _api_items(node_response.json()):
            name = str(item.get("service_name", ""))
            if name in ("HTTPS(ECC)", "HTTPS(RSA)", "RADIUS", "RadSec"):
                services.append({
                    "service_name": name,
                    "service_id":   item.get("service_id"),
                    "status": "installed" if item.get("enabled", True) else "disabled",
                })
        return {"host": node_name, "address": node_host, "services": services,
                "sync_attempts": sync_attempts}

    except Exception as exc:
        return {"host": node_name, "address": node_host,
                "services": [], "error": str(exc)}



def _cluster_check_probe(host: str, client_id: str,
                         client_secret: str, verify_ssl: bool) -> list[dict]:
    """Run a cluster node connectivity check using the supplied credentials.

    Returns a list of node dicts each containing:
      host, address, status ("ok"|"warn"|"error"), services (list),
      error (str or None), guidance (str or None), guidance_type (str or None)
    """
    import time
    if verify_ssl:
        _log.warning(
            "Cluster mode + Verify SSL are both enabled for %s: cluster nodes are "
            "reached by IP, and TLS certificate verification checks the connection IP, "
            "not the Host header this tool sends — if a node's certificate doesn't "
            "cover its IP, this cluster check can fail with an SSL "
            "hostname-verification error. Disable Verify SSL for this server until "
            "cluster node certificates cover their IPs if you see that.",
            host,
        )
    try:
        from pyclearpass.api_localserverconfiguration import ApiLocalServerConfiguration

        pub_token = _get_cached_token(host, "", client_id, client_secret, verify_ssl)
        if pub_token is None:
            return [{"host": host, "status": "error",
                     "error": "Authentication failed — check Client ID and Client Secret.",
                     "guidance": "Go to ClearPass Admin UI → Administration → API Services → API Clients and verify the client credentials.",
                     "guidance_type": "auth"}]

        nodes_raw = ApiLocalServerConfiguration(
            server=f"https://{host}/api", api_token=pub_token,
            verify_ssl=verify_ssl, timeout=10,
        ).get_cluster_server()
        raw_nodes = _api_items(nodes_raw)
        if not raw_nodes:
            return [{"host": host, "status": "warn",
                     "error": "No cluster nodes returned — cluster mode may not be configured on ClearPass.",
                     "guidance": "Verify this ClearPass server is configured as a cluster publisher in Admin UI → Administration → Server Manager.",
                     "guidance_type": "cluster_config"}]

        deadline = time.monotonic() + CLUSTER_CHECK_DEADLINE_SECONDS
        return _run_nodes_parallel(
            raw_nodes,
            lambda node: _probe_cluster_node(node, host, pub_token, client_id,
                                             client_secret, verify_ssl, deadline),
            lambda node: _pending_probe_entry(node, host),
            deadline,
        )

    except Exception as exc:
        classified = _classify_conn_error(exc, host)
        return [{"host": host, "address": "", "services": [],
                 "status": "error", "error": classified["message"],
                 "guidance": classified["message"],
                 "guidance_type": "connection"}]


def _fetch_cluster_node_status(server: dict) -> list[dict]:
    """Return per-node server certificate service status for cluster mode."""
    import time
    server_id = server.get("id", server.get("cppm_host", ""))
    with _cluster_lock:
        cached = _cluster_cache.get(server_id)
        if cached:
            ts, result = cached
            if time.time() - ts < _CLUSTER_TTL:
                return result

    result = _do_fetch_cluster_node_status(server)
    with _cluster_lock:
        _cluster_cache[server_id] = (time.time(), result)
    return result


def _log_cluster_check(server: dict, nodes: list, total_seconds: float) -> None:
    """Write per-node timing and sync retries to the server's status.log.

    Lets an administrator see which subscriber is slow to replicate API clients
    and tune the cluster, rather than only seeing the dashboard result.
    """
    timed = [n for n in nodes if n.get("elapsed_seconds") is not None]
    summary = f"Cluster check of {len(nodes)} node(s) took {total_seconds:.1f}s"
    if timed:
        slowest = max(timed, key=lambda n: n["elapsed_seconds"])
        summary += (f"; slowest {slowest.get('host', 'unknown')} "
                    f"{slowest['elapsed_seconds']:.1f}s")
    _write_server_status_log(server, "INFO", "CLUSTER", summary)

    for node in nodes:
        host = node.get("host") or "unknown"
        elapsed = node.get("elapsed_seconds")
        took = f" in {elapsed:.1f}s" if elapsed is not None else ""
        if node.get("syncing"):
            _write_server_status_log(
                server, "WARN", "CLUSTER",
                f"Node {host} still syncing after {CLUSTER_CHECK_DEADLINE_SECONDS}s; "
                "API client not yet accepted. Check again shortly, and review replication "
                "or network latency to this node if it persists.")
        elif node.get("sync_attempts"):
            attempts = node["sync_attempts"]
            if node.get("error"):
                _write_server_status_log(
                    server, "FAILED", "CLUSTER",
                    f"Node {host} rejected the API client after {attempts} attempts{took}. "
                    "Check the API client and its permissions on that node.")
            else:
                _write_server_status_log(
                    server, "WARN", "CLUSTER",
                    f"Node {host} accepted the API client after {attempts} attempts{took} "
                    "(replication lag).")


def _do_fetch_cluster_node_status(server: dict) -> list[dict]:
    """Inner implementation — called only when cache is cold."""
    try:
        from pyclearpass.api_localserverconfiguration import ApiLocalServerConfiguration

        host          = server.get("cppm_host", "")
        client_id     = server.get("cppm_client_id", "")
        client_secret = server.get("cppm_client_secret", "")
        verify        = bool(server.get("cppm_verify_ssl", False))

        if verify:
            _log.warning(
                "Cluster mode + Verify SSL are both enabled for %s: cluster nodes are "
                "reached by IP, and TLS certificate verification checks the connection "
                "IP, not the Host header this tool sends — if a node's certificate "
                "doesn't cover its IP, the cluster status check for that node can fail "
                "with an SSL hostname-verification error. Disable Verify SSL for this "
                "server until cluster node certificates cover their IPs if you see that.",
                host,
            )

        pub_token = _get_cached_token(host, "", client_id, client_secret, verify, timeout=8)
        if pub_token is None:
            raise RuntimeError(
                f"Authentication failed for {host} — ClearPass rejected the API "
                "client credentials (non-200 from /api/oauth)."
            )

        nodes_raw = ApiLocalServerConfiguration(
            server=f"https://{host}/api", api_token=pub_token,
            verify_ssl=verify, timeout=8,
        ).get_cluster_server()

        deadline = time.monotonic() + CLUSTER_CHECK_DEADLINE_SECONDS
        started = time.monotonic()
        result = _run_nodes_parallel(
            _api_items(nodes_raw),
            lambda node: _check_dashboard_node(node, host, pub_token, client_id,
                                               client_secret, verify, deadline),
            lambda node: _pending_dashboard_entry(node, host),
            deadline,
        )
        _log_cluster_check(server, result, time.monotonic() - started)
        return result

    except Exception as exc:
        host = server.get("cppm_host", "?")
        detail = _classify_conn_error(exc, host)
        _log.warning("cluster status unavailable for %s: %s", host, exc)
        return [{"host": host, "services": [], "error": detail["message"]}]


def build_all_status() -> list:
    """Return status for every server configured in servers.json."""
    return [build_server_status(s) for s in load_servers()]


# ── Health checks ────────────────────────────────────────────────────────────
# Results are cached for _HEALTH_TTL seconds so the dashboard never hammers
# external APIs.  Checks run in the calling thread (ThreadingHTTPServer handles
# concurrency), protected by a lock to avoid duplicate simultaneous checks.

_health_lock:        threading.Lock = threading.Lock()
_health_cache:       dict           = {}
_HEALTH_TTL                         = 120  # seconds
_health_prev_states: dict           = {}   # {server_id: {check_type: status_str}}

# Cluster node status is cached separately — the check makes one API call
# per node (plus a token mint on a cold token cache), so it must not run on
# every status poll.
_cluster_lock:  threading.Lock = threading.Lock()
_cluster_cache: dict           = {}   # {server_id: (timestamp, result)}
_CLUSTER_TTL                   = 120  # seconds

# Serializes upload pipeline runs and the callback-port health check — both
# bind the same fixed callback port, so they must not run concurrently.
_UPLOAD_LOCK: threading.Lock = threading.Lock()

# Level map for health check results → status.log level column
_HEALTH_LEVEL: dict[str, str] = {
    "ok":      "OK",
    "warn":    "WARN",
    "error":   "FAILED",
    "unknown": "INFO",
}
# Category label per check type
_HEALTH_CATEGORY: dict[str, str] = {
    "cppm":     "CPPM",
    "dns":      "DNS",
    "callback": "CALLBACK",
    "ssh":      "SSH",
}

# Which health checks run for each target_type — see _build_health().
_HEALTH_CHECKS_BY_TYPE: dict[str, tuple] = {
    "clearpass": ("cppm", "dns", "callback"),
    "linux_ssh": ("ssh", "dns"),
}


_DNS_ERROR_HINTS = (
    "[Errno -2]", "[Errno -3]", "[Errno 11001]",
    "Name or service not known", "nodename nor servname",
    "getaddrinfo failed", "Try again", "Name does not resolve",
    "Temporary failure in name resolution",
)


def _probe_dns_port53(timeout: float = 2.0) -> dict:
    """Check whether the container's configured DNS resolvers are reachable on port 53.

    A resolution failure can mean either "the resolver answered but doesn't know this
    name" or "the resolver was never reached at all" — the latter is the signature of
    a firewall silently dropping outbound DNS, common when the container runs in a
    DMZ/restricted network segment. A TCP connect timeout to every configured
    nameserver (as opposed to a quick refusal or success) is the distinguishing signal.
    """
    nameservers = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    nameservers.append(parts[1])
    except OSError:
        pass
    if not nameservers:
        return {"blocked": False, "nameservers": [], "detail": ""}

    results = []
    for ip in nameservers:
        try:
            s = socket.create_connection((ip, 53), timeout=timeout)
            s.close()
            results.append((ip, "reachable"))
        except socket.timeout:
            results.append((ip, "timed out"))
        except OSError as exc:
            results.append((ip, str(exc)))

    all_timed_out = all(status == "timed out" for _, status in results)
    return {
        "blocked": all_timed_out,
        "nameservers": nameservers,
        "detail": ", ".join(f"{ip} ({status})" for ip, status in results),
    }


def _classify_conn_error(exc, host: str) -> dict:
    """Classify a connection-level exception into a status dict with an actionable message."""
    msg = str(exc)
    n   = type(exc).__name__
    if any(tag in msg for tag in _DNS_ERROR_HINTS) or "gaierror" in n.lower():
        port53 = _probe_dns_port53()
        if port53["blocked"]:
            return {
                "status": "error",
                "message": (
                    f"Cannot resolve '{host}' — and outbound DNS (port 53) to "
                    f"{', '.join(port53['nameservers'])} appears blocked (connection "
                    "attempts timed out rather than failing fast). This is common when "
                    "the container runs in a DMZ or otherwise restricted network segment. "
                    "Because DNS is blocked entirely, no resolver configuration will fix "
                    "this — the ACME CA and DNS-provider API lookups will fail too, not "
                    "just ClearPass. Fix options: (1) ask your network/firewall team to "
                    "permit outbound UDP/TCP port 53 from this host to your DNS resolver, "
                    "(2) if only the ClearPass hostname needs to work and the rest of the "
                    "pipeline already does, pin it with extra_hosts in "
                    "docker-compose.override.yml to bypass DNS for that name only."
                ),
            }
        return {
            "status": "error",
            "message": (
                f"Cannot resolve '{host}' — the container's DNS cannot reach this hostname. "
                "Fix options: (1) use the server's IP address instead of the hostname, "
                "(2) add --dns <server> to your docker run command, "
                "(3) add dns: [...] under the service in docker-compose.yml."
            ),
        }
    if "Timeout" in n or "timed out" in msg.lower():
        return {"status": "error", "message": f"Connection to '{host}' timed out — host is unreachable or port 443 is blocked."}
    if "ConnectionRefused" in n or "Connection refused" in msg:
        return {"status": "error", "message": f"Connection refused by '{host}' on port 443 — verify ClearPass is running and port 443 is open."}
    if "ConnectionError" in n or "ConnectTimeout" in n:
        return {"status": "error", "message": f"Cannot reach '{host}' — check network connectivity and that port 443 is accessible from the container."}
    return {"status": "error", "message": f"{n}: {msg}"}


def _write_server_status_log(server: dict, level: str,
                              category: str, message: str) -> None:
    """Append one line to the per-server status.log in the standard pipe-delimited format."""
    try:
        path = server_cert_dir(server) / "status.log"
        ts   = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"{ts} | {level:<6} | {category:<7} | {message}\n"
        with path.open("a", encoding="utf-8") as fh:
            fh.write(line)
    except Exception as exc:
        _log.debug("status log write failed for %s: %s",
                   server.get("cppm_host", "?"), exc)


def _check_cppm(server: dict = None) -> dict:
    """Attempt an OAuth client_credentials exchange to verify CPPM connectivity."""
    if not server:
        return {"status": "unknown", "message": "Not configured"}
    host          = server.get("cppm_host", "")
    client_id     = server.get("cppm_client_id", "")
    client_secret = server.get("cppm_client_secret", "")
    verify_ssl    = bool(server.get("cppm_verify_ssl", False))
    if not host:
        return {"status": "unknown", "message": "Not configured"}
    try:
        import requests as _req
        import urllib3
        if not verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        r = _req.post(
            f"https://{host}/api/oauth",
            data={"grant_type": "client_credentials",
                  "client_id": client_id,
                  "client_secret": client_secret},
            timeout=10, verify=verify_ssl,
        )
        if r.status_code == 200:
            return {"status": "ok", "message": "Connected"}
        if r.status_code in (400, 401):
            return {"status": "warn", "message": f"Auth error (HTTP {r.status_code})"}
        return {"status": "warn", "message": f"HTTP {r.status_code}"}
    except Exception as exc:
        return _classify_conn_error(exc, host)


def _check_ssh(server: dict = None) -> dict:
    """Run the SSH target smoke test (write/read/delete probe, no reload)."""
    if not server:
        return {"status": "unknown", "message": "Not configured"}
    try:
        import ssh_upload
        return ssh_upload.test_ssh_target(server)
    except Exception as exc:
        return {"status": "error", "message": str(exc)[:200]}


def _check_dns(server: dict = None) -> dict:
    """DNS provider check, plus a split-horizon warning when the provider is OK.

    The split-horizon check is read-only (SOA lookups via dig) and only
    downgrades an "ok" result to "warn" — it never masks a provider error.
    """
    result = _check_dns_provider(server)
    if result.get("status") != "ok":
        return result
    try:
        from dns_utils import split_horizon_check
        problem = split_horizon_check(
            server.get("domain", ""),
            bool(server.get("split_horizon_dns")),
            acme_dns_resolvers(server),
        )
    except Exception:
        return result
    if problem:
        return {"status": problem["status"],
                "message": f"{result.get('message', 'OK')} – {problem['message']}"}
    return result


def _split_horizon_preflight(entry: dict) -> str | None:
    """Best-effort split-horizon DNS check run right after a server is saved.

    Catches a split-horizon misconfiguration before the first issuance
    attempt instead of only surfacing it later in the dashboard DNS tile or
    the renewal log. Read-only (SOA lookups via dig); any failure here is
    swallowed so it never blocks saving the server.
    """
    if not entry.get("domain"):
        return None
    try:
        from dns_utils import split_horizon_check
        problem = split_horizon_check(
            entry.get("domain", ""),
            bool(entry.get("split_horizon_dns")),
            acme_dns_resolvers(entry),
        )
    except Exception:
        return None
    return problem["message"] if problem else None


def _check_dns_provider(server: dict = None) -> dict:
    """Check the ACME / DNS setup, then DNS provider API connectivity.

    Blank = ClearPass-only monitoring (unknown). Partly filled or invalid =
    incomplete (error), naming the missing fields. Otherwise the provider API
    is tested.
    """
    if not server:
        return {"status": "unknown", "message": "Not configured"}
    if not le_dns_configured(server):
        return {"status": "unknown",
                "message": "ACME / DNS not configured – ClearPass monitoring only"}
    problems = le_dns_problems(server)
    if problems:
        return {"status": "error", "message": "Incomplete: " + " ".join(problems)}
    credential = get_dns_credential(server.get("dns_credential_id", "")) or {}
    provider = credential.get("dns_provider", "")
    _creds   = credential.get("dns_credentials") or {}
    def g(k): return _creds.get(k, "")
    try:
        import requests as _req
        if provider == "cloudflare":
            token = g("CF_Token")
            if token:
                account_id = g("CF_Account_ID")

                def _verify(url):
                    rr = _req.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=10)
                    dd = rr.json()
                    ok = rr.status_code == 200 and dd.get("success")
                    errs = dd.get("errors", [])
                    mm = errs[0].get("message", f"HTTP {rr.status_code}") if errs else f"HTTP {rr.status_code}"
                    return ok, mm

                _PROFILE_URL = "https://api.cloudflare.com/client/v4/user/tokens/verify"
                _ACCOUNT_URL = f"https://api.cloudflare.com/client/v4/accounts/{account_id}/tokens/verify"

                with _cf_token_scope_lock:
                    known_scope = _cf_token_scope.get(token)

                # A token only ever matches one of the two verify endpoints.
                # Try the one a prior check already confirmed first. With no
                # prior result, default to account-scoped when an Account ID
                # is on file -- that's the recommended setup for new users --
                # and profile-scoped otherwise.
                default_scope = "account" if account_id else "profile"
                first_scope = known_scope or default_scope
                order = [first_scope] + [s for s in ("account", "profile") if s != first_scope]

                msgs = {}
                for scope in order:
                    if scope == "account" and not account_id:
                        continue
                    ok, msg = _verify(_ACCOUNT_URL if scope == "account" else _PROFILE_URL)
                    msgs[scope] = msg
                    if ok:
                        with _cf_token_scope_lock:
                            _cf_token_scope[token] = scope
                        return {"status": "ok", "message": f"Token valid ({scope}-scoped)"}
                    if scope == known_scope:
                        # The cached scope stopped working (token rotated or
                        # revoked) -- drop it so the next check re-detects
                        # from the default order instead of retrying this one
                        # first forever.
                        with _cf_token_scope_lock:
                            _cf_token_scope.pop(token, None)

                if "account" in msgs and "profile" in msgs:
                    return {"status": "warn",
                            "message": f"Rejected by both profile-scoped ({msgs['profile']}) and "
                                       f"account-scoped ({msgs['account']}) checks"}
                # Only the profile-scoped endpoint recognizes user (personal)
                # tokens, so a failure there doesn't by itself mean the token
                # is bad -- an account-owned token (created under Manage
                # Account -> API Tokens) comes back exactly the same way, and
                # with no Account ID on file there's nothing to check it
                # against.
                return {"status": "warn",
                        "message": f"Not recognized by profile-scoped check ({msgs['profile']}) — "
                                   "this also happens with a valid account-owned token; "
                                   "set Account ID above to verify it directly, or ignore "
                                   "this warning if DNS-01 challenges are succeeding"}
            key   = g("CF_Key")
            email = g("CF_Email")
            if not key:
                return {"status": "unknown", "message": "No credentials set"}
            r = _req.get(
                "https://api.cloudflare.com/client/v4/user",
                headers={"X-Auth-Key": key, "X-Auth-Email": email}, timeout=10,
            )
            d = r.json()
            if r.status_code == 200 and d.get("success"):
                return {"status": "ok", "message": "Global key valid"}
            return {"status": "warn", "message": f"HTTP {r.status_code}"}

        if provider == "porkbun":
            api_key = g("PORKBUN_API_KEY")
            secret  = g("PORKBUN_SECRET_API_KEY")
            if not api_key:
                return {"status": "unknown", "message": "No credentials set"}
            r = _req.post(
                "https://api.porkbun.com/api/json/v3/ping",
                json={"apikey": api_key, "secretapikey": secret}, timeout=10,
            )
            d = r.json()
            if d.get("status") == "SUCCESS":
                return {"status": "ok", "message": "Connected"}
            return {"status": "warn", "message": d.get("message", f"HTTP {r.status_code}")}

        if provider == "digitalocean":
            token = g("DO_API_KEY")
            if not token:
                return {"status": "unknown", "message": "No credentials set"}
            r = _req.get(
                "https://api.digitalocean.com/v2/account",
                headers={"Authorization": f"Bearer {token}"}, timeout=10,
            )
            if r.status_code == 200:
                return {"status": "ok", "message": "Connected"}
            return {"status": "warn", "message": f"HTTP {r.status_code}"}

        if provider == "godaddy":
            key    = g("GD_Key")
            secret = g("GD_Secret")
            if not key:
                return {"status": "unknown", "message": "No credentials set"}
            r = _req.get(
                "https://api.godaddy.com/v1/domains?limit=1",
                headers={"Authorization": f"sso-key {key}:{secret}"}, timeout=10,
            )
            if r.status_code == 200:
                return {"status": "ok", "message": "Connected"}
            return {"status": "warn", "message": f"HTTP {r.status_code}"}

        if provider == "route53":
            r = _req.get("https://route53.amazonaws.com/", timeout=10)
            return ({"status": "ok",   "message": "Endpoint reachable"}
                    if r.status_code < 500
                    else {"status": "warn", "message": f"HTTP {r.status_code}"})

        return {"status": "unknown", "message": f"No check for '{provider}'"}

    except Exception as exc:
        return _classify_conn_error(exc, f"{provider} API")


def _check_callback(server: dict = None) -> dict:
    """Verify the PKCS12 callback HTTP service port is bindable and externally reachable.

    Spins up a transient HTTP server on the configured callback port, then
    attempts an HTTP GET to http://{callback_host}:{port}/ from inside the
    container.  A successful round-trip confirms Docker port-mapping is working
    and ClearPass will be able to fetch PKCS12 files during uploads.
    """
    if not server:
        return {"status": "unknown", "message": "Not configured"}
    callback_host = (server.get("cppm_callback_host") or "").strip()
    if not callback_host:
        # Only needed for certificate uploads; a monitoring-only server has none.
        return {"status": "unknown", "message": "Not configured (needed only for uploads)"}
    try:
        callback_port = int(server.get("cppm_callback_port") or 8765)
    except (ValueError, TypeError):
        return {"status": "error", "message": "Invalid port number"}
    if not callback_host:
        _log.debug("callback-check [%s]: callback host not configured",
                   server.get("label") or server.get("cppm_host", "?"))
        return {"status": "unknown", "message": "Callback host not set"}

    label = server.get("label") or server.get("cppm_host", "?")
    url   = f"http://{callback_host}:{callback_port}/"
    _log.debug("callback-check [%s]: probing %s", label, url)

    import socket as _sock
    import errno as _errno
    import http.server, socketserver, threading

    # Step 1 — test whether the port is currently bindable
    probe = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
    probe.setsockopt(_sock.SOL_SOCKET, _sock.SO_REUSEADDR, 1)
    try:
        probe.bind(("0.0.0.0", callback_port))
    except OSError as e:
        probe.close()
        if e.errno in (_errno.EADDRINUSE,):
            # _UPLOAD_LOCK is held for the exact duration the upload pipeline
            # binds this same port, so whether it's free right now tells us
            # which EADDRINUSE we're looking at: if we can acquire it, the
            # upload pipeline isn't running and something else (another
            # container, a leftover process) is squatting the port; if we
            # can't, this is the upload pipeline itself.
            if _UPLOAD_LOCK.acquire(blocking=False):
                _UPLOAD_LOCK.release()
                _log.error("callback-check [%s]: port %d in use (errno EADDRINUSE) by a "
                           "process other than this tool's upload pipeline", label, callback_port)
                return {"status": "error",
                        "message": f"Port {callback_port} already in use by another process"}
            _log.debug("callback-check [%s]: port %d in use — upload in progress", label, callback_port)
            return {"status": "warn",
                    "message": f"Upload in progress — callback port {callback_port} is in use"}
        _log.error("callback-check [%s]: cannot bind port %d — %s (errno %s)",
                   label, callback_port, e, e.errno)
        return {"status": "error",
                "message": f"Cannot bind port {callback_port}: {e}"}
    probe.close()
    _log.debug("callback-check [%s]: port %d is bindable", label, callback_port)

    # Step 2 — spin up a minimal HTTP server and try reaching it via the external URL.
    # Skip if an upload pipeline is already holding the port.
    if not _UPLOAD_LOCK.acquire(blocking=False):
        _log.debug("callback-check [%s]: upload in progress — skipping round-trip test", label)
        return {"status": "warn",
                "message": f"Upload in progress — callback port {callback_port} is in use"}

    class _PingHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
        def log_message(self, *_):
            pass

    class _PingServer(socketserver.TCPServer):
        allow_reuse_address = True

    httpd = None
    try:
        httpd = _PingServer(("0.0.0.0", callback_port), _PingHandler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        import requests as _req
        r = _req.get(url, timeout=4)
        if r.status_code == 200 and r.text.strip() == "ok":
            _log.debug("callback-check [%s]: round-trip OK — %s", label, url)
            return {"status": "ok", "message": f"Reachable at {url}"}
        _log.warning("callback-check [%s]: unexpected HTTP %d from %s",
                     label, r.status_code, url)
        return {"status": "warn",
                "message": f"Unexpected response HTTP {r.status_code} from {url}"}
    except Exception as exc:
        n = type(exc).__name__
        if any(k in n for k in ("ConnectionError", "ConnectTimeout", "Timeout")):
            _log.warning("callback-check [%s]: port %d bound but %s unreachable — "
                         "%s: %s — verify Docker port mapping",
                         label, callback_port, url, n, exc)
            return {"status": "warn",
                    "message": (f"Port {callback_port} open but {url} unreachable "
                                f"— check Docker port mapping")}
        _log.error("callback-check [%s]: unexpected error — %s: %s",
                   label, n, exc)
        return {"status": "error", "message": str(exc)[:100]}
    finally:
        if httpd:
            httpd.shutdown()
        _UPLOAD_LOCK.release()


def _build_health() -> dict:
    """Return cached per-server health status, refreshing if the TTL has expired.

    All CPPM and DNS checks run concurrently so latency equals the slowest
    single check rather than the sum of all checks.
    """
    now = time.time()
    with _health_lock:
        if _health_cache.get("ts", 0) + _HEALTH_TTL > now:
            return _health_cache["data"]

    servers = load_servers()

    if not servers:
        return {"servers": {}, "checked_at": datetime.datetime.now(_tz()).isoformat()}

    # Flatten into (server_id, check_type, server_dict) tasks, per target_type
    resolved_servers = [_resolve_target_fields(s) for s in servers]
    tasks = [
        (s.get("id", ""), t, s)
        for s in resolved_servers
        for t in _HEALTH_CHECKS_BY_TYPE.get(str(s.get("target_type", "clearpass") or "clearpass"),
                                             ("cppm", "dns", "callback"))
    ]
    # Keep a lookup so we can resolve server dicts when logging state changes
    sid_to_server = {s.get("id", ""): s for s in resolved_servers}

    _HEALTH_FNS = {"cppm": _check_cppm, "dns": _check_dns, "callback": _check_callback, "ssh": _check_ssh}

    from concurrent.futures import ThreadPoolExecutor, as_completed
    per_server: dict = {}
    with ThreadPoolExecutor(max_workers=max(len(tasks), 1)) as pool:
        fut_map = {}
        for sid, check_type, s in tasks:
            fn = _HEALTH_FNS[check_type]
            fut_map[pool.submit(fn, s)] = (sid, check_type)
        for fut in as_completed(fut_map):
            sid, check_type = fut_map[fut]
            per_server.setdefault(sid, {})
            try:
                per_server[sid][check_type] = fut.result()
            except Exception:
                per_server[sid][check_type] = {"status": "error", "message": "Check failed"}

    result = {
        "servers":    per_server,
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    with _health_lock:
        # Log state changes (and first-time checks) to each server's status.log
        for sid, checks in per_server.items():
            srv  = sid_to_server.get(sid)
            if not srv:
                continue
            prev = _health_prev_states.get(sid, {})
            for check_type, result_dict in checks.items():
                curr = result_dict.get("status", "unknown")
                if curr != prev.get(check_type):
                    level    = _HEALTH_LEVEL.get(curr, "INFO")
                    category = _HEALTH_CATEGORY.get(check_type, check_type.upper())
                    message  = result_dict.get("message", curr)
                    _write_server_status_log(srv, level, category, message)
            _health_prev_states[sid] = {
                ct: r.get("status", "unknown") for ct, r in checks.items()
            }
        _health_cache["data"] = result
        _health_cache["ts"]   = time.time()
    threading.Thread(target=_check_expiry_warnings, daemon=True).start()
    return result


# ── Expiry warning notifications ──────────────────────────────────────────────

_expiry_warn_last: dict = {}  # {server_id: epoch_float of last warning sent}
_EXPIRY_WARN_INTERVAL = 86_400  # re-notify at most once per day


def _check_expiry_warnings() -> None:
    """Fire cert_expiry notifications for servers below their warning threshold.

    Called from _build_health after each successful cache refresh.  Silently
    skips if notify.py is not available (outside the container).
    """
    try:
        import notify as _notify
    except ImportError:
        return

    now = time.time()
    for s in load_servers():
        sid = s.get("id", "")
        if not sid:
            continue
        notif_cfg = s.get("notifications") or {}
        threshold = int(notif_cfg.get("expiry_warning_days") or 14)
        channels  = notif_cfg.get("channels") or []
        if not any(ch.get("enabled", True) and "cert_expiry" in (ch.get("events") or [])
                   for ch in channels):
            continue  # no channels subscribed to expiry — skip cert read

        last_sent = _expiry_warn_last.get(sid, 0)
        if now - last_sent < _EXPIRY_WARN_INTERVAL:
            continue

        try:
            status = build_server_status(s)
        except Exception:
            continue

        days    = None
        certs   = status.get("certs") or {}
        targets = set(status.get("targets") or ["https_ecc", "https_rsa", "radius", "radsec"])
        cert_type_map = [
            ("ecc", {"https_ecc"}),
            ("rsa", {"https_rsa", "radius", "radsec"}),
        ]
        for cert_key, cert_targets in cert_type_map:
            if not (targets & cert_targets):
                continue  # cert type disabled in settings
            c = certs.get(cert_key) or {}
            if c.get("exists") and c.get("days_left") is not None:
                d = c["days_left"]
                days = d if days is None else min(days, d)

        if days is not None and days <= threshold:
            srv_label = server_display_name(s, sid)
            msg       = (f"[{srv_label}] Certificate for {s.get('domain', '?')} expires in "
                         f"{days} day(s). Renewal runs automatically at ≤30 days, "
                         f"but manual action may be needed.")
            _notify.send_notification(sid, "cert_expiry", msg)
            _expiry_warn_last[sid] = now  # rate-limit regardless of send errors


# ── Cert pipeline trigger ─────────────────────────────────────────────────────

_ISSUE_SCRIPT = Path("/opt/cppm/issue_cert.sh")

def _spawn_cert_pipeline(server_id: str, force: bool = False, debug: bool = False) -> None:
    """Issue one shared profile, then upload it to every associated target.

    `debug` enables verbose (DEBUG) logging for this single run only — it is
    never persisted, so it has no effect on scheduled/automatic runs.
    """
    def _run():
        if not _ISSUE_SCRIPT.exists():
            _log.warning("cert pipeline: %s not found (not in container?)", _ISSUE_SCRIPT)
            return
        env_dict = get_server_env_dict(server_id)
        if env_dict is None:
            _log.error("cert pipeline: server %s not found", server_id)
            return
        Path(env_dict["SERVER_LOG_DIR"]).mkdir(parents=True, exist_ok=True)
        env = {
            **os.environ, **env_dict,
            "FORCE_RENEW": "true" if force else "false",
            "SKIP_UPLOAD": "true",
        }
        if debug:
            env["LOG_LEVEL"] = "DEBUG"
        _log.info("cert pipeline: starting for %s (force=%s, debug=%s)", server_id, force, debug)
        try:
            rc = subprocess.run([str(_ISSUE_SCRIPT)], env=env, check=False).returncode
            _log.info("cert pipeline: finished for %s (rc=%d)", server_id, rc)
            if rc == 0:
                for member in certificate_members(env_dict["CERTIFICATE_ID"]):
                    member_env = get_server_env_dict(str(member.get("id", "")))
                    if not member_env:
                        continue
                    deploy_script = _deploy_script_for(member_env)
                    if deploy_script is None:
                        continue
                    Path(member_env["SERVER_LOG_DIR"]).mkdir(parents=True, exist_ok=True)
                    upload_env = {**os.environ, **member_env}
                    if debug:
                        upload_env["LOG_LEVEL"] = "DEBUG"
                    _log.info(
                        "cert pipeline: uploading shared profile %s to %s",
                        env_dict["CERTIFICATE_ID"], member.get("cppm_host", member.get("id")),
                    )
                    upload_rc = subprocess.run(
                        [str(deploy_script)], env=upload_env, check=False
                    ).returncode
                    if upload_rc != 0:
                        _log.error("cert pipeline: upload failed for target %s (rc=%d)", member.get("id"), upload_rc)
        except Exception as exc:
            _log.error("cert pipeline: error for %s: %s", server_id, exc)

    threading.Thread(target=_run, daemon=True).start()


# Deploy script per target_type. "clearpass" is the only implemented type
# today; this is the plug-in point future target types (New Central, Mist,
# a generic Linux target, ...) register their own deploy script against.
_DEPLOY_SCRIPTS = {
    t: Path("/opt/cppm") / spec["deploy_script"] for t, spec in TARGET_TYPES.items()
}


def _deploy_script_for(env_dict: dict) -> Path | None:
    """Return the deploy script for env_dict's TARGET_TYPE, or None if unsupported."""
    target_type = env_dict.get("TARGET_TYPE", "clearpass")
    script = _DEPLOY_SCRIPTS.get(target_type)
    if script is None:
        _log.error("deploy: no deploy script registered for target_type '%s'", target_type)
    return script

def _status_write(status_log: str, level: str, category: str, message: str) -> None:
    """Write a single status entry directly to a server's status.log."""
    try:
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        Path(status_log).parent.mkdir(parents=True, exist_ok=True)
        with open(status_log, "a") as f:
            f.write(f"{ts}\t{level}\t{category}\t{message}\n")
    except Exception as exc:
        _log.warning("status_write failed: %s", exc)


def _spawn_upload_pipeline(server_id: str, debug: bool = False) -> None:
    """Run the target's deploy script for server_id in a background daemon thread.

    `debug` enables verbose (DEBUG) logging for this single run only — it is
    never persisted, so it has no effect on scheduled/automatic uploads.
    """
    def _run():
        env_dict = get_server_env_dict(server_id)
        if env_dict is None:
            _log.error("upload pipeline: server %s not found", server_id)
            return
        deploy_script = _deploy_script_for(env_dict)
        if deploy_script is None:
            return
        if not deploy_script.exists():
            _log.warning("upload pipeline: %s not found (not in container?)", deploy_script)
            return
        Path(env_dict["SERVER_LOG_DIR"]).mkdir(parents=True, exist_ok=True)
        status_log = env_dict.get("STATUS_LOG", "")

        if not _UPLOAD_LOCK.acquire(blocking=False):
            _log.warning("upload pipeline: another upload is already running, skipping %s", server_id)
            if status_log:
                _status_write(status_log, "WARN", "UPLOAD",
                              "Upload skipped – another upload is already in progress. Try again in a moment.")
            return

        try:
            env = {**os.environ, **env_dict}
            if debug:
                env["LOG_LEVEL"] = "DEBUG"
            _log.info("upload pipeline: starting for %s (debug=%s)", server_id, debug)
            rc = subprocess.run([str(deploy_script)], env=env, check=False).returncode
            _log.info("upload pipeline: finished for %s (rc=%d)", server_id, rc)
        except Exception as exc:
            _log.error("upload pipeline: error for %s: %s", server_id, exc)
        finally:
            _UPLOAD_LOCK.release()

    threading.Thread(target=_run, daemon=True).start()


# ── Settings helpers ─────────────────────────────────────────────────────────

# DNS credential keys per provider — used both to build form fields and to
# extract only the relevant keys from the POST body.
_DNS_CRED_FIELDS: dict = {
    "cloudflare":   ["CF_Token", "CF_Account_ID", "CF_Zone_ID", "CF_Key", "CF_Email"],
    "porkbun":      ["PORKBUN_API_KEY", "PORKBUN_SECRET_API_KEY"],
    "route53":      ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_DEFAULT_REGION"],
    "digitalocean": ["DO_API_KEY"],
    "godaddy":      ["GD_Key", "GD_Secret"],
    "infoblox":     ["INFOBLOX_HOST", "INFOBLOX_USERNAME", "INFOBLOX_PASSWORD",
                     "INFOBLOX_SSL_VERIFY", "INFOBLOX_VIEW", "INFOBLOX_WAPI_VERSION"],
    "rfc2136":      ["RFC2136_NAMESERVER", "RFC2136_TSIG_KEY", "RFC2136_TSIG_SECRET",
                     "RFC2136_TSIG_ALGORITHM", "RFC2136_DNS_TIMEOUT"],
}


def _parse_identity_fields(f: dict) -> dict:
    """Parse the cert-identity fields a certificate profile shares across targets.

    Mirrors config_utils._SHARED_PROFILE_FIELDS — used by both server-form
    parsers below and by the certificate-profile editor, which posts the
    same field names via _identity_fields_html. DNS vendor credentials are
    parsed separately by _parse_dns_credential_fields, since they're no
    longer part of a certificate profile's own fields.
    """
    acme_sel    = f.get("acme_server", "letsencrypt")
    acme_server = f.get("acme_server_url", "").strip() if acme_sel == "custom" else acme_sel
    san_dns     = [f.get(f"san_dns_{i}", "").strip().lower() for i in range(1, 11)]
    fields = {
        "domain":           f.get("domain", "").strip(),
        "san_dns":          [name for name in san_dns if name],
        "acme_email":       f.get("acme_email", "").strip(),
        "acme_server":      acme_server or "letsencrypt",
        "dns_credential_id": f.get("dns_credential_id", "").strip(),
        "cert_types": [t for t in cert_slot_keys() if f.get(f"issue_{t}") == "true"]
                      or list(cert_slot_keys("clearpass")),
        "split_horizon_dns": f.get("split_horizon_dns", "") == "true",
        "split_horizon_resolvers": [r for r in re.split(r"[,\s]+", f.get("split_horizon_resolvers", "")) if r],
    }
    if acme_server == "zerossl":
        fields["eab_kid"] = f.get("EAB_KID", "").strip()
        fields["eab_hmac_key"] = f.get("EAB_HMAC_KEY", "")
    return fields


def _parse_dns_credential_fields(f: dict) -> dict:
    """Parse the DNS provider + vendor credential fields from a form POST.

    Used by the DNS Credential form's POST handler, and by
    _parse_server_form for a non-profiled server entry that's creating its
    DNS Credential inline rather than picking an existing one.
    """
    provider  = f.get("dns_provider", "cloudflare")
    cred_keys = _DNS_CRED_FIELDS.get(provider, [])
    return {
        "dns_provider":    provider,
        "dns_credentials": {k: f.get(k, "") for k in cred_keys},
    }


def _parse_ssh_server_form(f: dict) -> dict:
    """Convert POST form data into a linux_ssh server config dict.

    SSH-specific fields live under target_config (the groundwork shim's
    nesting convention for non-clearpass target types) rather than as flat
    top-level fields.
    """
    return {
        "label":          f.get("label", "").strip(),
        "target_type":    "linux_ssh",
        "certificate_id": f.get("certificate_id", "").strip(),
        **_parse_identity_fields(f),
        "target_config": {
            "ssh_host":         f.get("ssh_host", "").strip(),
            "ssh_port":         f.get("ssh_port", "22").strip() or "22",
            "ssh_user":         f.get("ssh_user", "").strip(),
            "remote_cert_dir":  f.get("remote_cert_dir", "").strip(),
            "reload_command":  f.get("reload_command", "").strip(),
            "services":        parse_services(f.get("services", "")),
            "ssh_private_key": f.get("ssh_private_key", ""),
            "ssh_password":    f.get("ssh_password", ""),
            "ssh_key_type":    linux_key_type({"ssh_key_type": f.get("ssh_key_type", "")}),
        },
    }


def _parse_server_form(f: dict) -> dict:
    """Convert POST form data into a server config dict."""
    if f.get("target_type", "clearpass") == "linux_ssh":
        return _parse_ssh_server_form(f)
    return {
        "label":                f.get("label", "").strip(),
        "target_type":          "clearpass",
        "certificate_id":       f.get("certificate_id", "").strip(),
        "cppm_host":            f.get("cppm_host", "").strip(),
        "cppm_cluster_mode":   f.get("cppm_cluster_mode", "") == "true",
        "cppm_client_id":       f.get("cppm_client_id", "").strip(),
        "cppm_client_secret":   f.get("cppm_client_secret", ""),
        "cppm_verify_ssl":      f.get("cppm_verify_ssl", "") == "true",
        "cppm_cert_passphrase": f.get("cppm_cert_passphrase", ""),
        "cppm_callback_host":   f.get("cppm_callback_host", "").strip(),
        "cppm_callback_port":   f.get("cppm_callback_port", "8765").strip() or "8765",
        **_parse_identity_fields(f),
    }


def _default_server_from_env() -> dict:
    """Return a blank server entry with only structural defaults (no env var pre-fill)."""
    return {
        "id":                   None,
        "label":                "",
        "target_type":          "clearpass",
        "certificate_id":       "",
        "cppm_host":            "",
        "cppm_cluster_mode":   False,
        "cppm_client_id":       "",
        "cppm_client_secret":   "",
        "cppm_verify_ssl":      False,
        "cppm_cert_passphrase": "",
        "cppm_callback_host":   "",
        "cppm_callback_port":   "8765",
        "domain":               "",
        "san_dns":              [],
        "acme_email":           "",
        "acme_server":          "letsencrypt",
        "dns_credential_id":    "",
        "eab_kid":              "",
        "eab_hmac_key":         "",
        "cert_types":           list(cert_slot_keys("clearpass")),
        "split_horizon_dns":    False,
        "split_horizon_resolvers": [],
        "ssh_host":             "",
        "ssh_port":             "22",
        "ssh_user":             "",
        "remote_cert_dir":      "",
        "reload_command":       "",
        "ssh_private_key":      "",
        "ssh_password":         "",
        "ssh_key_type":         "ecc",
    }


# ── Docs directory (populated in container by COPY docs/ /opt/cppm/docs/) ────

_SCRIPT_DIR = Path(__file__).parent
_DOCS_DIR   = _SCRIPT_DIR / "docs" if (_SCRIPT_DIR / "docs").exists() else _SCRIPT_DIR.parent / "docs"


def _render_md(text: str) -> str:
    """Standalone line-by-line Markdown → HTML renderer (no external deps).

    Handles: ATX headings (#–####), fenced code blocks, horizontal rules,
    blockquotes, tables, unordered/ordered lists, paragraphs, and inline
    bold/italic/code/links.
    """
    import re as _re
    import html as _html

    def _slug(s: str) -> str:
        s = s.lower()
        s = _re.sub(r"[^\w\s-]", "", s)
        s = _re.sub(r"[\s_]+", "-", s.strip())
        return s

    def _inline(s: str) -> str:
        """Apply inline transforms to an already HTML-escaped string."""
        # inline code  (must go first — content must not be further transformed)
        parts = s.split("`")
        if len(parts) > 2:
            out = []
            for i, p in enumerate(parts):
                if i % 2 == 1:
                    out.append(f"<code>{p}</code>")
                else:
                    out.append(p)
            s = "".join(out)
        # bold
        s = _re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
        # italic (single *)
        s = _re.sub(r"\*(.+?)\*", r"<em>\1</em>", s)
        # images  ![alt](src)  — must come before link pattern
        def _img_repl(m):
            alt  = _re.sub(r'[\x00-\x1f"<>]', "", m.group(1))
            src  = _re.sub(r'[\x00-\x1f"<>]', "", m.group(2))
            return f'<img src="{src}" alt="{alt}" style="max-width:100%;border-radius:0.4rem;margin:0.75rem 0;display:block">'
        s = _re.sub(r"!\[([^\]]*)\]\(([^)]+)\)", _img_repl, s)
        # links  [text](url)
        def _link_repl(m):
            txt = m.group(1)
            url = m.group(2)
            safe = _re.sub(r"[\x00-\x1f\"<>]", "", url)
            return f'<a href="{safe}" target="_blank">{txt}</a>'
        s = _re.sub(r"\[([^\]]+)\]\(([^)]+)\)", _link_repl, s)
        return s

    lines = text.splitlines()
    html_parts: list = []

    # State machine
    in_code  = False
    code_lang = ""
    code_buf: list = []
    in_table = False
    table_buf: list = []
    list_stack: list = []   # stack of ("ul"|"ol")
    para_buf: list = []

    def _flush_para():
        nonlocal para_buf
        if para_buf:
            content = _inline(" ".join(para_buf))
            html_parts.append(f"<p>{content}</p>")
            para_buf = []

    def _flush_table():
        nonlocal in_table, table_buf
        if not table_buf:
            in_table = False
            return
        rows_html = []
        header_done = False
        for i, row in enumerate(table_buf):
            # strip separator row
            cells = [c.strip() for c in row.strip("|").split("|")]
            if _re.match(r"^[\s\-|:]+$", row):
                header_done = True
                continue
            tag = "th" if not header_done else "td"
            cells_html = "".join(f"<{tag}>{_inline(_html.escape(c))}</{tag}>" for c in cells)
            rows_html.append(f"<tr>{cells_html}</tr>")
        if rows_html:
            html_parts.append(f"<table><thead>{rows_html[0]}</thead>"
                               f"<tbody>{''.join(rows_html[1:])}</tbody></table>")
        table_buf = []
        in_table = False

    def _close_lists(to_depth: int = 0):
        while len(list_stack) > to_depth:
            tag = "ul" if list_stack[-1] == "ul" else "ol"
            html_parts.append(f"</{tag}>")
            list_stack.pop()

    for raw_line in lines:
        line = raw_line.rstrip()

        # ── fenced code block ──────────────────────────────────────────────────
        if in_code:
            if line.startswith("```"):
                lang_cls = f' class="lang-{_html.escape(code_lang)}"' if code_lang else ""
                html_parts.append(f"<pre><code{lang_cls}>"
                                   + _html.escape("\n".join(code_buf))
                                   + "</code></pre>")
                code_buf = []
                in_code = False
            else:
                code_buf.append(raw_line)
            continue

        fence_m = _re.match(r"^```(\w*)$", line)
        if fence_m:
            _flush_para()
            _close_lists()
            _flush_table()
            code_lang = fence_m.group(1)
            in_code = True
            continue

        # ── table row ─────────────────────────────────────────────────────────
        if line.startswith("|"):
            _flush_para()
            _close_lists()
            in_table = True
            table_buf.append(line)
            continue
        elif in_table:
            _flush_table()

        # ── blank line ────────────────────────────────────────────────────────
        if not line.strip():
            _flush_para()
            _close_lists()
            continue

        # ── ATX heading ───────────────────────────────────────────────────────
        h_m = _re.match(r"^(#{1,4})\s+(.+)$", line)
        if h_m:
            _flush_para()
            _close_lists()
            level = len(h_m.group(1))
            text_raw = h_m.group(2)
            anchor = _slug(text_raw)
            html_parts.append(
                f'<h{level} id="{_html.escape(anchor)}">'
                f'{_inline(_html.escape(text_raw))}'
                f'</h{level}>'
            )
            continue

        # ── horizontal rule ───────────────────────────────────────────────────
        if _re.match(r"^-{3,}$", line.strip()):
            _flush_para()
            _close_lists()
            html_parts.append("<hr>")
            continue

        # ── blockquote ────────────────────────────────────────────────────────
        bq_m = _re.match(r"^>\s?(.*)", line)
        if bq_m:
            _flush_para()
            _close_lists()
            html_parts.append(f"<blockquote><p>{_inline(_html.escape(bq_m.group(1)))}</p></blockquote>")
            continue

        # ── unordered list ────────────────────────────────────────────────────
        ul_m = _re.match(r"^(\s*)[-*+]\s+(.+)$", line)
        if ul_m:
            _flush_para()
            depth = len(ul_m.group(1)) // 2 + 1
            while len(list_stack) < depth:
                html_parts.append("<ul>")
                list_stack.append("ul")
            while len(list_stack) > depth:
                tag = "ul" if list_stack[-1] == "ul" else "ol"
                html_parts.append(f"</{tag}>")
                list_stack.pop()
            if list_stack and list_stack[-1] != "ul":
                html_parts.append(f"</{list_stack[-1]}>")
                list_stack.pop()
                html_parts.append("<ul>")
                list_stack.append("ul")
            html_parts.append(f"<li>{_inline(_html.escape(ul_m.group(2)))}</li>")
            continue

        # ── ordered list ─────────────────────────────────────────────────────
        ol_m = _re.match(r"^(\s*)\d+\.\s+(.+)$", line)
        if ol_m:
            _flush_para()
            depth = len(ol_m.group(1)) // 2 + 1
            while len(list_stack) < depth:
                html_parts.append("<ol>")
                list_stack.append("ol")
            while len(list_stack) > depth:
                tag = "ul" if list_stack[-1] == "ul" else "ol"
                html_parts.append(f"</{tag}>")
                list_stack.pop()
            if list_stack and list_stack[-1] != "ol":
                html_parts.append(f"</{list_stack[-1]}>")
                list_stack.pop()
                html_parts.append("<ol>")
                list_stack.append("ol")
            html_parts.append(f"<li>{_inline(_html.escape(ol_m.group(2)))}</li>")
            continue

        # ── paragraph text ────────────────────────────────────────────────────
        _close_lists()
        para_buf.append(line)

    # Flush any remaining state
    _flush_para()
    _close_lists()
    _flush_table()
    if in_code and code_buf:
        html_parts.append("<pre><code>" + _html.escape("\n".join(code_buf)) + "</code></pre>")

    return "\n".join(html_parts)


# ── Help doc registry ─────────────────────────────────────────────────────────

_HELP_DOCS = [
    ("initial-setup",    "Initial Setup",       "01-initial-setup.md"),
    ("how-it-works",     "How It Works",        "02-how-it-works.md"),
    ("monitoring",       "Monitoring",           "03-monitoring.md"),
    ("maintenance",      "Maintenance",          "04-maintenance.md"),
    ("troubleshooting",  "Troubleshooting",      "05-troubleshooting.md"),
    ("script-reference", "Script Reference",     "06-script-reference.md"),
    ("quick-reference",  "Quick Reference",      "07-quick-reference.md"),
    ("traefik",          "HTTPS with Traefik",   "08-traefik.md"),
    ("linux-ssh-target", "Linux SSH Target",     "10-linux-ssh-target.md"),
]

_HELP_DESC = {
    "initial-setup":    "Step-by-step guide for deploying the container and creating your first server configuration.",
    "how-it-works":     "Architecture overview: how DNS-01 challenges, certificate issuance, and ClearPass uploads fit together.",
    "monitoring":       "Understanding the status dashboard, health checks, and activity logs.",
    "maintenance":      "Routine tasks — renewing credentials, updating DNS providers, and managing certificate files.",
    "troubleshooting":  "Common error messages, diagnostics, and fixes for ACME, DNS, callback, and upload failures.",
    "script-reference": "Reference for all included shell scripts and Python CLIs (cppm-servers, cppm-users, etc.).",
    "quick-reference":  "At-a-glance cheatsheet: ports, paths, environment variables, and key commands.",
    "traefik":          "Enable HTTPS for the web UI using Traefik as a reverse proxy with automatic Let's Encrypt certificates.",
    "linux-ssh-target": "Deploy certificates to any Linux server over SSH — setup, deploy-key best practices, and target-side examples.",
}


def _help_index_page(username: str = "") -> str:
    cards = []
    for slug, title, _ in _HELP_DOCS:
        desc = _HELP_DESC.get(slug, "")
        cards.append(
            f'<a href="/help/{slug}" style="text-decoration:none">'
            f'<div class="card" style="display:flex;flex-direction:column;gap:0.35rem;'
            f'transition:border-color .15s;border-color:var(--border)" '
            f'onmouseover="this.style.borderColor=\'var(--accent)\'" '
            f'onmouseout="this.style.borderColor=\'var(--border)\'">'
            f'<div style="font-size:0.9rem;font-weight:600;color:var(--accent)">{_esc(title)}</div>'
            f'<div style="font-size:0.8rem;color:var(--muted)">{_esc(desc)}</div>'
            f'</div></a>'
        )
    grid = '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:1rem">' + "".join(cards) + "</div>"
    body = f"""
<div class="app">
  <div class="page-hdr">
    <span class="page-title">Documentation</span>
  </div>
  <div class="card" style="margin-bottom:1.25rem">
    <div class="card-title">Reference Guides</div>
    <p style="font-size:0.82rem;color:var(--muted);margin-bottom:1rem">
      Complete documentation for ACME Certificate Manager.
      Select a topic to read it inline.
    </p>
    {grid}
  </div>
</div>"""
    return _base("Documentation", body, nav_user=username, active="help", show_nav=True)


def _help_doc_page(slug: str, username: str = "") -> tuple:
    """Render a single help document. Returns (html, status_code)."""
    entry = next((e for e in _HELP_DOCS if e[0] == slug), None)
    if entry is None:
        body = """
<div class="app">
  <div class="page-hdr"><span class="page-title">Not Found</span></div>
  <div class="card">
    <p style="color:var(--muted)">Documentation page not found.
    <a href="/help" style="color:var(--accent)">Back to documentation index.</a></p>
  </div>
</div>"""
        return _base("Not Found", body, nav_user=username, active="help", show_nav=True), 404

    _, title, filename = entry
    doc_path = _DOCS_DIR / filename
    try:
        md_text = doc_path.read_text(encoding="utf-8")
    except OSError:
        md_text = f"*Documentation file `{filename}` not found on disk.*"

    content_html = _render_md(md_text)

    # Sidebar
    sidebar_links = []
    for s, t, _ in _HELP_DOCS:
        active_cls = ' style="color:var(--accent);font-weight:600"' if s == slug else ""
        sidebar_links.append(
            f'<li><a href="/help/{s}" class="nav-link{" active" if s == slug else ""}"{active_cls}>{_esc(t)}</a></li>'
        )
    sidebar = (
        '<nav class="help-sidebar">'
        '<div class="card-title" style="padding:0.75rem 1rem 0.5rem">Contents</div>'
        '<ul style="list-style:none;padding:0 0 1rem">' + "".join(sidebar_links) + "</ul>"
        '</nav>'
    )

    body = f"""
<div class="app" style="max-width:1100px">
  <div style="margin-bottom:1rem">
    <a href="/help" class="btn btn-ghost">&#8592; Documentation</a>
  </div>
  <div style="display:flex;gap:1.5rem;align-items:flex-start">
    {sidebar}
    <div class="help-content">
      <h1 style="font-size:1.25rem;font-weight:700;margin-bottom:1rem;color:var(--text)">{_esc(title)}</h1>
      {content_html}
    </div>
  </div>
</div>"""
    return _base(title, body, nav_user=username, active="help", show_nav=True), 200


# ── Inline help toggle helper ─────────────────────────────────────────────────

def _help_toggle(field_id: str, html_content: str) -> str:
    """Return a ? button and hidden help panel for a form field."""
    return (
        f'<button type="button" class="help-icon" '
        f'onclick="toggleHelp(\'{field_id}\')" aria-label="Help">?</button>'
        f'<div id="help-{field_id}" class="help-block" style="display:none">'
        f'{html_content}'
        f'</div>'
    )


# ── Shared CSS ────────────────────────────────────────────────────────────────

_CSS = """
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#0f172a;--card:#1e293b;--border:#334155;--border2:#475569;
  --accent:#38bdf8;--ok:#22c55e;--warn:#f59e0b;--danger:#ef4444;--info:#818cf8;
  --text:#e2e8f0;--muted:#94a3b8;--subtle:#64748b;
  --radius:0.75rem;--shadow:0 4px 24px rgba(0,0,0,.4);
}
body{background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,sans-serif;font-size:14px;line-height:1.6;min-height:100vh}

/* ── Navigation ── */
.nav{display:flex;align-items:center;justify-content:space-between;padding:0.6rem 1.5rem;background:#0d1526;border-bottom:1px solid var(--border)}
.nav-brand{font-size:0.9rem;font-weight:700;color:var(--accent)}
.nav-links{display:flex;align-items:center;gap:0.25rem}
.nav-link{padding:0.3rem 0.75rem;border-radius:0.4rem;font-size:0.8rem;color:var(--muted);text-decoration:none;transition:all .15s}
.nav-link:hover{color:var(--text);background:rgba(255,255,255,.06)}
.nav-link.active{color:var(--text);background:rgba(56,189,248,.1)}
.nav-sep{width:1px;height:16px;background:var(--border);margin:0 0.25rem}
.nav-user{font-size:0.78rem;color:var(--subtle);padding:0.3rem 0.5rem}
.nav-logout{color:var(--muted)}
.subtabs{display:flex;gap:0.25rem;border-bottom:1px solid var(--border);margin-bottom:1rem}
.subtab{padding:0.5rem 0.9rem;font-size:0.82rem;color:var(--muted);text-decoration:none;border-bottom:2px solid transparent;margin-bottom:-1px}
.subtab:hover{color:var(--text)}
.subtab.active{color:var(--text);border-bottom-color:var(--accent)}

/* ── Dashboard layout ── */
.app{max-width:1200px;margin:0 auto;padding:1.5rem}
.hdr{display:flex;align-items:center;justify-content:space-between;margin-bottom:1.5rem;padding:1rem 1.5rem;background:var(--card);border-radius:var(--radius);border:1px solid var(--border);box-shadow:var(--shadow)}
.hdr-left{display:flex;align-items:center;gap:1rem}
.hdr-logo{font-size:1rem;font-weight:700;color:var(--accent);letter-spacing:-.01em}
.hdr-domain{font-size:0.8rem;color:var(--muted);font-family:monospace;background:rgba(56,189,248,.08);padding:0.15rem 0.5rem;border-radius:4px;border:1px solid rgba(56,189,248,.15)}
.hdr-right{display:flex;align-items:center;gap:0.6rem;font-size:0.78rem;color:var(--subtle)}
@keyframes spin{to{transform:rotate(360deg)}}
.pulse{display:inline-block;font-size:0.95rem;line-height:1;color:var(--subtle);cursor:default;user-select:none;transition:color .2s}
.pulse.active{color:var(--accent);animation:spin 0.7s linear}
.grid-2{display:grid;grid-template-columns:repeat(2,1fr);gap:1rem;margin-bottom:1rem}
@media(max-width:700px){.grid-2{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);padding:1.25rem;box-shadow:var(--shadow)}
.card-title{font-size:0.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.1em;color:var(--muted);margin-bottom:0.85rem}
.cert-card{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);padding:1.25rem;box-shadow:var(--shadow);border-left:3px solid var(--subtle);transition:border-color .3s}
.cert-card.ok{border-left-color:var(--ok)}.cert-card.warn{border-left-color:var(--warn)}.cert-card.danger{border-left-color:var(--danger)}
.cert-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:1rem}
.cert-title{font-size:0.85rem;font-weight:600}
.badge{font-size:0.68rem;padding:0.18rem 0.55rem;border-radius:999px;font-weight:600}
.badge-ok{background:rgba(34,197,94,.15);color:var(--ok)}.badge-warn{background:rgba(245,158,11,.15);color:var(--warn)}.badge-danger{background:rgba(239,68,68,.15);color:var(--danger)}.badge-none{background:rgba(100,116,139,.12);color:var(--subtle)}.badge-syncing{background:rgba(129,140,248,.15);color:var(--info)}
.days-num{font-size:2.8rem;font-weight:800;line-height:1;letter-spacing:-.03em}
.days-num.ok{color:var(--ok)}.days-num.warn{color:var(--warn)}.days-num.danger{color:var(--danger)}.days-num.none{color:var(--subtle)}
.days-label{font-size:0.72rem;color:var(--muted);margin-top:0.1rem}
.meta{margin-top:0.85rem;display:flex;flex-direction:column;gap:0.28rem}
.row{display:flex;gap:0.5rem;font-size:0.78rem}
.row .lbl{color:var(--muted);min-width:68px;flex-shrink:0}
.row .val{font-family:monospace;font-size:0.75rem;word-break:break-all}
.actions{margin-top:1rem}
.btn{display:inline-flex;align-items:center;gap:0.35rem;padding:0.38rem 0.85rem;border-radius:0.4rem;font-size:0.78rem;font-weight:500;border:none;cursor:pointer;transition:all .15s}
.btn-primary{background:rgba(56,189,248,.12);color:var(--accent);border:1px solid rgba(56,189,248,.25)}
.btn-primary:hover{background:rgba(56,189,248,.22)}
.btn-ghost{background:transparent;color:var(--muted);border:1px solid var(--border2)}
.btn-ghost:hover{color:var(--text);border-color:var(--muted)}
.btn-danger{background:rgba(239,68,68,.1);color:var(--danger);border:1px solid rgba(239,68,68,.25)}
.btn-danger:hover{background:rgba(239,68,68,.2)}
.btn-warn{background:rgba(245,158,11,.1);color:var(--warn);border:1px solid rgba(245,158,11,.25)}
.btn-warn:hover{background:rgba(245,158,11,.2)}
.action-menu{display:none;position:fixed;z-index:30;min-width:13rem;padding:0.3rem;background:var(--card);border:1px solid var(--border2);border-radius:6px;box-shadow:0 6px 18px rgba(0,0,0,.35);text-align:left}
.action-item{display:block;width:100%;padding:0.45rem 0.6rem;background:none;border:none;border-radius:0.3rem;color:var(--warn);font-size:0.78rem;font-weight:500;text-align:left;white-space:nowrap;cursor:pointer}
.action-item:hover{background:rgba(245,158,11,.12)}
.action-note{padding:0 0.6rem 0.4rem;font-size:0.7rem;color:var(--muted)}
.action-debug{display:flex;align-items:center;gap:0.4rem;margin-top:0.3rem;padding:0.5rem 0.6rem 0.25rem;border-top:1px solid var(--border);font-size:0.78rem;color:var(--text);cursor:pointer}
.big-val{font-size:1.6rem;font-weight:700;color:var(--accent);line-height:1}
.sub-val{font-size:0.78rem;color:var(--muted);margin-top:0.2rem;margin-bottom:0.85rem}
.log-card{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);padding:1.25rem;box-shadow:var(--shadow)}
.log-hdr{display:flex;align-items:center;justify-content:space-between;margin-bottom:0.75rem;gap:0.5rem}
.log-tabs{display:flex;gap:0.25rem;flex:1;flex-wrap:wrap}
.log-tab{padding:0.28rem 0.7rem;font-size:0.74rem;font-weight:500;color:var(--muted);cursor:pointer;border:1px solid var(--border);border-radius:0.35rem;background:transparent;white-space:nowrap}
.log-tab:hover:not(.active){color:var(--text);border-color:var(--border2)}
.log-tab.active{color:var(--accent);background:rgba(56,189,248,.08);border-color:rgba(56,189,248,.3)}
.log-count{font-size:0.72rem;color:var(--subtle);white-space:nowrap}
.raw-log{font-family:monospace;font-size:0.71rem;line-height:1.55;color:var(--muted);white-space:pre-wrap;word-break:break-all;max-height:440px;overflow-y:auto;padding:0.1rem 0}
.raw-log-wrap{position:relative}
.raw-log-toolbar{display:flex;align-items:center;justify-content:space-between;margin-bottom:0.5rem}
.raw-log-hint{font-size:0.68rem;color:var(--subtle);font-style:italic}
.log-table{width:100%;border-collapse:collapse}
.log-table tr:hover td{background:rgba(255,255,255,.025)}
.log-table td{padding:0.32rem 0.5rem;border-bottom:1px solid rgba(51,65,85,.5);vertical-align:top}
.log-table td.ts{white-space:nowrap;color:var(--muted);font-family:monospace;font-size:0.72rem;padding-right:0.75rem}
.log-table td.lvl-cell{white-space:nowrap;width:64px}
.log-table td.cat{white-space:nowrap;color:var(--subtle);font-size:0.72rem;padding-right:0.75rem}
.log-table td.msg{color:var(--text);font-size:0.78rem}
.lvl{display:inline-block;padding:0.08rem 0.4rem;border-radius:3px;font-size:0.68rem;font-weight:600}
.lvl-ok{background:rgba(34,197,94,.13);color:var(--ok)}.lvl-warn{background:rgba(245,158,11,.13);color:var(--warn)}.lvl-failed{background:rgba(239,68,68,.13);color:var(--danger)}.lvl-info{background:rgba(129,140,248,.13);color:var(--info)}
.overlay{position:fixed;inset:0;background:rgba(0,0,0,.72);z-index:200;display:none;align-items:center;justify-content:center;padding:1rem}
.overlay.open{display:flex}
.modal{background:var(--card);border:1px solid var(--border2);border-radius:var(--radius);width:100%;max-width:680px;max-height:90vh;overflow-y:auto;box-shadow:0 24px 64px rgba(0,0,0,.7)}
.modal-hdr{display:flex;align-items:center;justify-content:space-between;padding:1rem 1.25rem;border-bottom:1px solid var(--border);position:sticky;top:0;background:var(--card);z-index:1}
.modal-title{font-size:0.9rem;font-weight:600}
.modal-x{background:none;border:none;color:var(--muted);font-size:1.1rem;cursor:pointer;line-height:1;padding:0.25rem}
.modal-x:hover{color:var(--text)}
.modal-body{padding:1.25rem}
.detail-grid{display:grid;grid-template-columns:auto 1fr;gap:0.38rem 1rem;font-size:0.82rem;align-items:baseline}
.detail-grid .dl{color:var(--muted);white-space:nowrap}
.detail-grid .dv{font-family:monospace;font-size:0.78rem;word-break:break-all}
.pem-section{margin-top:1.25rem}
.pem-hdr{font-size:0.72rem;color:var(--muted);margin-bottom:0.4rem;display:flex;align-items:center;justify-content:space-between}
.pem-pre{background:#0a0f1a;border:1px solid var(--border);border-radius:0.4rem;padding:0.75rem;font-family:monospace;font-size:0.68rem;overflow-x:auto;white-space:pre;color:var(--muted);max-height:280px;overflow-y:auto;line-height:1.5}
.empty{text-align:center;padding:2.5rem;color:var(--subtle);font-size:0.85rem}

/* ── Auth pages (login / setup) ── */
.auth-wrap{display:flex;align-items:center;justify-content:center;min-height:100vh;padding:1rem}
.auth-card{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);padding:2rem 2.5rem;width:100%;max-width:400px;box-shadow:0 8px 40px rgba(0,0,0,.5)}
.auth-logo{font-size:1rem;font-weight:700;color:var(--accent);margin-bottom:1.5rem}
.auth-title{font-size:1.2rem;font-weight:600;margin-bottom:0.5rem}
.auth-desc{font-size:0.82rem;color:var(--muted);margin-bottom:1.25rem;line-height:1.5}
.field{margin-bottom:1rem}
.field label{display:block;font-size:0.78rem;font-weight:500;color:var(--muted);margin-bottom:0.35rem}
.field label .hint{font-weight:400;color:var(--subtle)}
.field input{width:100%;background:#0f172a;border:1px solid var(--border2);border-radius:0.4rem;padding:0.5rem 0.75rem;color:var(--text);font-size:0.85rem;outline:none;transition:border-color .15s}
.field input::placeholder,.field textarea::placeholder{color:var(--subtle);font-style:italic;opacity:1}
.field input:focus{border-color:var(--accent)}
.btn-submit{width:100%;padding:0.55rem;background:var(--accent);color:#0f172a;border:none;border-radius:0.4rem;font-size:0.9rem;font-weight:600;cursor:pointer;margin-top:0.5rem;transition:opacity .15s}
.btn-submit:hover{opacity:.9}
.flash{padding:0.6rem 0.9rem;border-radius:0.4rem;font-size:0.8rem;margin-bottom:1rem}
.flash-err{background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.3);color:var(--danger)}
.flash-ok{background:rgba(34,197,94,.1);border:1px solid rgba(34,197,94,.3);color:var(--ok)}
.flash-warn{background:rgba(234,179,8,.1);border:1px solid rgba(234,179,8,.3);color:#92400e}
.auth-cli{margin-top:1.5rem;padding-top:1rem;border-top:1px solid var(--border);font-size:0.72rem;color:var(--subtle)}
.auth-cli code{display:block;margin-top:0.35rem;font-family:monospace;background:#0a0f1a;padding:0.35rem 0.5rem;border-radius:3px;color:var(--muted);word-break:break-all}

/* ── User management page ── */
.page-hdr{display:flex;align-items:baseline;justify-content:space-between;margin-bottom:1.25rem}
.page-title{font-size:1rem;font-weight:600}
.user-table{width:100%;border-collapse:collapse}
.user-table th{text-align:left;font-size:0.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);padding:0.4rem 0.5rem;border-bottom:1px solid var(--border)}
.user-table td{padding:0.5rem 0.5rem;border-bottom:1px solid rgba(51,65,85,.4);font-size:0.82rem;vertical-align:middle}
.user-table td.you{color:var(--muted);font-size:0.72rem}
.form-row{display:flex;gap:0.5rem;align-items:flex-end}
.form-row .field{flex:1;margin-bottom:0}
.form-row .btn{flex-shrink:0;height:2.1rem}
.form-inline input{width:100%;background:#0f172a;border:1px solid var(--border2);border-radius:0.4rem;padding:0.4rem 0.6rem;color:var(--text);font-size:0.8rem;outline:none}
.form-inline input:focus{border-color:var(--accent)}

/* ── Settings page ── */
.settings-table{width:100%;border-collapse:collapse}
.settings-table th{text-align:left;font-size:0.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);padding:0.4rem 0.5rem;border-bottom:1px solid var(--border)}
.settings-table td{padding:0.6rem 0.5rem;border-bottom:1px solid rgba(51,65,85,.4);font-size:0.82rem;vertical-align:middle}
.form-section-title{font-size:0.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.1em;color:var(--muted);margin-bottom:0.85rem;padding-bottom:0.4rem;border-bottom:1px solid var(--border)}
.form-2col{display:grid;grid-template-columns:1fr 1fr;gap:0 1rem}
@media(max-width:640px){.form-2col{grid-template-columns:1fr}}
.field select{width:100%;background:#0f172a;border:1px solid var(--border2);border-radius:0.4rem;padding:0.4rem 0.6rem;color:var(--text);font-size:0.85rem;outline:none;transition:border-color .15s}
.field select:focus{border-color:var(--accent)}

/* ── Overview table ── */
.overview-table{width:100%;border-collapse:collapse}
.overview-table th{text-align:left;font-size:0.68rem;font-weight:600;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);padding:0.6rem 0.85rem;border-bottom:2px solid var(--border)}
.overview-table td{padding:0.75rem 0.85rem;border-bottom:1px solid rgba(51,65,85,.4);vertical-align:middle}
.server-row{cursor:pointer;transition:background .12s}
.server-row:hover td{background:rgba(255,255,255,.022)}
.srv-label{font-weight:600;font-size:0.85rem;margin-bottom:0.18rem}
.svc-tags{display:flex;flex-wrap:wrap;gap:0.25rem;margin-top:0.3rem}
.svc-tag{font-size:0.65rem;padding:0.05rem 0.4rem;border:1px solid var(--border2,var(--border));border-radius:999px;color:var(--muted);white-space:nowrap}
.srv-host{font-family:monospace;font-size:0.75rem;color:var(--muted);display:flex;align-items:center;gap:0.3rem}
.mini-cert{border-left:3px solid var(--subtle);padding:0.22rem 0.4rem;border-radius:0 0.3rem 0.3rem 0;display:inline-block;min-width:70px}
.mini-cert.ok{border-left-color:var(--ok)}.mini-cert.warn{border-left-color:var(--warn)}.mini-cert.danger{border-left-color:var(--danger)}.mini-cert.none{border-left-color:var(--subtle)}
.mini-days{font-size:1.2rem;font-weight:800;line-height:1;letter-spacing:-.02em}
.mini-days.ok{color:var(--ok)}.mini-days.warn{color:var(--warn)}.mini-days.danger{color:var(--danger)}.mini-days.none{color:var(--subtle)}
.mini-label{font-size:0.6rem;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;margin-top:0.1rem}
.mini-exp{font-size:0.62rem;color:var(--subtle);margin-top:0.1rem}
.mini-svc{font-size:0.6rem;color:var(--muted);background:rgba(148,163,184,.08);border-radius:3px;padding:0.05rem 0.3rem;margin-top:0.2rem;display:inline-block;border:1px solid rgba(148,163,184,.15)}
.cert-badges{display:flex;flex-wrap:wrap;gap:0.3rem}
.cert-badges .mini-cert{min-width:70px}
.sched-next{font-size:1.05rem;font-weight:700;color:var(--accent);line-height:1}
.sched-label{font-size:0.68rem;color:var(--muted);margin-top:0.15rem}
.sched-sub{font-size:0.65rem;color:var(--subtle);margin-top:0.1rem}
.cluster-row td{padding:0 0.85rem 0.85rem;border-bottom:1px solid rgba(51,65,85,.4)}
.cluster-nodes-inline{display:flex;flex-direction:column;align-items:flex-start;gap:0.4rem}
.cluster-lbl{font-size:0.62rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:var(--subtle)}
.cluster-node-chip{display:flex;align-items:center;flex-wrap:wrap;gap:0.35rem;background:rgba(148,163,184,.06);border:1px solid rgba(148,163,184,.15);border-radius:0.4rem;padding:0.3rem 0.55rem}
.cluster-node-name{font-family:monospace;font-size:0.72rem;color:var(--text)}
.cluster-node-ip{font-weight:400;color:var(--subtle)}
@media(max-width:700px){.overview-table th:nth-child(4),.overview-table td:nth-child(4){display:none}}

/* ── Status dots (health indicators) ── */
.sdot{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:0.3rem;vertical-align:middle;flex-shrink:0;cursor:default;position:relative}
.sdot::after{content:attr(data-tooltip);position:absolute;bottom:calc(100% + 7px);left:50%;transform:translateX(-50%);background:var(--card);color:var(--text);padding:0.3rem 0.6rem;border-radius:0.35rem;font-size:0.7rem;font-family:system-ui,-apple-system,sans-serif;font-weight:400;white-space:nowrap;pointer-events:none;border:1px solid var(--border2);opacity:0;transition:opacity .15s;z-index:200}
.sdot:hover::after{opacity:1}
.sdot.ok{background:var(--ok);box-shadow:0 0 0 2px rgba(34,197,94,.2)}
.sdot.warn{background:var(--warn);box-shadow:0 0 0 2px rgba(245,158,11,.2)}
.sdot.error{background:var(--danger);box-shadow:0 0 0 2px rgba(239,68,68,.2)}
.sdot.unknown,.sdot.checking{background:var(--subtle)}
@keyframes sdot-pulse{0%,100%{opacity:.55}50%{opacity:1}}
.sdot.checking{animation:sdot-pulse 1.2s ease-in-out infinite}

/* ── Notification pages ── */
.ch-type{display:inline-block;padding:0.1rem 0.45rem;border-radius:3px;font-size:0.68rem;font-weight:600;text-transform:uppercase;letter-spacing:.04em}
.ch-type-slack{background:rgba(74,21,75,.25);color:#e879f9}
.ch-type-discord{background:rgba(88,101,242,.2);color:#818cf8}
.ch-type-teams{background:rgba(0,120,212,.15);color:#60a5fa}
.ch-type-webhook{background:rgba(56,189,248,.1);color:var(--accent)}
.ch-type-email{background:rgba(34,197,94,.1);color:var(--ok)}
.events-grid{display:flex;flex-wrap:wrap;gap:0.4rem 1.2rem;margin-top:0.3rem}
.events-grid label{display:flex;align-items:center;gap:0.35rem;font-size:0.8rem;color:var(--text);cursor:pointer}
.events-grid input[type=checkbox]{accent-color:var(--accent);width:13px;height:13px}
.ch-fields{display:none}.ch-fields.active{display:block}

/* ── Help system ── */
.help-icon{display:inline-flex;align-items:center;justify-content:center;width:16px;height:16px;border-radius:50%;background:var(--border2);color:var(--muted);font-size:0.65rem;font-weight:700;border:none;cursor:pointer;vertical-align:middle;margin-left:0.3rem;line-height:1;transition:background .15s,color .15s;flex-shrink:0}
.help-icon:hover{background:var(--accent);color:#0f172a}
.help-block{margin-top:0.4rem;padding:0.55rem 0.75rem;border-left:3px solid var(--accent);background:rgba(56,189,248,.06);border-radius:0 0.4rem 0.4rem 0;font-size:0.8rem;color:var(--muted);line-height:1.55}
.help-sidebar{min-width:180px;border-right:1px solid var(--border);margin-right:0;padding-right:0;flex-shrink:0}
.help-sidebar ul li{padding:0}
.help-sidebar .nav-link{display:block;padding:0.3rem 1rem;font-size:0.82rem;border-radius:0}
.help-content{flex:1;padding:0 1rem 2rem;min-width:0}
.help-content h2{font-size:1.05rem;font-weight:600;color:var(--text);margin:1.5rem 0 0.5rem;padding-bottom:0.35rem;border-bottom:1px solid var(--border)}
.help-content h3{font-size:0.95rem;font-weight:600;color:var(--text);margin:1.25rem 0 0.4rem}
.help-content h4{font-size:0.88rem;font-weight:600;color:var(--muted);margin:1rem 0 0.35rem}
.help-content p{margin:0.5rem 0;font-size:0.85rem;color:var(--muted);line-height:1.65}
.help-content pre{background:#0a0f1a;border:1px solid var(--border);border-radius:0.4rem;padding:0.75rem;font-family:monospace;font-size:0.75rem;overflow-x:auto;white-space:pre;color:var(--muted);margin:0.75rem 0;line-height:1.5}
.help-content code{font-family:monospace;font-size:0.8em;background:rgba(56,189,248,.08);padding:0.1em 0.35em;border-radius:3px;color:var(--accent)}
.help-content pre code{background:none;padding:0;color:var(--muted);font-size:1em}
.help-content table{width:100%;border-collapse:collapse;margin:0.75rem 0;font-size:0.82rem}
.help-content table th,.help-content table td{padding:0.4rem 0.65rem;border:1px solid var(--border);text-align:left;color:var(--muted)}
.help-content table th{background:rgba(255,255,255,.04);color:var(--text);font-weight:600}
.help-content blockquote{border-left:3px solid var(--accent);margin:0.75rem 0;padding:0.5rem 0.75rem;background:rgba(56,189,248,.05);border-radius:0 0.35rem 0.35rem 0}
.help-content blockquote p{margin:0;color:var(--muted)}
.help-content ul,.help-content ol{padding-left:1.5rem;margin:0.5rem 0;color:var(--muted);font-size:0.85rem;line-height:1.65}
.help-content li{margin:0.2rem 0}
.help-content hr{border:none;border-top:1px solid var(--border);margin:1.25rem 0}
.help-content a{color:var(--accent)}
.help-content a:hover{opacity:.8}
"""


# ── Page builders ─────────────────────────────────────────────────────────────

def _esc(s: str) -> str:
    return (str(s)
            .replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def _confirm_attr(message: str) -> str:
    """Value for a double-quoted onsubmit="..." attribute that asks `message`.

    json.dumps makes a valid JS string literal whatever the message contains;
    _esc then makes it safe inside the HTML attribute. Pass raw (unescaped) text.
    """
    return _esc(f"return confirm({json.dumps(message)})")


def _nav(username: str = "", active: str = "dashboard") -> str:
    """
    Navigation bar rendered server-side.

    username = ""  and no users configured → Setup button (first-time)
    username = ""  and users exist          → Sign In button (public view)
    username = "<user>"                     → full authenticated nav
    """
    def _link(href, label, key):
        cls = " active" if active == key else ""
        return f'<a href="{href}" class="nav-link{cls}">{label}</a>'

    if username:
        traefik_cfg = get_traefik_config()
        t_dot = (
            '<span id="nav-traefik-dot" style="display:inline-block;width:7px;height:7px;'
            'border-radius:50%;background:var(--muted);margin-left:5px;vertical-align:middle'
            ';transition:background 0.4s"></span>'
            if traefik_cfg.get("enabled") else ""
        )
        right = (
            _link("/", "Dashboard", "dashboard")
            + _link("/settings", "Servers", "settings")
            + _link("/settings/profiles", "Profiles", "profiles")
            + _link("/settings/traefik", f"Traefik{t_dot}", "traefik")
            + _link("/admin/users", "Users", "users")
            + _link("/help", "Help", "help")
            + '<span class="nav-sep"></span>'
            + f'<span class="nav-user">{_esc(username)}</span>'
            + '<a href="/logout" class="nav-link nav-logout">Sign&nbsp;Out</a>'
        )
    elif needs_setup():
        right = '<a href="/setup" class="nav-link">Setup</a><a href="/help" class="nav-link">Help</a>'
    else:
        right = '<a href="/login" class="nav-link">Sign In</a><a href="/help" class="nav-link">Help</a>'

    return f"""<nav class="nav">
  <span class="nav-brand">ACME Certificate Manager</span>
  <div class="nav-links">{right}</div>
</nav>"""


def _base(title: str, body: str, nav_user: str = "", active: str = "",
          show_nav: bool = False) -> str:
    # show_nav=True renders the nav bar.  nav_user="" produces the public nav
    # (Sign In or Setup link); a non-empty nav_user produces the authenticated nav.
    # Login and setup pages pass show_nav=False (default) to omit the nav entirely.
    nav = _nav(nav_user, active) if show_nav else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_esc(title)} — ACME Certificate Manager</title>
<style>{_CSS}</style>
</head>
<body>
{nav}
{body}
<footer style="text-align:center;padding:1.5rem 1rem;font-size:0.68rem;color:var(--subtle)">
  ACME Certificate Manager v{_esc(_APP_VERSION)} &nbsp;·&nbsp; build {_esc(_APP_BUILD)}
</footer>
<script>
(function(){{
  function _pnd(){{
    fetch('/api/traefik/status').then(function(r){{return r.json();}}).then(function(d){{
      var dot=document.getElementById('nav-traefik-dot');
      if(!dot)return;
      dot.style.background=d.status==='ok'?'#22c55e':d.status==='cert_pending'?'#f59e0b':'#ef4444';
    }}).catch(function(){{}});
  }}
  if(document.getElementById('nav-traefik-dot')){{_pnd();setInterval(_pnd,30000);}}
}})();
function toggleHelp(id){{
  var el=document.getElementById('help-'+id);
  if(el)el.style.display=el.style.display==='none'?'':'none';
}}
</script>
</body>
</html>"""


def _login_page(error: str = "", username_val: str = "") -> str:
    err_html = f'<div class="flash flash-err">{_esc(error)}</div>' if error else ""
    return _base("Sign In", f"""
<div class="auth-wrap">
  <div class="auth-card">
    <div class="auth-logo">ACME Certificate Manager</div>
    <h1 class="auth-title">Sign In</h1>
    {err_html}
    <form method="POST" action="/login">
      <div class="field">
        <label>Username</label>
        <input type="text" name="username" value="{_esc(username_val)}"
               autocomplete="username" autofocus required>
      </div>
      <div class="field">
        <label>Password</label>
        <input type="password" name="password"
               autocomplete="current-password" required>
      </div>
      <button type="submit" class="btn-submit">Sign In</button>
    </form>
  </div>
</div>""")


def _setup_page(error: str = "") -> str:
    err_html = f'<div class="flash flash-err">{_esc(error)}</div>' if error else ""
    cli_cmd  = "docker exec -it cppm-acme-cert-manager cppm-users add admin"
    return _base("First-Time Setup", f"""
<div class="auth-wrap">
  <div class="auth-card">
    <div class="auth-logo">ACME Certificate Manager</div>
    <h1 class="auth-title">First-Time Setup</h1>
    <p class="auth-desc">No admin users are configured yet. Create the initial
    administrator account to secure access to this interface.</p>
    {err_html}
    <form method="POST" action="/setup">
      <div class="field">
        <label>Username</label>
        <input type="text" name="username" autocomplete="username" autofocus
               pattern="[a-zA-Z0-9_-]{{1,64}}" title="Letters, digits, hyphens, underscores" required>
      </div>
      <div class="field">
        <label>Password <span class="hint">(min 8 characters)</span></label>
        <input type="password" name="password" autocomplete="new-password"
               minlength="8" required>
      </div>
      <div class="field">
        <label>Confirm Password</label>
        <input type="password" name="confirm" autocomplete="new-password" required>
      </div>
      <button type="submit" class="btn-submit">Create Admin Account</button>
    </form>
    <div class="auth-cli">
      Or create the first user from the CLI:
      <code>{_esc(cli_cmd)}</code>
    </div>
  </div>
</div>""")


def _traefik_probe(host: str) -> dict:
    """TCP + TLS probe of the Traefik HTTPS endpoint. Returns status dict."""
    import socket, ssl as _ssl
    result: dict = {"host": host, "tcp": False, "tls": False, "status": "down", "detail": ""}
    try:
        with socket.create_connection((host, 443), timeout=4):
            result["tcp"] = True
    except Exception as exc:
        result["detail"] = f"Port 443 not reachable — run the compose command to start Traefik ({exc})"
        return result
    try:
        ctx = _ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=4) as raw:
            with ctx.wrap_socket(raw, server_hostname=host):
                result["tls"] = True
                result["status"] = "ok"
    except _ssl.SSLCertVerificationError:
        result["status"] = "cert_pending"
        result["detail"] = "Traefik is running — Let's Encrypt certificate is being issued (may take a minute)"
    except Exception as exc:
        result["detail"] = str(exc)
    return result


def _traefik_page(
    cfg: dict,
    error: str = "",
    success: str = "",
    is_setup: bool = False,
    username: str = "",
) -> str:
    """Traefik HTTPS configuration page (shared: setup wizard step 1 + settings)."""
    err_html = f'<div class="flash flash-err">{_esc(error)}</div>' if error else ""
    ok_html  = f'<div class="flash flash-ok">{_esc(success)}</div>' if success else ""

    action     = "/setup/traefik" if is_setup else "/settings/traefik"
    skip_href  = "/setup?step=admin" if is_setup else "/settings"
    skip_label = "Skip" if is_setup else "Cancel"

    enabled_chk = " checked" if cfg.get("enabled") else ""
    challenge   = cfg.get("challenge", "http")
    dns_prov    = cfg.get("dns_provider", "cloudflare")
    creds       = cfg.get("dns_credentials") or {}

    def cv(k, d=""): return _esc(str(creds.get(k, d)))
    def sel(a, b):   return " selected" if a == b else ""
    def vis(p):      return "" if p == dns_prov else ' style="display:none"'

    dns_vis  = "" if challenge == "dns" else ' style="display:none"'
    body_vis = "" if cfg.get("enabled") else ' style="display:none"'

    # ── DNS credential sections (same providers as server settings) ───────────
    dns_html = f"""
      <div class="form-section-title" style="margin-top:1rem">DNS Provider</div>
      <div class="field">
        <label>Provider</label>
        <select name="dns_provider" id="dns_provider" onchange="switchDns(this.value)">
          <option value="cloudflare"{sel(dns_prov,'cloudflare')}>Cloudflare</option>
          <option value="porkbun"{sel(dns_prov,'porkbun')}>Porkbun</option>
          <option value="route53"{sel(dns_prov,'route53')}>AWS Route 53</option>
          <option value="digitalocean"{sel(dns_prov,'digitalocean')}>DigitalOcean</option>
          <option value="godaddy"{sel(dns_prov,'godaddy')}>GoDaddy</option>
          <option value="infoblox"{sel(dns_prov,'infoblox')}>Infoblox</option>
          <option value="rfc2136"{sel(dns_prov,'rfc2136')}>RFC 2136 (nsupdate / AD DNS)</option>
        </select>
      </div>
      <div id="dns-cloudflare" class="dns-section"{vis('cloudflare')}>
        <div class="form-2col">
          <div class="field">
            <label>API Token <span class="hint">(Zone DNS, scoped — recommended)</span></label>
            <input type="password" name="CF_Token" value="{cv('CF_Token')}" autocomplete="new-password">
          </div>
          <div class="field">
            <label>Zone ID</label>
            <input type="text" name="CF_Zone_ID" value="{cv('CF_Zone_ID')}" autocomplete="off">
          </div>
        </div>
        <div class="form-2col">
          <div class="field">
            <label>Account ID <span class="hint">(optional — only needed to verify an account-owned token)</span></label>
            <input type="text" name="CF_Account_ID" value="{cv('CF_Account_ID')}" autocomplete="off">
          </div>
          <div class="field" style="opacity:0.65">
            <label>Global API Key <span class="hint">(alternative to token)</span></label>
            <input type="password" name="CF_Key" value="{cv('CF_Key')}" autocomplete="new-password">
          </div>
        </div>
        <div class="field" style="opacity:0.65;margin-bottom:0">
          <label>Account Email <span class="hint">(required with global key only)</span></label>
          <input type="email" name="CF_Email" value="{cv('CF_Email')}" autocomplete="off">
        </div>
      </div>
      <div id="dns-porkbun" class="dns-section"{vis('porkbun')}>
        <div class="form-2col">
          <div class="field">
            <label>API Key</label>
            <input type="password" name="PORKBUN_API_KEY" value="{cv('PORKBUN_API_KEY')}" autocomplete="new-password">
          </div>
          <div class="field">
            <label>Secret API Key</label>
            <input type="password" name="PORKBUN_SECRET_API_KEY" value="{cv('PORKBUN_SECRET_API_KEY')}" autocomplete="new-password">
          </div>
        </div>
      </div>
      <div id="dns-route53" class="dns-section"{vis('route53')}>
        <div class="form-2col">
          <div class="field">
            <label>Access Key ID</label>
            <input type="text" name="AWS_ACCESS_KEY_ID" value="{cv('AWS_ACCESS_KEY_ID')}" autocomplete="off">
          </div>
          <div class="field">
            <label>Secret Access Key</label>
            <input type="password" name="AWS_SECRET_ACCESS_KEY" value="{cv('AWS_SECRET_ACCESS_KEY')}" autocomplete="new-password">
          </div>
        </div>
        <div class="field" style="margin-bottom:0">
          <label>Region</label>
          <input type="text" name="AWS_DEFAULT_REGION" value="{cv('AWS_DEFAULT_REGION','us-east-1')}" autocomplete="off">
        </div>
      </div>
      <div id="dns-digitalocean" class="dns-section"{vis('digitalocean')}>
        <div class="field" style="margin-bottom:0">
          <label>API Token</label>
          <input type="password" name="DO_API_KEY" value="{cv('DO_API_KEY')}" autocomplete="new-password">
        </div>
      </div>
      <div id="dns-godaddy" class="dns-section"{vis('godaddy')}>
        <div class="form-2col">
          <div class="field">
            <label>API Key</label>
            <input type="text" name="GD_Key" value="{cv('GD_Key')}" autocomplete="off">
          </div>
          <div class="field">
            <label>API Secret</label>
            <input type="password" name="GD_Secret" value="{cv('GD_Secret')}" autocomplete="new-password">
          </div>
        </div>
      </div>
      <div id="dns-infoblox" class="dns-section"{vis('infoblox')}>
        <div class="form-2col">
          <div class="field">
            <label>Grid Master Host</label>
            <input type="text" name="INFOBLOX_HOST" value="{cv('INFOBLOX_HOST')}" autocomplete="off">
          </div>
          <div class="field">
            <label>Username</label>
            <input type="text" name="INFOBLOX_USERNAME" value="{cv('INFOBLOX_USERNAME')}" autocomplete="off">
          </div>
        </div>
        <div class="form-2col">
          <div class="field">
            <label>Password</label>
            <input type="password" name="INFOBLOX_PASSWORD" value="{cv('INFOBLOX_PASSWORD')}" autocomplete="new-password">
          </div>
          <div class="field">
            <label>DNS View <span class="hint">(default: default)</span></label>
            <input type="text" name="INFOBLOX_VIEW" value="{cv('INFOBLOX_VIEW','default')}" autocomplete="off">
          </div>
        </div>
        <div class="form-2col" style="margin-bottom:0">
          <div class="field">
            <label>WAPI Version <span class="hint">(default: 2.5)</span></label>
            <input type="text" name="INFOBLOX_WAPI_VERSION" value="{cv('INFOBLOX_WAPI_VERSION','2.5')}" autocomplete="off">
          </div>
          <div class="field">
            <label>SSL Verify</label>
            <input type="text" name="INFOBLOX_SSL_VERIFY" value="{cv('INFOBLOX_SSL_VERIFY','true')}" autocomplete="off">
          </div>
        </div>
      </div>
      <div id="dns-rfc2136" class="dns-section"{vis('rfc2136')}>
        <div class="form-2col">
          <div class="field">
            <label>Nameserver <span class="hint">(host or host:port)</span></label>
            <input type="text" name="RFC2136_NAMESERVER" value="{cv('RFC2136_NAMESERVER')}" autocomplete="off">
          </div>
          <div class="field">
            <label>TSIG Key Name</label>
            <input type="text" name="RFC2136_TSIG_KEY" value="{cv('RFC2136_TSIG_KEY')}" autocomplete="off">
          </div>
        </div>
        <div class="form-2col">
          <div class="field">
            <label>TSIG Secret</label>
            <input type="password" name="RFC2136_TSIG_SECRET" value="{cv('RFC2136_TSIG_SECRET')}" autocomplete="new-password">
          </div>
          <div class="field">
            <label>TSIG Algorithm <span class="hint">(default: hmac-md5)</span></label>
            <input type="text" name="RFC2136_TSIG_ALGORITHM" value="{cv('RFC2136_TSIG_ALGORITHM','hmac-md5')}" autocomplete="off">
          </div>
        </div>
        <div class="field" style="margin-bottom:0">
          <label>DNS Timeout <span class="hint">(seconds, default: 10)</span></label>
          <input type="text" name="RFC2136_DNS_TIMEOUT" value="{cv('RFC2136_DNS_TIMEOUT','10')}" autocomplete="off">
        </div>
      </div>"""

    # ── Activate block (shown when enabled=True and host is set) ─────────────────
    compose_block = ""
    if cfg.get("enabled") and cfg.get("host"):
        host_esc   = _esc(cfg["host"])
        setup_note = (
            f'<p style="font-size:0.82rem;color:var(--muted);margin:0.75rem 0 0">'
            f'After Traefik starts, continue setup at '
            f'<a href="https://{host_esc}/setup?step=admin" style="color:var(--accent);word-break:break-all">'
            f'https://{host_esc}/setup?step=admin</a></p>'
        ) if is_setup else ""
        compose_block = f"""
<div class="card" style="margin-top:1.25rem">
  <div class="form-section-title" style="margin-bottom:0.5rem">Activate Traefik</div>
  <p style="font-size:0.82rem;color:var(--muted);margin-bottom:0.75rem">
    <code>docker-compose.traefik.yml</code> has been written to your data directory.
    Run this command from your project directory to start Traefik:
  </p>
  <div style="background:#0a0f1a;border:1px solid var(--border2);border-radius:4px;padding:0.55rem 0.75rem;font-family:monospace;font-size:0.8rem;color:var(--accent);display:flex;align-items:center;justify-content:space-between;gap:0.75rem">
    <span id="traefik-cmd" style="word-break:break-all">docker compose -f docker-compose.yml -f /opt/cppm-certs/docker-compose.traefik.yml up -d</span>
    <button type="button" class="btn btn-ghost" style="font-size:0.7rem;padding:0.15rem 0.5rem;white-space:nowrap" onclick="copyId('traefik-cmd',this)">Copy</button>
  </div>
  <p style="font-size:0.82rem;color:var(--muted);margin:0.75rem 0 0">
    Once running, the web UI will be available at
    <a href="https://{host_esc}/" target="_blank" style="color:var(--accent)">https://{host_esc}/</a>
  </p>
  {setup_note}
</div>"""

    # ── Form ─────────────────────────────────────────────────────────────────
    form_html = f"""
    {err_html}{ok_html}
    <form method="POST" action="{action}">

      <div class="form-section-title">HTTPS Integration</div>
      <div class="field" style="margin-bottom:0.75rem">
        <label>
          <input type="checkbox" name="enabled" value="true"{enabled_chk}
                 style="margin-right:0.4rem;accent-color:var(--accent)"
                 onchange="toggleTraefik(this.checked)">
          Enable Traefik HTTPS for this interface
        </label>
      </div>

      <div id="traefik-body"{body_vis}>
        <div class="field">
          <label>Hostname <span class="hint">(the public DNS name for this interface)</span></label>
          <input type="text" name="host" value="{_esc(str(cfg.get('host','')))}"
                 placeholder="cert-mgr.example.com" autocomplete="off">
        </div>
        <div class="field">
          <label>Let's Encrypt Email <span class="hint">(for certificate notifications)</span></label>
          <input type="email" name="email" value="{_esc(str(cfg.get('email','')))}"
                 placeholder="admin@example.com" autocomplete="off">
        </div>

        <div class="form-section-title" style="margin-top:1rem">ACME Challenge</div>
        <div class="field">
          <label>Challenge Type</label>
          <select name="challenge" onchange="switchTraefikChallenge(this.value)">
            <option value="http"{sel(challenge,'http')}>HTTP-01 (requires public port 80)</option>
            <option value="dns"{sel(challenge,'dns')}>DNS-01 (works on private networks)</option>
          </select>
          <p class="hint" style="margin-top:0.3rem">
            Use HTTP-01 if this host is reachable from the internet on port 80.
            Use DNS-01 for private/internal deployments — requires the same DNS provider
            credentials as your certificate servers.
          </p>
        </div>

        <div id="traefik-dns-section"{dns_vis}>
{dns_html}
        </div>
      </div>

      <div style="margin-top:1.25rem;display:flex;gap:0.75rem;align-items:center">
        <button type="submit" class="btn btn-primary">Save</button>
        <a href="{skip_href}" class="btn btn-ghost">{skip_label}</a>
      </div>
    </form>"""

    # ── Status card (top of settings page) + log card (bottom) ──────────────
    status_card = ""
    log_card    = ""
    if not is_setup and cfg.get("enabled") and cfg.get("host"):
        host_esc = _esc(cfg["host"])
        status_card = f"""
<div class="card" style="margin-bottom:1.25rem">
  <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:0.75rem">
    <div class="form-section-title" style="margin:0">Traefik Status</div>
    <a href="https://{host_esc}/" target="_blank" class="btn btn-ghost" style="font-size:0.78rem">
      Open https://{host_esc}/ ↗
    </a>
  </div>
  <div style="display:flex;align-items:center;gap:0.65rem">
    <span id="ts-dot" style="display:inline-block;width:10px;height:10px;border-radius:50%;background:var(--muted);flex-shrink:0;transition:background 0.4s"></span>
    <span id="ts-label" style="font-size:0.85rem;color:var(--muted)">Checking…</span>
  </div>
  <p id="ts-detail" style="font-size:0.78rem;color:var(--muted);margin:0.4rem 0 0;padding-left:1.5rem"></p>
</div>"""
        log_card = f"""
<div class="card" style="margin-top:1.25rem">
  <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:0.5rem">
    <div class="form-section-title" style="margin:0">Traefik Log</div>
    <button type="button" class="btn btn-ghost" style="font-size:0.72rem;padding:0.15rem 0.5rem" onclick="loadTraefikLog()">↻ Refresh</button>
  </div>
  <div id="traefik-log-box" style="background:#0a0f1a;border:1px solid var(--border2);border-radius:4px;padding:0.65rem;font-family:monospace;font-size:0.72rem;color:var(--muted);height:280px;overflow-y:auto;white-space:pre-wrap;word-break:break-all">Loading…</div>
</div>"""

    # ── JavaScript ────────────────────────────────────────────────────────────
    script = """
<script>
function toggleTraefik(on) {
  document.getElementById('traefik-body').style.display = on ? '' : 'none';
}
function switchTraefikChallenge(val) {
  var sec = document.getElementById('traefik-dns-section');
  sec.style.display = val === 'dns' ? '' : 'none';
  var prov = document.getElementById('dns_provider');
  if (prov) switchDns(prov.value);
}
function switchDns(val) {
  document.querySelectorAll('.dns-section').forEach(function(el) {
    var active = el.id === 'dns-' + val;
    el.style.display = active ? '' : 'none';
    el.querySelectorAll('input').forEach(function(inp) { inp.disabled = !active; });
  });
}
function copyId(id, btn) {
  var el = document.getElementById(id);
  if (!el) return;
  var txt = el.tagName === 'TEXTAREA' ? el.value : el.textContent;
  navigator.clipboard.writeText(txt).then(function() {
    var orig = btn.textContent; btn.textContent = 'Copied!';
    setTimeout(function() { btn.textContent = orig; }, 2000);
  });
}
function pollTraefikStatus() {
  fetch('/api/traefik/status').then(function(r){return r.json();}).then(function(d) {
    var dot  = document.getElementById('ts-dot');
    var lbl  = document.getElementById('ts-label');
    var det  = document.getElementById('ts-detail');
    var ndot = document.getElementById('nav-traefik-dot');
    var color, text;
    if (d.status === 'ok') {
      color = '#22c55e'; text = 'Running — HTTPS active';
    } else if (d.status === 'cert_pending') {
      color = '#f59e0b'; text = 'Running — certificate being issued';
    } else if (d.status === 'disabled') {
      color = 'var(--muted)'; text = 'Disabled';
    } else {
      color = '#ef4444'; text = 'Not reachable';
    }
    if (dot) { dot.style.background = color; }
    if (lbl) { lbl.style.color = color; lbl.textContent = text; }
    if (det) { det.textContent = d.detail || ''; }
    if (ndot) { ndot.style.background = color; }
  }).catch(function(){});
}
function loadTraefikLog() {
  var box = document.getElementById('traefik-log-box');
  if (!box) return;
  fetch('/api/traefik/log').then(function(r){return r.json();}).then(function(d) {
    if (!d.lines || !d.lines.length) {
      box.textContent = '(no log entries yet — Traefik may not be running)';
      return;
    }
    box.textContent = d.lines.join('\\n');
    box.scrollTop = box.scrollHeight;
  }).catch(function(){ box.textContent = '(could not load log)'; });
}
(function() {
  var prov = document.getElementById('dns_provider');
  if (prov) switchDns(prov.value);
  if (document.getElementById('ts-dot')) {
    pollTraefikStatus();
    setInterval(pollTraefikStatus, 15000);
  }
  if (document.getElementById('traefik-log-box')) loadTraefikLog();
})();
</script>"""

    # ── Layout ────────────────────────────────────────────────────────────────
    if is_setup:
        content = f"""
<div class="auth-wrap">
  <div class="auth-card" style="max-width:660px;width:100%">
    <div class="auth-logo">ACME Certificate Manager</div>
    <div style="display:flex;justify-content:space-between;align-items:baseline;margin-bottom:0.75rem">
      <h1 class="auth-title" style="margin-bottom:0">Configure HTTPS (Step 1 of 2)</h1>
      <a href="/setup?step=admin" style="font-size:0.78rem;color:var(--subtle)">Skip →</a>
    </div>
    <p class="auth-desc">
      Optionally set up Traefik to serve this interface over HTTPS with an
      automatically-renewed Let's Encrypt certificate. You can also do this later at
      <strong>Settings → Traefik</strong>.
    </p>
    {form_html}
    {compose_block}
  </div>
</div>{script}"""
        return _base("Configure HTTPS", content)
    else:
        content = f"""
<div class="app">
  <div class="page-hdr">
    <span class="page-title">Traefik HTTPS Configuration</span>
  </div>
  {status_card}
  <div class="card">
    <p style="font-size:0.82rem;color:var(--muted);margin-bottom:1rem">
      Configure Traefik as a reverse proxy to serve this interface over HTTPS.
      Hostname changes take effect immediately (Traefik file provider hot-reload).
      Challenge type, email, and DNS credential changes require restarting the
      Traefik container.
    </p>
    {form_html}
  </div>
  {compose_block}
  {log_card}
</div>{script}"""
        return _base("Traefik HTTPS", content,
                     nav_user=username, active="traefik", show_nav=True)


def _users_page(users: dict, current_user: str,
                flash_type: str = "", flash_msg: str = "") -> str:
    flash_html = ""
    if flash_msg:
        flash_html = f'<div class="flash flash-{_esc(flash_type)}">{_esc(flash_msg)}</div>'

    user_rows = ""
    for uname in sorted(users):
        is_you = uname == current_user
        you_label = '<span class="you">(you)</span>' if is_you else ""
        if is_you:
            delete_btn = '<span style="color:var(--subtle);font-size:0.72rem">cannot delete self</span>'
        else:
            # Two-step inline confirmation — no confirm() dialog, no popup blocker issues.
            # Clicking Delete reveals "Sure? Yes / No" in-place; No hides it again.
            safe_id = _esc(uname).replace(" ", "_")
            delete_btn = (
                f'<button type="button" class="btn btn-danger" id="del-btn-{safe_id}"'
                f' onclick="showDelConfirm(\'{safe_id}\')">Delete</button>'
                f'<span id="del-conf-{safe_id}" style="display:none;align-items:center;gap:0.4rem">'
                f'<span style="font-size:0.75rem;color:var(--muted)">Delete {_esc(uname)}?</span>'
                f'<form method="POST" action="/admin/users/delete" style="display:inline">'
                f'<input type="hidden" name="username" value="{_esc(uname)}">'
                f'<button type="submit" class="btn btn-danger">Yes</button></form>'
                f'<button type="button" class="btn btn-ghost"'
                f' onclick="hideDelConfirm(\'{safe_id}\')">No</button>'
                f'</span>'
            )
        user_rows += f"""<tr>
          <td>{_esc(uname)} {you_label}</td>
          <td style="text-align:right">{delete_btn}</td>
        </tr>"""

    user_options = "\n".join(
        f'<option value="{_esc(u)}">{_esc(u)}</option>'
        for u in sorted(users)
    )

    cli_add = "docker exec -it cppm-acme-cert-manager cppm-users add &lt;username&gt;"
    cli_pw  = "docker exec -it cppm-acme-cert-manager cppm-users passwd &lt;username&gt;"

    return _base("User Management", f"""
<div class="app">
  <div class="page-hdr">
    <span class="page-title">Admin User Management</span>
  </div>
  {flash_html}

  <div class="card" style="margin-bottom:1rem">
    <div class="card-title">Current Users</div>
    <table class="user-table">
      <thead><tr><th>Username</th><th></th></tr></thead>
      <tbody>{user_rows}</tbody>
    </table>
  </div>

  <div class="grid-2">

    <div class="card">
      <div class="card-title">Add User</div>
      <form method="POST" action="/admin/users/add" class="form-inline">
        <div class="field"><label>Username</label>
          <input type="text" name="username" required
                 pattern="[a-zA-Z0-9_-]{{1,64}}" autocomplete="off"></div>
        <div class="field"><label>Password <span style="color:var(--subtle);font-size:0.7rem">(min 8 chars)</span></label>
          <input type="password" name="password" minlength="8" required></div>
        <div class="field"><label>Confirm Password</label>
          <input type="password" name="confirm" required></div>
        <button type="submit" class="btn btn-primary" style="width:100%;justify-content:center">Add User</button>
      </form>
    </div>

    <div class="card">
      <div class="card-title">Change Password</div>
      <form method="POST" action="/admin/users/passwd" class="form-inline">
        <div class="field"><label>User</label>
          <select name="username" style="width:100%;background:#0f172a;border:1px solid var(--border2);border-radius:0.4rem;padding:0.4rem 0.6rem;color:var(--text);font-size:0.8rem">
            {user_options}
          </select></div>
        <div class="field"><label>New Password <span style="color:var(--subtle);font-size:0.7rem">(min 8 chars)</span></label>
          <input type="password" name="password" minlength="8" required></div>
        <div class="field"><label>Confirm Password</label>
          <input type="password" name="confirm" required></div>
        <button type="submit" class="btn btn-primary" style="width:100%;justify-content:center">Update Password</button>
      </form>
    </div>

  </div>

  <div class="card" style="margin-top:0">
    <div class="card-title">CLI Alternatives</div>
    <div style="display:flex;flex-direction:column;gap:0.5rem">
      <div style="font-size:0.78rem;color:var(--muted)">Add user:</div>
      <code style="font-family:monospace;font-size:0.72rem;background:#0a0f1a;padding:0.4rem 0.6rem;border-radius:3px;color:var(--muted)">{cli_add}</code>
      <div style="font-size:0.78rem;color:var(--muted);margin-top:0.25rem">Change password:</div>
      <code style="font-family:monospace;font-size:0.72rem;background:#0a0f1a;padding:0.4rem 0.6rem;border-radius:3px;color:var(--muted)">{cli_pw}</code>
    </div>
  </div>
</div>
<script>
function showDelConfirm(id) {{
  document.getElementById('del-btn-' + id).style.display = 'none';
  var c = document.getElementById('del-conf-' + id);
  c.style.display = 'inline-flex';
}}
function hideDelConfirm(id) {{
  document.getElementById('del-btn-' + id).style.display = '';
  document.getElementById('del-conf-' + id).style.display = 'none';
}}
</script>""", nav_user=current_user, active="users", show_nav=True)


def _overview_page(username: str = "") -> str:
    """Multi-server overview. Rows rendered server-side — no JS fetch required."""
    # Pre-warm health cache in background so dots are likely ready when the
    # browser fires loadHealth() a moment after the page arrives.
    threading.Thread(target=_build_health, daemon=True).start()

    try:
        servers = build_all_status()
    except Exception:
        _log.error("overview: build_all_status failed:\n%s", traceback.format_exc())
        servers = []

    rows = _overview_rows(servers)
    body = f"""
<div class="app">
<div class="page-hdr" style="margin-bottom:1rem">
  <div style="display:flex;align-items:center;gap:0.75rem">
    <span class="pulse" id="pulse" title="Auto-refreshes every 30s">&#8635;</span>
    <span id="last-updated" style="font-size:0.75rem;color:var(--muted)">Live</span>
  </div>
</div>
<div class="card" style="padding:0;overflow:hidden">
  <table class="overview-table">
    <thead><tr>
      <th>Server</th>
      <th>DNS &amp; ACME Provider</th>
      <th>Certificate Services</th>
      <th>Next Renewal Check</th>
      <th></th>
    </tr></thead>
    <tbody id="servers-body">{rows}</tbody>
  </table>
</div>
</div>"""
    return _base("Dashboard", body + _OVERVIEW_SCRIPT,
                 nav_user=username, active="dashboard", show_nav=True)


def _server_detail_page(server_id: str, username: str = "",
                        flash_type: str = "", flash_msg: str = "") -> str:
    """Per-server drill-down (existing dashboard panels, accessed at /server/<id>)."""
    flash_html = ""
    if flash_msg:
        flash_html = (f'<div class="app" style="margin-bottom:0">'
                      f'<div class="flash flash-{_esc(flash_type)}">{_esc(flash_msg)}</div>'
                      f'</div>')
    is_auth  = "true" if username else "false"
    sid_js   = (f'<script>var SERVER_ID="{_esc(server_id)}";'
                f'var IS_AUTH={is_auth};</script>')
    return _base("Server Details", flash_html + _DETAIL_BODY + sid_js + _DETAIL_SCRIPT,
                 nav_user=username, active="dashboard", show_nav=True)


# ── Settings pages ───────────────────────────────────────────────────────────

def _settings_list_page(servers: list, username: str,
                        flash_type: str = "", flash_msg: str = "") -> str:
    flash_html = ""
    if flash_msg:
        flash_html = f'<div class="flash flash-{_esc(flash_type)}">{_esc(flash_msg)}</div>'

    if not servers:
        rows = f'<tr><td colspan="5">{_get_started_html()}</td></tr>'
    else:
        rows = ""
        for s in servers:
            sid    = _esc(str(s.get("id", "")))
            label  = _esc(s.get("label", ""))
            rs     = _resolve_target_fields(s)
            host   = _esc(server_host(rs))
            host  += _svc_tags_html(server_services(rs))
            domain = _esc(s.get("domain", ""))
            prov   = _esc((get_dns_credential(s.get("dns_credential_id", "")) or {}).get("dns_provider", ""))
            acme   = _esc(s.get("acme_server", "letsencrypt"))
            profile_id = str(s.get("certificate_id", "")).strip()
            if profile_id:
                domain += (
                    f'<div style="margin-top:0.2rem;font-family:sans-serif;font-size:0.7rem;'
                    f'font-weight:normal"><a href="/settings/profiles/edit/{_esc(profile_id)}" '
                    f'style="color:var(--muted)">Profile: '
                    f'<span style="color:var(--accent)">{_esc(profile_id)}</span></a></div>'
                )
            is_linux_ssh = s.get("target_type") == "linux_ssh"
            upload_label = "Force Linux Upload" if is_linux_ssh else "Force ClearPass Upload"
            upload_dest = "the Linux server" if is_linux_ssh else "ClearPass"
            raw_label = str(s.get("label", ""))
            run_confirm = _confirm_attr(
                f"Force-issue new ACME certificates for {raw_label}?\n\n"
                "Only use this to recover from a failed renewal. "
                "Normal renewals happen automatically and do not require this button.\n\n"
                "WARNING: you can be locked out. Let\u2019s Encrypt allows only 5 certificates "
                "for the same domain every 7 days, and the limit cannot be reset. "
                "RSA and ECDSA certificates each count as one. "
                "Use Force Upload instead if certs are already issued and just need to be re-uploaded."
            )
            upload_confirm = _confirm_attr(
                f"Force-upload the current certificate for {raw_label} to {upload_dest}?\n\n"
                "Only use this to recover from a failed upload. "
                "Normal uploads happen automatically after each renewal."
            )
            manual_menu = (
                f'<div class="action-group" style="flex-shrink:0">'
                f'<button type="button" class="btn btn-warn" style="white-space:nowrap" aria-haspopup="true"'
                f' onclick="toggleActionMenu(this, \'manual-menu-{sid}\')"'
                f' title="Manual overrides — only needed if automatic renewal or upload has failed">'
                f'Manual &#9662;</button>'
                f'<div id="manual-menu-{sid}" class="action-menu">'
                f'<form method="POST" action="/settings/run/{sid}" id="run-form-{sid}"'
                f' onsubmit="{run_confirm}">'
                f'<input type="hidden" name="debug" id="run-debug-{sid}" value="0">'
                f'<button type="submit" class="action-item">&#9654; Force Cert Issue</button>'
                f'<div class="action-note">Rate limited: repeat use can lock you out</div>'
                f'</form>'
                f'<form method="POST" action="/settings/upload/{sid}" id="upload-form-{sid}"'
                f' onsubmit="{upload_confirm}">'
                f'<input type="hidden" name="debug" id="upload-debug-{sid}" value="0">'
                f'<button type="submit" class="action-item">&#8679; {upload_label}</button>'
                f'</form>'
                f'<label class="action-debug" title="Enable verbose (DEBUG) logging for this run only — not persisted">'
                f'<input type="checkbox" onchange="setActionDebug(\'{sid}\', this.checked)">'
                f' Debug logging (this run)</label>'
                f'</div>'
                f'</div>'
            )
            rows += (
                f'<tr>'
                f'<td style="white-space:nowrap;vertical-align:top"><strong>{label}</strong></td>'
                f'<td style="font-family:monospace;font-size:0.78rem;vertical-align:top">{host}</td>'
                f'<td style="font-family:monospace;font-size:0.78rem;vertical-align:top">{domain}</td>'
                f'<td style="vertical-align:top">{prov}</td>'
                f'<td style="text-align:right;vertical-align:top">'
                f'<div style="display:flex;justify-content:flex-end;align-items:center;gap:0.5rem">'
                f'<a href="/settings/edit/{sid}" class="btn btn-ghost" style="flex-shrink:0;white-space:nowrap">Edit</a>'
                f'<a href="/settings/notifications/{sid}" class="btn btn-ghost" style="flex-shrink:0;white-space:nowrap;padding-left:0.6rem;padding-right:0.6rem" title="Notifications">&#128276;</a>'
                f'<span style="border-left:1px solid var(--border);display:inline-block;height:1.2em;vertical-align:middle;flex-shrink:0"></span>'
                f'{manual_menu}'
                f'</div>'
                f'</td>'
                f'</tr>'
            )

    # JS uses raw string to avoid {{ }} escaping
    script = """
<script>
function closeActionMenus() {
  document.querySelectorAll('.action-menu').forEach(function(m) { m.style.display = 'none'; });
}
function toggleActionMenu(btn, id) {
  var menu = document.getElementById(id);
  var wasOpen = menu.style.display === 'block';
  closeActionMenus();
  if (wasOpen) return;
  menu.style.display = 'block';
  // position:fixed so the table card's overflow cannot clip the menu
  var r = btn.getBoundingClientRect();
  var top = r.bottom + 4;
  if (top + menu.offsetHeight > window.innerHeight) top = r.top - menu.offsetHeight - 4;
  menu.style.top = top + 'px';
  menu.style.left = Math.max(8, r.right - menu.offsetWidth) + 'px';
}
function setActionDebug(sid, on) {
  document.getElementById('run-debug-' + sid).value = on ? '1' : '0';
  document.getElementById('upload-debug-' + sid).value = on ? '1' : '0';
}
document.addEventListener('click', function(ev) {
  if (!ev.target.closest('.action-group')) closeActionMenus();
});
document.addEventListener('keydown', function(ev) {
  if (ev.key === 'Escape') closeActionMenus();
});
window.addEventListener('scroll', closeActionMenus, true);
window.addEventListener('resize', closeActionMenus);
</script>"""

    body = f"""
<div class="app">
  <div class="page-hdr">
    <span class="page-title">Servers</span>
    <a href="/settings/add" class="btn btn-primary">&#43; Add Server</a>
  </div>
  {flash_html}
  <p style="font-size:0.78rem;color:var(--muted);margin-bottom:0.6rem">
    Certificates are issued and uploaded to their target automatically on the renewal schedule.
    The <strong style="color:var(--warn)">Manual</strong> menu holds overrides (Force Cert Issue, Force Upload) —
    only use them when troubleshooting a failed renewal or upload.
  </p>
  <div role="note" style="font-size:0.78rem;margin-bottom:0.8rem;padding:0.6rem 0.85rem;border-radius:0.4rem;background:rgba(245,158,11,.1);border:1px solid rgba(245,158,11,.35)">
    <strong style="color:var(--warn)">&#9888; Force Cert Issue can lock you out.</strong>
    Let&rsquo;s Encrypt allows only 5 certificates for the same domain every 7 days, and the limit cannot be reset.
    RSA and ECDSA each count as one. Other certificate authorities set their own limits.
    If a certificate was issued but did not reach its target, use <strong>Force Upload</strong> instead.
  </div>
  <div class="card" style="overflow-x:auto">
    <table class="settings-table" style="min-width:55rem">
      <thead><tr>
        <th style="white-space:nowrap">Label</th><th style="white-space:nowrap">Host</th>
        <th style="white-space:nowrap">Domain</th><th style="white-space:nowrap">DNS Provider</th><th></th>
      </tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
</div>"""
    return _base("Servers", body + script,
                 nav_user=username, active="settings", show_nav=True)


def _identity_fields_html(values: dict, disabled: bool = False,
                          show_cert_types: bool = True) -> str:
    """Render the ACME Provider + Advanced (split-horizon) cards.

    This is exactly the cert-identity field set a certificate profile shares
    across targets (config_utils._SHARED_PROFILE_FIELDS minus
    dns_credential_id), so it's used both embedded in the per-server Add/Edit
    form and standalone on the certificate-profile editor — one
    implementation, so the two pages can never drift apart. DNS vendor
    credentials are rendered separately by _dns_credential_fields_html.

    disabled=True wraps the fields in a disabled <fieldset> — used by the
    per-server edit form when this target shares a profile with another
    target, so a shared value can't be silently clobbered by editing it here
    instead of on the profile (see _settings_form_page).

    show_cert_types=False swaps the ClearPass certificate-type checkboxes for a
    note; used on the profile editor when every member is a Linux target (a
    Linux server picks ECC or RSA on its own form, not on the profile).
    """
    s = values

    def fv(k, d=""):  return _esc(str(s.get(k, d)))
    def sel(v, t):    return " selected" if v == t else ""

    acme_srv_raw = s.get("acme_server", "letsencrypt")
    acme_is_custom = acme_srv_raw.startswith("http")
    acme_srv   = "custom" if acme_is_custom else acme_srv_raw
    acme_custom_url = _esc(acme_srv_raw) if acme_is_custom else ""
    cert_types = s.get("cert_types") or list(cert_slot_keys("clearpass"))
    selected_slots = set(cert_types)
    if "ecc" in selected_slots:
        selected_slots.add("https_ecc")
    if "rsa" in selected_slots:
        selected_slots.update(("radius", "radsec"))
    split_on = bool(s.get("split_horizon_dns"))
    chk_split = " checked" if split_on else ""
    split_resolvers = _esc(", ".join(s.get("split_horizon_resolvers") or []))
    san_dns = s.get("san_dns") or []
    san_fields = "".join(
      f'''<div class="field"><label>SAN DNS {i}</label>
      <input type="text" name="san_dns_{i}" class="cert-shared" value="{_esc(str(san_dns[i - 1])) if len(san_dns) >= i else ""}"
           placeholder="alt{i}.{fv('domain')}"></div>'''
      for i in range(1, 11)
    )

    slot_boxes = "".join(
        f'''<label class="cert-slot" data-slot="{k}" style="display:flex;align-items:center;gap:0.5rem;cursor:pointer;margin-top:0.35rem">
          <input type="checkbox" name="issue_{k}" class="cert-shared" value="true"{" checked" if k in selected_slots else ""}
                 style="width:auto;margin:0">
          {_esc(lbl)} <span class="hint">— {_esc(hint)}</span>
        </label>'''
        for spec in TARGET_TYPES.values() for k, lbl, hint in spec["cert_slots"]
    )
    if show_cert_types:
        cert_types_html = f'''      <div class="field cert-types-linux-note" style="margin-bottom:0;display:none">
        <label>Certificate Types</label>
        <div class="hint">Linux servers deploy one certificate. Choose ECC or RSA under <strong>Certificate Key Type</strong> in the Linux settings.</div>
      </div>
      <div class="field cert-types-field" style="margin-bottom:0">
        <label>Certificate Types <span class="hint">(ClearPass targets; Linux servers choose ECC or RSA on their own form)</span></label>
        {slot_boxes}
      </div>
'''
    else:
        cert_types_html = '''<div class="field" style="margin-bottom:0">
        <label>Certificate Types</label>
        <div class="hint">Every target on this profile is a Linux server. Each server chooses ECC or RSA under <strong>Certificate Key Type</strong> on its own form.</div>
      </div>'''

    html = f'''
    <div class="card" style="margin-bottom:1rem">
      <div class="form-section-title">ACME Provider</div>
      <div class="form-2col">
        <div class="field">
          <label>Domain</label>
             <input type="text" name="domain" id="domain" class="cert-shared" value="{fv('domain')}"
                 placeholder="cppm.example.com">
        </div>
        <div class="field">
          <label>ACME Email</label>
             <input type="email" name="acme_email" id="acme_email" class="cert-shared" value="{fv('acme_email')}"
                 placeholder="admin@example.com">
        </div>
      </div>
      <div class="form-section-title" style="margin-top:1rem">Subject Alternative Names (optional)</div>
      <p class="hint" style="margin:0 0 0.75rem">Add up to 10 additional DNS names to this certificate.</p>
      <div class="form-2col">{san_fields}</div>
      <div class="field">
        <label>Certificate Authority</label>
        <select name="acme_server" id="acme_server" class="cert-shared" onchange="switchAcme(this.value)">
          <option value="letsencrypt"{sel(acme_srv,'letsencrypt')}>Let&apos;s Encrypt</option>
          <option value="letsencrypt_test"{sel(acme_srv,'letsencrypt_test')}>Let&apos;s Encrypt (Staging)</option>
          <option value="zerossl"{sel(acme_srv,'zerossl')}>ZeroSSL</option>
          <option value="custom"{sel(acme_srv,'custom')}>Custom / Private CA</option>
        </select>
      </div>
      <div id="acme-eab-section" style="{'display:none' if acme_srv != 'zerossl' else ''}">
        <div class="flash flash-warn" style="margin-bottom:0.75rem">
          ZeroSSL requires External Account Binding credentials. Get the KID and HMAC key from your ZeroSSL account.
        </div>
        <div class="form-2col">
          <div class="field">
            <label>EAB KID</label>
            <input type="text" name="EAB_KID" id="EAB_KID" class="cert-shared" value="{fv('eab_kid')}" autocomplete="off">
          </div>
          <div class="field">
            <label>EAB HMAC Key</label>
            <input type="password" name="EAB_HMAC_KEY" id="EAB_HMAC_KEY" class="cert-shared" value="{fv('eab_hmac_key')}" autocomplete="new-password">
          </div>
        </div>
      </div>
      <div id="acme-custom-section" style="{'display:none' if acme_srv != 'custom' else ''}">
        <div class="flash flash-warn" style="margin-bottom:0.75rem">
          <strong>Private ACME server required.</strong>
          A private or internal ACME server (e.g. Step-CA, EJBCA, HashiCorp Vault PKI, or
          AD&nbsp;CS with ACME) must be running and reachable by this container before
          certificates can be issued. The domain must resolve from the CA&apos;s perspective.
        </div>
        <div class="field" style="margin-bottom:0">
          <label>ACME Directory URL</label>
          <input type="url" name="acme_server_url" id="acme_server_url" class="cert-shared"
                 value="{acme_custom_url}"
                 placeholder="https://ca.corp.local/acme/acme/directory"
                 autocomplete="off">
        </div>
      </div>
      {cert_types_html}
      <details style="margin-top:1rem"{" open" if split_on else ""}>
        <summary style="cursor:pointer;font-size:0.85rem;color:var(--muted)">Advanced</summary>
        <div class="field" style="margin:0.75rem 0 0">
          <label style="display:flex;align-items:center;gap:0.5rem;cursor:pointer">
            <input type="checkbox" name="split_horizon_dns" id="split_horizon_dns" class="cert-shared" value="true"{chk_split}
                   style="width:auto;margin:0" onchange="toggleSplitHorizon(this.checked)">
            This domain also exists on my internal DNS (split-horizon){_help_toggle('split_horizon', 'Check this if your internal DNS server has its own copy of this domain &mdash; common with Active Directory. Certificate validation will then check <strong>public</strong> DNS instead of your internal DNS.<br><br>This does not replace the Docker <code>dns:</code> setting: the container still uses that to reach ClearPass. This only changes where the certificate challenge is checked. Leave it unchecked if you are not sure &mdash; the dashboard warns you if it is needed.')}
          </label>
        </div>
        <div class="field" id="split-horizon-resolvers" style="margin:0.75rem 0 0{"" if split_on else ";display:none"}">
          <label>Custom public resolvers <span class="hint">(optional &mdash; default 1.1.1.1, 8.8.8.8; only needed if those are blocked)</span></label>
          <input type="text" name="split_horizon_resolvers" class="cert-shared" value="{split_resolvers}"
                 placeholder="1.1.1.1, 8.8.8.8" autocomplete="off">
        </div>
      </details>
    </div>'''
    if disabled:
        return f'<fieldset disabled style="border:0;padding:0;margin:0">{html}</fieldset>'
    return html


def _dns_credential_fields_html(values: dict, disabled: bool = False) -> str:
    """Render the DNS Provider card (provider dropdown + per-provider fields).

    Markup is unchanged from the original combined _acme_dns_fields_html —
    only now standalone, reused by both the Add/Edit Server form's DNS
    Credential picker ("create inline") and the DNS Credential form itself.
    """
    s     = values
    creds = s.get("dns_credentials", {}) or {}

    def cv(k, d=""):  return _esc(str(creds.get(k, d)))
    def sel(v, t):    return " selected" if v == t else ""
    def vis(p):       return "" if p == s.get("dns_provider", "cloudflare") else ' style="display:none"'

    html = f'''
    <div class="card" style="margin-bottom:1.5rem">
      <div class="form-section-title">DNS Provider</div>
      <div class="field">
        <label>Provider</label>
        <select name="dns_provider" id="dns_provider" class="cert-shared" onchange="switchDns(this.value)">
          <option value="cloudflare"{sel(s.get('dns_provider','cloudflare'),'cloudflare')}>Cloudflare</option>
          <option value="porkbun"{sel(s.get('dns_provider',''),'porkbun')}>Porkbun</option>
          <option value="route53"{sel(s.get('dns_provider',''),'route53')}>AWS Route 53</option>
          <option value="digitalocean"{sel(s.get('dns_provider',''),'digitalocean')}>DigitalOcean</option>
          <option value="godaddy"{sel(s.get('dns_provider',''),'godaddy')}>GoDaddy</option>
          <option value="infoblox"{sel(s.get('dns_provider',''),'infoblox')}>Infoblox</option>
          <option value="rfc2136"{sel(s.get('dns_provider',''),'rfc2136')}>RFC 2136 (nsupdate / AD DNS)</option>
        </select>
      </div>

      <div id="dns-cloudflare" class="dns-section"{vis('cloudflare')}>
        <div class="form-2col">
          <div class="field">
            <label>API Token <span class="hint">(Zone DNS, scoped — recommended)</span></label>
            <input type="password" name="CF_Token" class="cert-shared" value="{cv('CF_Token')}"
                   autocomplete="new-password">
          </div>
          <div class="field">
            <label>Zone ID</label>
            <input type="text" name="CF_Zone_ID" class="cert-shared" value="{cv('CF_Zone_ID')}"
                   autocomplete="off">
          </div>
        </div>
        <div class="form-2col">
          <div class="field">
            <label>Account ID <span class="hint">(optional — only needed to verify an account-owned token)</span></label>
            <input type="text" name="CF_Account_ID" class="cert-shared" value="{cv('CF_Account_ID')}"
                   autocomplete="off">
          </div>
          <div class="field" style="opacity:0.65">
            <label>Global API Key <span class="hint">(alternative to token)</span></label>
            <input type="password" name="CF_Key" class="cert-shared" value="{cv('CF_Key')}"
                   autocomplete="new-password">
          </div>
        </div>
        <div class="field" style="opacity:0.65;margin-bottom:0">
          <label>Account Email <span class="hint">(required with global key only)</span></label>
          <input type="email" name="CF_Email" class="cert-shared" value="{cv('CF_Email')}"
                 autocomplete="off">
        </div>
      </div>

      <div id="dns-porkbun" class="dns-section"{vis('porkbun')}>
        <div class="form-2col">
          <div class="field">
            <label>API Key</label>
            <input type="password" name="PORKBUN_API_KEY" class="cert-shared" value="{cv('PORKBUN_API_KEY')}"
                   autocomplete="new-password">
          </div>
          <div class="field">
            <label>Secret API Key</label>
            <input type="password" name="PORKBUN_SECRET_API_KEY" class="cert-shared"
                   value="{cv('PORKBUN_SECRET_API_KEY')}" autocomplete="new-password">
          </div>
        </div>
      </div>

      <div id="dns-route53" class="dns-section"{vis('route53')}>
        <div class="form-2col">
          <div class="field">
            <label>Access Key ID</label>
            <input type="text" name="AWS_ACCESS_KEY_ID" class="cert-shared" value="{cv('AWS_ACCESS_KEY_ID')}"
                   autocomplete="off">
          </div>
          <div class="field">
            <label>Secret Access Key</label>
            <input type="password" name="AWS_SECRET_ACCESS_KEY" class="cert-shared"
                   value="{cv('AWS_SECRET_ACCESS_KEY')}" autocomplete="new-password">
          </div>
        </div>
        <div class="field" style="margin-bottom:0">
          <label>Region</label>
          <input type="text" name="AWS_DEFAULT_REGION" class="cert-shared"
                 value="{cv('AWS_DEFAULT_REGION', 'us-east-1')}" autocomplete="off">
        </div>
      </div>

      <div id="dns-digitalocean" class="dns-section"{vis('digitalocean')}>
        <div class="field" style="margin-bottom:0">
          <label>API Token</label>
          <input type="password" name="DO_API_KEY" class="cert-shared" value="{cv('DO_API_KEY')}"
                 autocomplete="new-password">
        </div>
      </div>

      <div id="dns-godaddy" class="dns-section"{vis('godaddy')}>
        <div class="form-2col">
          <div class="field">
            <label>API Key</label>
            <input type="text" name="GD_Key" class="cert-shared" value="{cv('GD_Key')}" autocomplete="off">
          </div>
          <div class="field">
            <label>API Secret</label>
            <input type="password" name="GD_Secret" class="cert-shared" value="{cv('GD_Secret')}"
                   autocomplete="new-password">
          </div>
        </div>
      </div>

      <div id="dns-infoblox" class="dns-section"{vis('infoblox')}>
        <div class="form-2col">
          <div class="field">
            <label>Grid Master Host <span class="hint">(hostname or IP)</span></label>
            <input type="text" name="INFOBLOX_HOST" class="cert-shared" value="{cv('INFOBLOX_HOST')}"
                   autocomplete="off">
          </div>
          <div class="field">
            <label>Username</label>
            <input type="text" name="INFOBLOX_USERNAME" class="cert-shared" value="{cv('INFOBLOX_USERNAME')}"
                   autocomplete="off">
          </div>
        </div>
        <div class="form-2col">
          <div class="field">
            <label>Password</label>
            <input type="password" name="INFOBLOX_PASSWORD" class="cert-shared" value="{cv('INFOBLOX_PASSWORD')}"
                   autocomplete="new-password">
          </div>
          <div class="field">
            <label>DNS View <span class="hint">(default: default)</span></label>
            <input type="text" name="INFOBLOX_VIEW" class="cert-shared" value="{cv('INFOBLOX_VIEW', 'default')}"
                   autocomplete="off">
          </div>
        </div>
        <div class="form-2col" style="margin-bottom:0">
          <div class="field">
            <label>WAPI Version <span class="hint">(default: 2.5)</span></label>
            <input type="text" name="INFOBLOX_WAPI_VERSION" class="cert-shared"
                   value="{cv('INFOBLOX_WAPI_VERSION', '2.5')}" autocomplete="off">
          </div>
          <div class="field">
            <label>SSL Verify <span class="hint">(true/false)</span></label>
            <input type="text" name="INFOBLOX_SSL_VERIFY" class="cert-shared"
                   value="{cv('INFOBLOX_SSL_VERIFY', 'true')}" autocomplete="off">
          </div>
        </div>
      </div>

      <div id="dns-rfc2136" class="dns-section"{vis('rfc2136')}>
        <div class="form-2col">
          <div class="field">
            <label>Nameserver <span class="hint">(host or host:port)</span></label>
            <input type="text" name="RFC2136_NAMESERVER" class="cert-shared" value="{cv('RFC2136_NAMESERVER')}"
                   autocomplete="off">
          </div>
          <div class="field">
            <label>TSIG Key Name <span class="hint">(leave blank for unsigned updates)</span></label>
            <input type="text" name="RFC2136_TSIG_KEY" class="cert-shared" value="{cv('RFC2136_TSIG_KEY')}"
                   autocomplete="off">
          </div>
        </div>
        <div class="form-2col">
          <div class="field">
            <label>TSIG Secret</label>
            <input type="password" name="RFC2136_TSIG_SECRET" class="cert-shared"
                   value="{cv('RFC2136_TSIG_SECRET')}" autocomplete="new-password">
          </div>
          <div class="field">
            <label>TSIG Algorithm <span class="hint">(default: hmac-md5)</span></label>
            <input type="text" name="RFC2136_TSIG_ALGORITHM" class="cert-shared"
                   value="{cv('RFC2136_TSIG_ALGORITHM', 'hmac-md5')}" autocomplete="off">
          </div>
        </div>
        <div class="field" style="margin-bottom:0">
          <label>DNS Timeout <span class="hint">(seconds, default: 10)</span></label>
          <input type="text" name="RFC2136_DNS_TIMEOUT" class="cert-shared"
                 value="{cv('RFC2136_DNS_TIMEOUT', '10')}" autocomplete="off">
        </div>
      </div>
    </div>'''
    if disabled:
        return f'<fieldset disabled style="border:0;padding:0;margin:0">{html}</fieldset>'
    return html


def _dns_credential_select_html(selected_id: str, disabled: bool = False) -> str:
    """Render a <select name="dns_credential_id"> populated from existing DNS
    Credentials, plus a link to manage them. Used by the Certificate Profile
    form and the Add/Edit Server form in place of the old inline DNS
    Provider card.
    """
    creds = list_dns_credentials()
    selected_id = str(selected_id or "").strip()
    if creds:
        opts = "".join(
            f'<option value="{_esc(c["id"])}"{" selected" if c["id"] == selected_id else ""}>'
            f'{_esc(c["id"])} ({_esc(c.get("dns_provider", ""))})</option>'
            for c in creds
        )
        empty_opt = '<option value="">— Select a DNS Credential —</option>' if not selected_id else ""
        select_html = (
            f'<select name="dns_credential_id" id="dns_credential_id" class="cert-shared">'
            f'{empty_opt}{opts}</select>'
        )
    else:
        select_html = (
            '<select name="dns_credential_id" id="dns_credential_id" class="cert-shared">'
            '<option value="">— No DNS Credentials yet —</option></select>'
        )
    html = f'''
    <div class="card" style="margin-bottom:1.5rem">
      <div class="form-section-title">DNS Credential</div>
      <div class="field" style="margin-bottom:0">
        <label>DNS Credential</label>
        {select_html}
        <p class="hint" style="margin:0.4rem 0 0">
          <a href="/settings/dns-credentials" style="color:var(--accent)">Manage DNS Credentials</a>
        </p>
      </div>
    </div>'''
    if disabled:
        return f'<fieldset disabled style="border:0;padding:0;margin:0">{html}</fieldset>'
    return html


def _profile_tabs_html(active: str) -> str:
    """Tab bar shared by the Certificate Profiles and DNS Credentials list
    pages, so DNS Credentials is reachable without a separate top-nav entry.
    """
    def tab(href, label, slug):
        cls = "subtab active" if slug == active else "subtab"
        return f'<a href="{href}" class="{cls}">{label}</a>'
    return (
        '<div class="subtabs">'
        + tab("/settings/profiles", "Certificate Profiles", "cert-profiles")
        + tab("/settings/dns-credentials", "DNS Credentials", "dns-credentials")
        + '</div>'
    )


def _profile_list_page(username: str, flash_type: str = "", flash_msg: str = "") -> str:
    flash_html = ""
    if flash_msg:
        flash_html = f'<div class="flash flash-{_esc(flash_type)}">{_esc(flash_msg)}</div>'

    profiles = list_certificate_profiles()
    if not profiles:
        rows = ('<tr><td colspan="4"><div class="empty">'
                'No certificate profiles yet.&nbsp; '
                '<a href="/settings/profiles/new" style="color:var(--accent)">Create one</a> '
                'to define a certificate once and attach servers to it.'
                '</div></td></tr>')
    else:
        rows = ""
        for p in profiles:
            pid     = str(p.get("certificate_id", "")).strip()
            pid_esc = _esc(pid)
            domain  = _esc(p.get("domain", ""))
            cred_id = str(p.get("dns_credential_id", "")).strip()
            prov    = _esc((get_dns_credential(cred_id) or {}).get("dns_provider", "") or cred_id)
            acme    = _esc(p.get("acme_server", "letsencrypt"))
            members = list_profile_members(pid)
            domain_html = (f'<br><span class="hint">{domain}</span>'
                           if domain and domain != pid_esc else "")
            members_html = "<br>".join(
                f'{_esc(m.get("label", ""))} <span class="hint">({_esc(m.get("target_type", "clearpass"))})</span>'
                for m in members
            ) or '<span class="hint">No targets yet</span>'
            if members:
                action_btn = (
                    f'<form method="POST" action="/settings/profiles/{pid_esc}/detach" style="display:inline"'
                    f' onsubmit="return confirm(\'Detach all {len(members)} target(s) from this profile? '
                    f'Each keeps its current ACME/DNS values but will no longer share edits.\')">'
                    f'<button type="submit" class="btn btn-danger">Detach All</button>'
                    f'</form>'
                )
            else:
                action_btn = (
                    f'<form method="POST" action="/settings/profiles/{pid_esc}/delete" style="display:inline"'
                    f' onsubmit="return confirm(\'Delete certificate profile {pid_esc}?\')">'
                    f'<button type="submit" class="btn btn-danger">Delete</button>'
                    f'</form>'
                )
            rows += (
                f'<tr>'
                f'<td style="font-family:monospace;font-size:0.78rem">{pid_esc}{domain_html}</td>'
                f'<td>{prov} <span class="hint">/ {acme}</span></td>'
                f'<td style="font-size:0.78rem">{members_html}</td>'
                f'<td style="text-align:right;white-space:nowrap">'
                f'<a href="/settings/add?profile={_url_quote(pid)}" class="btn btn-ghost">+ Add server</a> '
                f'<a href="/settings/profiles/edit/{pid_esc}" class="btn btn-ghost">Edit</a> '
                f'{action_btn}'
                f'</td>'
                f'</tr>'
            )

    body = f"""
<div class="app">
  <div class="page-hdr">
    <span class="page-title">Certificate Profiles</span>
    <a href="/settings/profiles/new" class="btn btn-primary">&#43; New profile</a>
  </div>
  {_profile_tabs_html("cert-profiles")}
  {flash_html}
  <p style="font-size:0.78rem;color:var(--muted);margin-bottom:0.6rem">
    A certificate profile is the ACME/DNS configuration shared by every server that has the
    same Certificate Profile ID. Edit it here once to update every target that shares it.
  </p>
  <p style="font-size:0.78rem;color:var(--muted);margin-bottom:0.6rem">
    <strong>Creating a profile:</strong> use <em>+ New profile</em> to define the domain, ACME
    account and DNS credential once, then attach servers with <em>+ Add server</em>. Adding a
    server with a new Certificate Profile ID still creates one implicitly.
  </p>
  <div class="card" style="overflow-x:auto">
    <table class="settings-table" style="min-width:48rem">
      <thead><tr>
        <th>Profile</th><th>DNS / ACME</th><th>Members</th><th></th>
      </tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
</div>"""
    return _base("Certificate Profiles", body,
                 nav_user=username, active="profiles", show_nav=True)


def _profile_form_page(profile_id: str, values: dict, error: str = "",
                       username: str = "") -> str:
    err_html = f'<div class="flash flash-err">{_esc(error)}</div>' if error else ""
    if not profile_id:
        return _profile_create_page(values, err_html, username)
    members = list_profile_members(profile_id)
    members_html = "".join(
        f'<li>{_esc(m.get("label", ""))} <span class="hint">'
        f'({_esc(m.get("target_type", "clearpass"))})</span></li>'
        for m in members
    )

    show_cert_types = not members or any(
        cert_slot_keys(m.get("target_type", "clearpass")) for m in members)
    save_confirm = (
        f"return confirm('Save changes to this profile? It updates all {len(members)} target(s) that share it.')"
        if members else "return true"
    )
    rename_confirm = _confirm_attr(
        f"Rename certificate profile '{profile_id}' for all {len(members)} target(s)?\n\n"
        "The certificate directory on disk is renamed too \u2014 "
        "already-issued certificates are kept, not reissued."
    )
    body = f"""
<div class="app">
  <div class="page-hdr">
    <span class="page-title">Edit Certificate Profile</span>
    <a href="/settings/profiles" class="btn btn-ghost">&#8592; Back</a>
  </div>
  {err_html}
  <div class="card" style="margin-bottom:1rem">
    <div class="form-section-title">Shared by</div>
    <ul style="margin:0;padding-left:1.2rem;font-size:0.82rem">{members_html or '<li class="hint">No targets yet</li>'}</ul>
    <p class="hint" style="margin:0.6rem 0 0">
      Saving below updates these {len(members)} target(s) at once.
      <a href="/settings/add?profile={_url_quote(profile_id)}" style="color:var(--accent)">+ Add server</a>
    </p>
  </div>
  <div class="card" style="margin-bottom:1rem">
    <div class="form-section-title">Rename Profile</div>
    <form method="POST" action="/settings/profiles/{_esc(profile_id)}/rename"
          onsubmit="{rename_confirm}"
          style="display:flex;gap:0.6rem;align-items:flex-end;flex-wrap:wrap">
      <div class="field" style="margin-bottom:0;flex:1;min-width:16rem">
        <label>Certificate Profile ID</label>
        <input type="text" name="certificate_id" value="{_esc(profile_id)}" required
               placeholder="e.g. myserver.example.com-prod" pattern="[A-Za-z0-9_.\\-]+">
      </div>
      <button type="submit" class="btn btn-warn">Rename</button>
    </form>
  </div>
  <form method="POST" action="/settings/profiles/edit/{_esc(profile_id)}"
        onsubmit="{save_confirm}">
    {_identity_fields_html(values, show_cert_types=show_cert_types)}
    {_dns_credential_select_html(values.get("dns_credential_id", ""))}
    <div style="display:flex;gap:0.75rem;justify-content:flex-end;margin-bottom:2rem">
      <a href="/settings/profiles" class="btn btn-ghost">Cancel</a>
      <button type="submit" class="btn btn-primary">Save Changes</button>
    </div>
  </form>
</div>
<script>
function switchAcme(val) {{
  document.getElementById('acme-eab-section').style.display = (val === 'zerossl') ? '' : 'none';
  document.getElementById('acme-custom-section').style.display = (val === 'custom') ? '' : 'none';
}}
function toggleSplitHorizon(on) {{
  document.getElementById('split-horizon-resolvers').style.display = on ? '' : 'none';
}}
</script>"""
    return _base("Edit Certificate Profile", body,
                 nav_user=username, active="profiles", show_nav=True)


def _profile_create_page(values: dict, err_html: str, username: str) -> str:
    """Form for a new, standalone certificate profile (no targets yet)."""
    pid = _esc(str(values.get("certificate_id", "")))
    body = f"""
<div class="app">
  <div class="page-hdr">
    <span class="page-title">New Certificate Profile</span>
    <a href="/settings/profiles" class="btn btn-ghost">&#8592; Back</a>
  </div>
  {err_html}
  <p style="font-size:0.78rem;color:var(--muted);margin-bottom:0.8rem">
    Define the certificate once (domain, ACME account, DNS credential). Servers you add to this
    profile later reuse these settings and are issued the same certificate.
  </p>
  <form method="POST" action="/settings/profiles/new">
    <div class="card" style="margin-bottom:1rem">
      <div class="field" style="margin-bottom:0">
        <label>Certificate Profile ID</label>
        <input type="text" name="certificate_id" value="{pid}" required
               placeholder="e.g. myserver.example.com-prod" pattern="[A-Za-z0-9_.\\-]+">
        <p class="hint" style="margin:0.4rem 0 0">Letters, numbers, '.', '_' and '-'. It names the certificate directory on disk.</p>
      </div>
    </div>
    {_identity_fields_html(values)}
    {_dns_credential_select_html(values.get("dns_credential_id", ""))}
    <div style="display:flex;gap:0.75rem;justify-content:flex-end;margin-bottom:2rem">
      <a href="/settings/profiles" class="btn btn-ghost">Cancel</a>
      <button type="submit" class="btn btn-primary">Create Profile</button>
    </div>
  </form>
</div>
<script>
function switchAcme(val) {{
  document.getElementById('acme-eab-section').style.display = (val === 'zerossl') ? '' : 'none';
  document.getElementById('acme-custom-section').style.display = (val === 'custom') ? '' : 'none';
}}
function toggleSplitHorizon(on) {{
  document.getElementById('split-horizon-resolvers').style.display = on ? '' : 'none';
}}
</script>"""
    return _base("New Certificate Profile", body,
                 nav_user=username, active="profiles", show_nav=True)


def _dns_credential_list_page(username: str, flash_type: str = "", flash_msg: str = "") -> str:
    flash_html = ""
    if flash_msg:
        flash_html = f'<div class="flash flash-{_esc(flash_type)}">{_esc(flash_msg)}</div>'

    creds = list_dns_credentials()
    if not creds:
        rows = ('<tr><td colspan="3"><div class="empty">'
                'No DNS Credentials yet.&nbsp; '
                '<a href="/settings/dns-credentials/new" style="color:var(--accent)">Add one</a> '
                'to reuse a DNS vendor account across multiple Certificate Profiles.'
                '</div></td></tr>')
    else:
        rows = ""
        for c in creds:
            cid     = str(c.get("id", "")).strip()
            cid_esc = _esc(cid)
            prov    = _esc(c.get("dns_provider", ""))
            owners  = dns_credential_owner_ids(cid)
            owners_html = "<br>".join(_esc(o) for o in owners) or '<span class="hint">(unused)</span>'
            rows += (
                f'<tr>'
                f'<td style="font-family:monospace;font-size:0.78rem">{cid_esc}</td>'
                f'<td>{prov}</td>'
                f'<td style="font-size:0.78rem">{owners_html}</td>'
                f'<td style="text-align:right;white-space:nowrap">'
                f'<a href="/settings/dns-credentials/edit/{cid_esc}" class="btn btn-ghost">Edit</a> '
                f'<form method="POST" action="/settings/dns-credentials/{cid_esc}/delete" style="display:inline"'
                f' onsubmit="return confirm(\'Delete DNS Credential \\\'{cid_esc}\\\'? '
                f'{len(owners)} certificate profile(s) will be detached from it.\')">'
                f'<button type="submit" class="btn btn-danger">Delete</button>'
                f'</form>'
                f'</td>'
                f'</tr>'
            )

    body = f"""
<div class="app">
  <div class="page-hdr">
    <span class="page-title">DNS Credentials</span>
    <a href="/settings/dns-credentials/new" class="btn btn-primary">+ Add DNS Credential</a>
  </div>
  {_profile_tabs_html("dns-credentials")}
  {flash_html}
  <p style="font-size:0.78rem;color:var(--muted);margin-bottom:0.6rem">
    A DNS Credential is a reusable DNS vendor account (e.g. a Cloudflare API token) that any
    number of Certificate Profiles or servers can point at via its DNS Credential ID.
  </p>
  <div class="card" style="overflow-x:auto">
    <table class="settings-table" style="min-width:40rem">
      <thead><tr>
        <th>DNS Credential</th><th>Provider</th><th>Used by</th><th></th>
      </tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
</div>"""
    return _base("DNS Credentials", body,
                 nav_user=username, active="profiles", show_nav=True)


def _dns_credential_form_page(cred_id: str, values: dict, error: str = "",
                              username: str = "") -> str:
    err_html = f'<div class="flash flash-err">{_esc(error)}</div>' if error else ""
    is_edit = bool(cred_id)
    owners = dns_credential_owner_ids(cred_id) if is_edit else []

    existing_ids_json = json.dumps([c["id"] for c in list_dns_credentials()])
    id_field_html = (
        f'<input type="hidden" name="dns_credential_id" value="{_esc(cred_id)}">'
        if is_edit else
        f'''<div class="field" style="margin-bottom:0">
            <label>DNS Credential ID</label>
            <input type="text" name="dns_credential_id" id="dns_credential_id_input" required
                   placeholder="e.g. cloudflare-main" pattern="[A-Za-z0-9_.\\-]+"
                   oninput="checkDnsCredentialIdConflict(this.value)" onblur="checkDnsCredentialIdConflict(this.value)">
            <p id="dns-credential-id-notice" class="hint" style="display:none;color:var(--warn,#b45309);margin:0.4rem 0 0"></p>
          </div>
          <script>window.DNS_CREDENTIAL_IDS = {existing_ids_json};</script>'''
    )

    rename_html = ""
    if is_edit:
        rename_html = f"""
  <div class="card" style="margin-bottom:1rem">
    <div class="form-section-title">Rename DNS Credential</div>
    <form method="POST" action="/settings/dns-credentials/{_esc(cred_id)}/rename"
          onsubmit="return confirm('Rename DNS Credential \\'{_esc(cred_id)}\\'?')"
          style="display:flex;gap:0.6rem;align-items:flex-end;flex-wrap:wrap">
      <div class="field" style="margin-bottom:0;flex:1;min-width:16rem">
        <label>DNS Credential ID</label>
        <input type="text" name="new_id" value="{_esc(cred_id)}" required
               placeholder="e.g. cloudflare-main" pattern="[A-Za-z0-9_.\\-]+">
      </div>
      <button type="submit" class="btn btn-warn">Rename</button>
    </form>
  </div>"""

    owners_html = ""
    if is_edit:
        owners_list = "".join(f'<li>{_esc(o)}</li>' for o in owners) or '<li class="hint">(none)</li>'
        owners_html = f"""
  <div class="card" style="margin-bottom:1rem">
    <div class="form-section-title">Used by</div>
    <ul style="margin:0;padding-left:1.2rem;font-size:0.82rem">{owners_list}</ul>
    <p class="hint" style="margin:0.6rem 0 0">
      Saving below updates these {len(owners)} certificate profile(s) at once.
    </p>
  </div>"""

    action = f'/settings/dns-credentials/edit/{_esc(cred_id)}' if is_edit else '/settings/dns-credentials/new'

    body = f"""
<div class="app">
  <div class="page-hdr">
    <span class="page-title">{"Edit" if is_edit else "Add"} DNS Credential</span>
    <a href="/settings/dns-credentials" class="btn btn-ghost">&#8592; Back</a>
  </div>
  {err_html}
  {owners_html}
  {rename_html}
  <form method="POST" action="{action}">
    <div class="card" style="margin-bottom:1.5rem">
      <div class="form-section-title">DNS Credential ID</div>
      {id_field_html}
    </div>
    {_dns_credential_fields_html(values)}
    <div style="display:flex;gap:0.75rem;justify-content:flex-end;margin-bottom:2rem">
      <a href="/settings/dns-credentials" class="btn btn-ghost">Cancel</a>
      <button type="submit" class="btn btn-primary">Save Changes</button>
    </div>
  </form>
</div>
<script>
function switchDns(val) {{
  document.querySelectorAll('.dns-section').forEach(function(el) {{
    var active = el.id === 'dns-' + val;
    el.style.display = active ? '' : 'none';
    el.querySelectorAll('input').forEach(function(inp) {{ inp.disabled = !active; }});
  }});
}}
switchDns(document.getElementById('dns_provider').value);
function checkDnsCredentialIdConflict(value) {{
  var notice = document.getElementById('dns-credential-id-notice');
  if (!notice) return;
  if (value && (window.DNS_CREDENTIAL_IDS || []).indexOf(value) !== -1) {{
    notice.style.display = '';
    notice.textContent = "'" + value + "' is already used by another DNS Credential — " +
      'saving will fail. Choose a different ID or edit that credential instead.';
  }} else {{
    notice.style.display = 'none';
  }}
}}
</script>"""
    return _base("DNS Credential", body,
                 nav_user=username, active="profiles", show_nav=True)


def _settings_form_page(server: dict = None, error: str = "",
                        is_edit: bool = False, username: str = "") -> str:
    if server is None:
        server = _default_server_from_env()

    s       = _resolve_target_fields(server)
    sid     = _esc(str(s.get("id", "")))
    action  = f'/settings/edit/{sid}' if is_edit else '/settings/add'
    title   = "Edit Server" if is_edit else "Add Server"
    submit  = "Save Changes" if is_edit else "Add Server"

    err_html = f'<div class="flash flash-err">{_esc(error)}</div>' if error else ""

    # Shorthand helpers (closures over s / creds)
    def fv(k, d=""):  return _esc(str(s.get(k, d)))
    def sel(v, t):    return " selected" if v == t else ""

    verify     = " checked" if s.get("cppm_verify_ssl") else ""
    profile_id = str(s.get("certificate_id", "")).strip()
    siblings = (
        [m for m in list_profile_members(profile_id) if m.get("id") != s.get("id")]
        if is_edit and profile_id else []
    )
    cur_type = s.get("target_type", "clearpass")
    target_type_options = "".join(
        f'<option value="{_esc(t)}"{sel(cur_type, t)}>{_esc(spec["label"])}</option>'
        for t, spec in TARGET_TYPES.items()
    )
    acme_dns_fields_html = (
        _identity_fields_html(s, disabled=bool(siblings))
        + _dns_credential_select_html(s.get("dns_credential_id", ""), disabled=bool(siblings))
    )
    shared_profile_notice = ""
    if siblings:
        shared_profile_notice = f'''
    <div class="flash flash-warn" style="margin-bottom:1rem">
      This target shares its ACME/DNS configuration with {len(siblings)} other target(s)
      on Certificate Profile <strong>{_esc(profile_id)}</strong> — the fields below are
      read-only here. <a href="/settings/profiles/edit/{_esc(profile_id)}" style="color:var(--accent)">Edit the profile</a>
      to change them for all shared targets, or
      <form method="POST" action="/settings/detach/{sid}" style="display:inline"
            onsubmit="return confirm('Detach this target from the profile? It will keep its current ACME/DNS values but changes here will no longer propagate to {_esc(profile_id)}.')">
        <button type="submit" class="btn btn-ghost" style="padding:0;text-decoration:underline;border:0;background:none;color:var(--accent)">detach this target</button>
      </form> to make them editable here instead.
    </div>'''
    # Certificate Profile ID field — a dropdown of existing profiles (add mode
    # only) lets a new server reuse another target's ACME/DNS configuration.
    # The backend (_inherit_certificate_profile) already re-derives the shared
    # fields from the matching profile on save regardless of what the form
    # posts for them; the dropdown + auto-fill below is purely to make that
    # behavior visible and to save re-typing.
    # Certificate profiles are loaded in both modes now: add-mode uses them for
    # the "share an existing profile" dropdown, edit-mode just needs them (via
    # window.CERT_PROFILES below) to warn if the typed ID collides with a
    # *different* existing profile (checkCertIdConflict(), shared <script>
    # block below) -- otherwise a hand-typed ID match silently overwrites
    # whatever's on screen via _inherit_certificate_profile on save.
    profiles = list_certificate_profiles()
    own_id = profile_id if is_edit else ""
    other_profiles = [p for p in profiles if str(p.get("certificate_id", "")).strip() != own_id]
    profiles_json = json.dumps({
        str(p.get("certificate_id", "")).strip(): {
            "label":            p.get("label", ""),
            "member_count":     len(list_profile_members(str(p.get("certificate_id", "")).strip())),
            "domain":           p.get("domain", ""),
            "san_dns":          p.get("san_dns") or [],
            "acme_email":       p.get("acme_email", ""),
            "acme_server":      p.get("acme_server", ""),
            "dns_credential_id": p.get("dns_credential_id", ""),
            "eab_kid":          p.get("eab_kid", ""),
            "eab_hmac_key":     p.get("eab_hmac_key", ""),
            "cert_types":       p.get("cert_types") or [],
            "split_horizon_dns": bool(p.get("split_horizon_dns")),
            "split_horizon_resolvers": p.get("split_horizon_resolvers") or [],
        }
        for p in other_profiles
    }).replace("</", "<\\/")
    cert_slots_json = json.dumps(
        {t: list(cert_slot_keys(t)) for t in TARGET_TYPES}).replace("</", "<\\/")
    all_slots_json = json.dumps(list(cert_slot_keys())).replace("</", "<\\/")
    cert_profiles_script = (
        f'<script>window.CERT_PROFILES = {profiles_json};'
        f'var CERT_SLOTS = {cert_slots_json}; var ALL_CERT_SLOTS = {all_slots_json};'
        f'window.CERT_ID_AUTOSUGGEST = {"false" if is_edit else "true"};</script>'
    )
    if not is_edit:
        # ?profile=<id> preselects an existing profile; ?new_profile=1 focuses the ID field.
        cert_profiles_script += '''<script>
window.addEventListener('DOMContentLoaded', function() {
  var q = new URLSearchParams(location.search);
  var sel = document.getElementById('cert_profile_select');
  var want = q.get('profile');
  if (want && sel && (window.CERT_PROFILES || {})[want]) {
    sel.value = want; applyCertProfile(want);
  } else if (q.get('new_profile')) {
    var i = document.getElementById('certificate_id_input');
    if (i) { i.focus(); }
  }
});
</script>'''

    if is_edit:
        cert_profile_field_html = f'''
      <div class="field">
        <label>Certificate Profile ID <span class="hint">(reuse this value on other targets, of any target type, to share this ACME/DNS config)</span></label>
        <input type="text" name="certificate_id" id="certificate_id_input" value="{fv('certificate_id')}" required
               placeholder="e.g. myserver.example.com-prod" pattern="[A-Za-z0-9_.-]+"
               oninput="this.dataset.touched='1'; checkCertIdConflict(this.value)" onblur="checkCertIdConflict(this.value)">
        <div class="hint" id="cert-profile-notice" style="display:none;margin-top:0.35rem;color:var(--accent)"></div>
      </div>'''
    elif other_profiles:
        profile_options = "".join(
            f'<option value="{_esc(pid)}">{_esc(pid)} &mdash; {_esc(p.get("label") or p.get("domain") or server_host(p))}</option>'
            for p in other_profiles
            for pid in [str(p.get("certificate_id", "")).strip()]
        )
        cert_profile_field_html = f'''
      <div class="field">
        <label>Certificate Profile <span class="hint">(share one certificate's ACME/DNS config across multiple targets, of any target type)</span></label>
        <select id="cert_profile_select" onchange="applyCertProfile(this.value)">
          <option value="">+ Create new certificate profile</option>
          {profile_options}
        </select>
      </div>
      <div class="field">
        <label>Certificate Profile ID</label>
        <input type="text" name="certificate_id" id="certificate_id_input" value="{fv('certificate_id')}" required
               placeholder="e.g. myserver.example.com-prod" pattern="[A-Za-z0-9_.-]+"
               oninput="this.dataset.touched='1'; checkCertIdConflict(this.value)" onblur="checkCertIdConflict(this.value)">
        <div class="hint" id="cert-profile-notice" style="display:none;margin-top:0.35rem;color:var(--accent)"></div>
      </div>'''
    else:
        cert_profile_field_html = f'''
      <div class="field">
        <label>Certificate Profile ID <span class="hint">(reuse this value on other targets, of any target type, to share this ACME/DNS config)</span></label>
        <input type="text" name="certificate_id" id="certificate_id_input" value="{fv('certificate_id')}" required
               placeholder="e.g. myserver.example.com-prod" pattern="[A-Za-z0-9_.-]+"
               oninput="this.dataset.touched='1'; checkCertIdConflict(this.value)" onblur="checkCertIdConflict(this.value)">
        <div class="hint" id="cert-profile-notice" style="display:none;margin-top:0.35rem;color:var(--accent)"></div>
      </div>'''

    # Form body — f-string with all interpolated Python values.
    del_section = ""
    if is_edit:
        removal_scope = (", or remove files already deployed to the host"
                         if s.get("target_type") == "linux_ssh" else " on ClearPass")
        del_section = f"""
    <div class="card" style="margin-bottom:1rem;border-color:var(--danger)">
      <div class="form-section-title" style="color:var(--danger)">Remove Server</div>
      <div style="display:flex;align-items:center;justify-content:space-between;gap:1rem;flex-wrap:wrap">
        <p style="font-size:0.78rem;color:var(--muted);margin:0;max-width:32rem">
          Permanently remove this server's configuration. This does not revoke or delete
          already-issued certificates{removal_scope}.
        </p>
        <div>
          <button type="button" class="btn btn-danger" id="del-btn-{sid}"
                  onclick="showDelConfirm('{sid}')">Delete Server</button>
          <span id="del-conf-{sid}" style="display:none;align-items:center;gap:0.4rem;flex-wrap:nowrap">
            <span style="font-size:0.78rem;color:var(--muted);white-space:nowrap">Delete '{fv('label')}'?</span>
            <form method="POST" action="/settings/delete" style="display:inline">
              <input type="hidden" name="id" value="{sid}">
              <button type="submit" class="btn btn-danger">Yes, Delete</button>
            </form>
            <button type="button" class="btn btn-ghost" onclick="hideDelConfirm('{sid}')">Cancel</button>
          </span>
        </div>
      </div>
    </div>"""

    # JavaScript is in a separate raw string appended below (no {{ }} issues).
    form = f"""
<div class="app">
  <div class="page-hdr">
    <span class="page-title">{title}</span>
    <a href="/settings" class="btn btn-ghost">&#8592; Back</a>
  </div>
  {err_html}
  {shared_profile_notice}
  <form method="POST" action="{action}">

    <div class="card" style="margin-bottom:1rem">
      <div class="form-section-title">Server Identity</div>
      <div class="field">
        <label>Label <span class="hint">(friendly name)</span></label>
        <input type="text" name="label" value="{fv('label')}" required
               placeholder="e.g. Production ClearPass">
      </div>
      <div class="field">
        <label>Target Type</label>
        <select name="target_type" id="target_type" onchange="switchTargetType(this.value)">
          {target_type_options}
        </select>
      </div>
      {cert_profile_field_html}
    </div>

    <div class="card target-section" id="section-clearpass" style="margin-bottom:1rem">
      <div class="form-section-title">ClearPass Server</div>
      <div class="form-2col">
        <div class="field">
          <label>Host / IP</label>
          <input type="text" name="cppm_host" value="{fv('cppm_host')}" required
                 placeholder="cppm.example.com">
        </div>
        <div class="field" style="padding-bottom:0.5rem">
          <label style="display:flex;align-items:center;gap:0.5rem;cursor:pointer;margin-bottom:0.5rem">
            <input type="checkbox" name="cppm_cluster_mode" id="cppm_cluster_mode" value="true"{(' checked' if s.get('cppm_cluster_mode') else '')}
                   style="width:auto;margin:0" onchange="onClusterModeChange(this)">
            Cluster mode <span class="hint">— upload to all ClearPass nodes</span>
          </label>
          <div id="cluster-check-bar" style="display:{('flex' if s.get('cppm_cluster_mode') else 'none')};align-items:center;gap:0.6rem">
            <input type="hidden" id="cluster-server-id" value="{sid}">
            <button type="button" class="btn btn-ghost" id="cluster-check-btn" onclick="runClusterCheck()">
              &#128270; Check nodes
            </button>
            <span id="cluster-check-spinner" style="display:none;font-size:0.78rem;color:var(--muted)">Checking…</span>
          </div>
          <div id="cluster-check-results" style="display:none;margin-top:0.75rem"></div>
        </div>
        <div class="field">
          <label>Client ID</label>
          <input type="text" name="cppm_client_id" value="{fv('cppm_client_id')}" required
                 autocomplete="off">
        </div>
      </div>
      <div class="form-2col">
        <div class="field">
          <label>Client Secret</label>
          <input type="password" name="cppm_client_secret" value="{fv('cppm_client_secret')}"
                 autocomplete="new-password">
        </div>
        <div class="field">
          <label>Cert Passphrase <span class="hint">(PKCS12 export)</span></label>
          <input type="password" name="cppm_cert_passphrase" value="{fv('cppm_cert_passphrase')}"
                 autocomplete="new-password">
        </div>
      </div>
      <div class="form-2col">
        <div class="field">
          <label>Callback Host <span class="hint">(Docker host LAN IP)</span>{_help_toggle('callback_host', 'The LAN IP of the Docker host &mdash; not the container IP. ClearPass fetches the certificate from this address. Find it with: <code>ip route get &lt;cppm-ip&gt;</code> &mdash; look for <code>src X.X.X.X</code>. Must be reachable from your ClearPass server on the callback port (default 8765).')}</label>
          <input type="text" name="cppm_callback_host" value="{fv('cppm_callback_host')}"
                 placeholder="10.0.0.5">
        </div>
        <div class="field">
          <label>Callback Port</label>
          <input type="number" name="cppm_callback_port"
                 value="{fv('cppm_callback_port', '8765')}"
                 min="1" max="65535">
        </div>
      </div>
      <div class="field" style="margin-bottom:0">
        <label style="display:flex;align-items:center;gap:0.5rem;cursor:pointer">
          <input type="checkbox" name="cppm_verify_ssl" value="true"{verify}
                 style="width:auto;margin:0">
          Verify SSL (enable after initial certificate install){_help_toggle('verify_ssl', 'Enable this <strong>after</strong> the first certificate has been successfully installed and is trusted by ClearPass. Enabling it before the cert is trusted will cause uploads to fail with an SSL verification error.')}
        </label>
      </div>
    </div>

    <div class="card target-section" id="section-linux_ssh" style="margin-bottom:1rem;display:none">
      <div class="form-section-title">Linux Server (SSH)</div>
      <div class="form-2col">
        <div class="field">
          <label>SSH Host / IP</label>
          <input type="text" name="ssh_host" id="ssh_host" value="{fv('ssh_host')}"
                 placeholder="server.example.com">
        </div>
        <div class="field">
          <label>SSH Port</label>
          <input type="number" name="ssh_port" value="{fv('ssh_port', '22')}" min="1" max="65535">
        </div>
      </div>
      <div class="field">
        <label>SSH User</label>
        <input type="text" name="ssh_user" id="ssh_user" value="{fv('ssh_user')}" autocomplete="off">
      </div>
      <div class="field">
        <label>Private Key <span class="hint">(primary — paste the PEM-format key)</span></label>
        <textarea name="ssh_private_key" id="ssh_private_key" rows="4" style="font-family:monospace;font-size:0.78rem"
                  placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;...&#10;-----END OPENSSH PRIVATE KEY-----"
                  autocomplete="off">{fv('ssh_private_key')}</textarea>
        <details style="margin:0.5rem 0 0">
          <summary style="cursor:pointer;font-size:0.78rem;color:var(--muted)">Best practice: use a dedicated deploy key, not your personal SSH key</summary>
          <div class="hint" style="margin-top:0.5rem;line-height:1.5">
            Generate a key just for this tool, so a leaked <code>servers.json</code> can't be
            used to reach anything else — run this on your own machine, not the target:
            <pre style="background:#0a0f1a;padding:0.5rem 0.6rem;border-radius:4px;font-size:0.72rem;overflow-x:auto;margin:0.4rem 0">ssh-keygen -t ed25519 -f ./acme-deploy-key -N "" -C "acme-deploy"</pre>
            On the target, create a low-privilege account (not root) and its cert directory:
            <pre style="background:#0a0f1a;padding:0.5rem 0.6rem;border-radius:4px;font-size:0.72rem;overflow-x:auto;margin:0.4rem 0">sudo useradd --system --create-home --home-dir /opt/acme-deploy --shell /bin/bash deploy
sudo mkdir -p /opt/acme-deploy/certs
sudo chown deploy:deploy /opt/acme-deploy/certs
sudo chmod 750 /opt/acme-deploy/certs</pre>
            Use a real shell (<code>/bin/bash</code>/<code>/bin/sh</code>), not
            <code>nologin</code> — this tool runs its deploy step as a remote SSH command, which
            a <code>nologin</code> shell silently blocks. Then install the public key and scope
            the account to just that directory — plus a narrow <code>sudoers</code> rule below
            if the reload command needs elevation:
            <pre style="background:#0a0f1a;padding:0.5rem 0.6rem;border-radius:4px;font-size:0.72rem;overflow-x:auto;margin:0.4rem 0">sudo mkdir -p /opt/acme-deploy/.ssh
sudo cp acme-deploy-key.pub /opt/acme-deploy/.ssh/authorized_keys
sudo chown -R deploy:deploy /opt/acme-deploy/.ssh
sudo chmod 700 /opt/acme-deploy/.ssh
sudo chmod 600 /opt/acme-deploy/.ssh/authorized_keys</pre>
            Paste the private half (<code>acme-deploy-key</code>, no passphrase — this runs
            unattended) into the field above. Full walkthrough and target-side examples:
            <a href="/help/linux-ssh-target#best-practice-full-setup-walkthrough" target="_blank"
               style="color:var(--accent)">Linux SSH Target docs</a>.
          </div>
        </details>
      </div>
      <div class="field">
        <label>Password <span class="hint">(fallback — only used if no private key is set)</span></label>
        <input type="password" name="ssh_password" value="{fv('ssh_password')}" autocomplete="new-password">
      </div>
      <div class="field">
        <label>Certificate Key Type</label>
        <select name="ssh_key_type">
          <option value="ecc"{sel(fv('ssh_key_type') or 'ecc', 'ecc')}>ECC (recommended)</option>
          <option value="rsa"{sel(fv('ssh_key_type') or 'ecc', 'rsa')}>RSA</option>
          <option value="both"{sel(fv('ssh_key_type') or 'ecc', 'both')}>Both (ECC and RSA)</option>
        </select>
        <div class="hint">The kind of certificate this server receives. ECC is the modern default; choose RSA for older software. <strong>Both</strong> deploys one of each, for services that can use either (e.g. FreeRADIUS). Check the documentation of the service you are configuring to confirm which key type it supports.</div>
      </div>
      <div class="field">
        <label>Remote Certificate Directory</label>
        <input type="text" name="remote_cert_dir" id="remote_cert_dir" value="{fv('remote_cert_dir')}"
               placeholder="e.g. /opt/acme-deploy/certs" oninput="updateConfigureHelper()">
        <div class="hint">Files are written here as <code>fullchain.pem</code> and <code>privkey.pem</code>. With <strong>Both</strong>, the names are <code>fullchain.ecc.pem</code>, <code>privkey.ecc.pem</code>, <code>fullchain.rsa.pem</code> and <code>privkey.rsa.pem</code>.</div>
      </div>
      <details style="margin:0.75rem 0">
        <summary style="cursor:pointer;font-size:0.85rem;color:var(--muted)">Show me how to configure...</summary>
        <div class="field" style="margin-top:0.5rem">
          <select id="configure_helper_service" onchange="updateConfigureHelper()">
            <option value="apache">Apache</option>
            <option value="nginx">nginx</option>
            <option value="frigate">Frigate (Docker)</option>
            <option value="freeradius">FreeRADIUS</option>
            <option value="docker">Generic Docker container</option>
          </select>
        </div>
        <pre id="configure_helper_snippet" style="font-size:0.75rem;background:var(--bg2,var(--sidebar-bg));border-radius:0.4rem;padding:0.6rem;overflow-x:auto"></pre>
        <div style="display:flex;align-items:center;gap:0.5rem">
          <span class="hint">Suggested reload command:</span>
          <code id="configure_helper_reload" style="font-size:0.75rem"></code>
          <button type="button" class="btn btn-ghost" onclick="useConfigureHelperReload()">Use this</button>
        </div>
      </details>
      <div class="field">
        <label>Services <span class="hint">(optional — what uses this certificate; shown in the server list, does not affect deployment)</span></label>
        <input type="text" name="services" id="services" value="{_esc(", ".join(s.get("services") or []))}"
               placeholder="Apache, Frigate" autocomplete="off" maxlength="400">
        <div class="svc-tags" style="margin-top:0.4rem">
          {"".join(f'<button type="button" class="svc-tag" style="cursor:pointer;background:none" onclick="addService(this.textContent)">{n}</button>' for n in ("Apache", "nginx", "Frigate", "Home Assistant", "Grafana", "Docker"))}
        </div>
      </div>
      <div class="field" style="margin-bottom:0">
        <label>Reload Command <span class="hint">(run on the target over the same SSH connection after deploy)</span></label>
        <input type="text" name="reload_command" id="reload_command" value="{fv('reload_command')}"
               placeholder="sudo systemctl reload nginx" autocomplete="off">
      </div>
      <div style="margin-top:0.75rem;display:flex;align-items:center;gap:0.6rem">
        <button type="button" class="btn btn-ghost" id="ssh-test-btn" onclick="runSshTest()">&#128270; Test Connection</button>
        <span id="ssh-test-spinner" style="display:none;font-size:0.78rem;color:var(--muted)">Testing…</span>
      </div>
      <div id="ssh-test-results" style="display:none;margin-top:0.75rem"></div>
    </div>

  {acme_dns_fields_html}

    <div style="display:flex;gap:0.75rem;justify-content:flex-end;margin-bottom:2rem">
      <a href="/settings" class="btn btn-ghost">Cancel</a>
      <button type="submit" class="btn btn-primary">{submit}</button>
    </div>
  </form>
  {del_section}
</div>"""

    # JavaScript — separate raw string: no {{ }} escaping needed.
    script = """
<script>
function switchTargetType(val) {
  document.querySelectorAll('.target-section').forEach(function(el) {
    var active = el.id === 'section-' + val;
    el.style.display = active ? '' : 'none';
    el.querySelectorAll('input, textarea, select').forEach(function(inp) {
      inp.disabled = !active;
    });
  });
  // Cert-type checkboxes come from the registry (CERT_SLOTS): show only the
  // slots this type offers, and disable the rest so they don't post.
  var slots = CERT_SLOTS[val] || [];
  document.querySelectorAll('.cert-slot').forEach(function(el) {
    var on = slots.indexOf(el.getAttribute('data-slot')) !== -1;
    el.style.display = on ? 'flex' : 'none';
    el.querySelector('input').disabled = !on;
  });
  document.querySelectorAll('.cert-types-field').forEach(function(el) {
    el.style.display = slots.length ? '' : 'none';
  });
  document.querySelectorAll('.cert-types-linux-note').forEach(function(el) {
    el.style.display = slots.length ? 'none' : '';
  });
}
var CONFIGURE_HELPER_SNIPPETS = {
  apache: {
    snippet: 'SSLCertificateFile      {{DIR}}/fullchain.pem\\nSSLCertificateKeyFile   {{DIR}}/privkey.pem',
    reload: 'sudo systemctl reload apache2'
  },
  nginx: {
    snippet: 'ssl_certificate      {{DIR}}/fullchain.pem;\\nssl_certificate_key  {{DIR}}/privkey.pem;',
    reload: 'sudo systemctl reload nginx'
  },
  frigate: {
    // Frigate's cert path is hardcoded to /etc/letsencrypt/live/frigate
    // inside the container (not configurable) — see
    // https://docs.frigate.video/configuration/tls/
    snippet: 'services:\\n  frigate:\\n    volumes:\\n      - {{DIR}}:/etc/letsencrypt/live/frigate:ro\\n'
      + '# After adding/changing this volumes line, run `docker compose up -d` to\\n'
      + '# recreate the container — `docker restart frigate` reuses the container\\n'
      + '# as already created and will NOT pick up a new/changed mount.\\n'
      + '#\\n'
      + '# No reload command is needed for routine renewals after that: Frigate\\n'
      + '# checks the fullchain.pem fingerprint every minute and reloads NGINX\\n'
      + '# itself. The reload command below is only a fallback if you want a\\n'
      + '# renewal to take effect immediately instead of within a minute.',
    reload: 'docker restart frigate'
  },
  freeradius: {
    // One cert/key pair serves both 802.1X (EAP) and RadSec. Set Certificate Key Type to
    // RSA for the widest supplicant compatibility, or Both for ECC + RSA files.
    snippet: '# mods-available/eap  (tls-config tls-common { ... })\\n'
      + 'certificate_file = {{DIR}}/fullchain.pem\\n'
      + 'private_key_file = {{DIR}}/privkey.pem\\n'
      + '#\\n'
      + '# The same pair works for RadSec (sites-available/tls).\\n'
      + '# The freeradius service user must be able to read privkey.pem, e.g. make\\n'
      + '# the deploy account a member of the freerad group and chmod 750 the directory.\\n'
      + '# FreeRADIUS loads certs at start, so use a restart, not a reload.',
    reload: 'sudo systemctl restart freeradius'
  },
  docker: {
    snippet: '# Bind-mount the directory read-only into the container:\\n#   -v {{DIR}}:{{DIR}}:ro\\n# Then reload or restart the container to pick up the new files.',
    reload: 'docker restart <container>'
  }
};
function updateConfigureHelper() {
  var svcEl = document.getElementById('configure_helper_service');
  var dirEl = document.getElementById('remote_cert_dir');
  if (!svcEl || !dirEl) return;
  var dir = dirEl.value || '/opt/acme-deploy/certs';
  var cfg = CONFIGURE_HELPER_SNIPPETS[svcEl.value];
  if (!cfg) return;
  document.getElementById('configure_helper_snippet').textContent = cfg.snippet.split('{{DIR}}').join(dir);
  document.getElementById('configure_helper_reload').textContent = cfg.reload.split('{{DIR}}').join(dir);
}
function useConfigureHelperReload() {
  var reload = document.getElementById('configure_helper_reload').textContent;
  if (reload) document.getElementById('reload_command').value = reload;
}
function addService(name) {
  var el = document.getElementById('services');
  var cur = el.value.split(',').map(function(x) { return x.trim(); }).filter(Boolean);
  if (cur.map(function(x) { return x.toLowerCase(); }).indexOf(name.toLowerCase()) < 0) cur.push(name);
  el.value = cur.join(', ');
}
function runSshTest() {
  var fields = ['ssh_host', 'ssh_port', 'ssh_user', 'ssh_private_key', 'ssh_password', 'remote_cert_dir', 'reload_command'];
  var body = fields.map(function(name) {
    var el = document.querySelector('#section-linux_ssh [name="' + name + '"]');
    return name + '=' + encodeURIComponent((el && el.value) || '');
  }).join('&');
  var btn = document.getElementById('ssh-test-btn');
  var spin = document.getElementById('ssh-test-spinner');
  var res = document.getElementById('ssh-test-results');
  btn.disabled = true;
  spin.style.display = '';
  res.style.display = 'none';
  res.innerHTML = '';
  fetch('/api/server/test-ssh', {method: 'POST',
    headers: {'Content-Type': 'application/x-www-form-urlencoded'}, body: body})
  .then(function(r) { return r.json(); })
  .then(function(data) {
    btn.disabled = false; spin.style.display = 'none';
    var colors = {ok: 'var(--success)', warn: 'var(--warning,#e8a000)', error: 'var(--danger)', unknown: 'var(--muted)'};
    var icons = {ok: '&#10003;', warn: '&#9888;', error: '&#10007;', unknown: '?'};
    var st = data.status || 'error';
    var html = '<div style="border:1px solid var(--border);border-radius:0.5rem;padding:0.6rem 0.75rem">';
    html += '<div style="display:flex;align-items:center;gap:0.4rem"><span style="color:' + (colors[st] || colors.error) + ';font-weight:700">' + (icons[st] || icons.error) + '</span>';
    html += '<span style="font-size:0.82rem">' + esc(data.message || '') + '</span></div>';
    if (data.remediation && data.remediation.length) {
      html += '<div style="font-size:0.75rem;color:var(--muted);background:var(--bg2,var(--sidebar-bg));border-radius:0.3rem;padding:0.5rem;margin-top:0.5rem">';
      html += '<strong>Fix:</strong><br>' + data.remediation.map(esc).join('<br>');
      html += '</div>';
    }
    html += '</div>';
    res.innerHTML = html;
    res.style.display = 'block';
  })
  .catch(function(err) {
    btn.disabled = false; spin.style.display = 'none';
    res.innerHTML = '<div class="hint" style="color:var(--danger)">Request failed: ' + esc(String(err)) + '</div>';
    res.style.display = 'block';
  });
}
function switchAcme(val) {
  var sec = document.getElementById('acme-custom-section');
  var urlInput = document.getElementById('acme_server_url');
  var eabSec = document.getElementById('acme-eab-section');
  var isCustom = val === 'custom';
  sec.style.display = isCustom ? '' : 'none';
  urlInput.required = isCustom;
  eabSec.style.display = val === 'zerossl' ? '' : 'none';
}
function toggleSplitHorizon(on) {
  document.getElementById('split-horizon-resolvers').style.display = on ? '' : 'none';
}
function setSharedFieldsDisabled(disabled) {
  document.querySelectorAll('.cert-shared').forEach(function(el) { el.disabled = disabled; });
}
function applyCertProfile(value) {
  var idInput = document.getElementById('certificate_id_input');
  var notice  = document.getElementById('cert-profile-notice');
  if (!value) {
    idInput.readOnly = false;
    idInput.value = '';
    ['domain', 'acme_email', 'EAB_KID', 'EAB_HMAC_KEY'].forEach(function(id) {
      var el = document.getElementById(id);
      if (el) el.value = '';
    });
    for (var i = 1; i <= 10; i++) {
      var san = document.querySelector('[name="san_dns_' + i + '"]');
      if (san) san.value = '';
    }
    document.getElementById('acme_server_url').value = '';
    var credSel = document.getElementById('dns_credential_id');
    if (credSel) credSel.value = '';
    ALL_CERT_SLOTS.forEach(function(slot) {
      var el = document.querySelector('[name="issue_' + slot + '"]');
      if (el) el.checked = true;
    });
    document.getElementById('split_horizon_dns').checked = false;
    document.querySelector('[name="split_horizon_resolvers"]').value = '';
    toggleSplitHorizon(false);
    setSharedFieldsDisabled(false);
    switchAcme(document.getElementById('acme_server').value);
    if (notice) notice.style.display = 'none';
    return;
  }
  var p = (window.CERT_PROFILES || {})[value];
  if (!p) return;
  idInput.value = value;
  idInput.readOnly = true;
  document.getElementById('domain').value = p.domain || '';
  document.getElementById('acme_email').value = p.acme_email || '';
  for (var j = 1; j <= 10; j++) {
    var sanEl = document.querySelector('[name="san_dns_' + j + '"]');
    if (sanEl) sanEl.value = (p.san_dns && p.san_dns[j - 1]) || '';
  }
  var rawAcme = p.acme_server || 'letsencrypt';
  var acmeSel = rawAcme.indexOf('http') === 0 ? 'custom' : rawAcme;
  document.getElementById('acme_server').value = acmeSel;
  document.getElementById('acme_server_url').value = acmeSel === 'custom' ? rawAcme : '';
  document.getElementById('EAB_KID').value = p.eab_kid || '';
  document.getElementById('EAB_HMAC_KEY').value = p.eab_hmac_key || '';
  var credSel2 = document.getElementById('dns_credential_id');
  if (credSel2) credSel2.value = p.dns_credential_id || '';
  var types = (p.cert_types || []).slice();
  if (types.indexOf('ecc') !== -1) types.push('https_ecc');
  if (types.indexOf('rsa') !== -1) { types.push('radius'); types.push('radsec'); }
  ALL_CERT_SLOTS.forEach(function(t) {
    var el = document.querySelector('[name="issue_' + t + '"]');
    if (el) el.checked = types.indexOf(t) !== -1;
  });
  document.getElementById('split_horizon_dns').checked = !!p.split_horizon_dns;
  document.querySelector('[name="split_horizon_resolvers"]').value = (p.split_horizon_resolvers || []).join(', ');
  toggleSplitHorizon(!!p.split_horizon_dns);
  switchAcme(acmeSel);
  setSharedFieldsDisabled(true);
  if (notice) {
    notice.style.display = '';
    notice.textContent = 'Populated from certificate profile "' + value + '". These fields are shared by every server on this profile — edit a server already on the profile to change them.';
  }
}
function slugifyCertId(value) {
  return (value || '').replace(/[^\\w.-]/g, '_').replace(/^[._-]+|[._-]+$/g, '');
}
function checkCertIdConflict(value) {
  var notice = document.getElementById('cert-profile-notice');
  if (!notice) return;
  var p = (window.CERT_PROFILES || {})[value];
  if (value && p) {
    notice.style.display = '';
    notice.textContent = "'" + value + "' is already used by profile " +
      (p.label ? '"' + p.label + '"' : '"' + value + '"') + ' (' + p.member_count +
      ' other target(s)) — saving will share its ACME/DNS config here, replacing what is shown below.';
  } else {
    notice.style.display = 'none';
  }
}
function suggestCertId() {
  if (!window.CERT_ID_AUTOSUGGEST) return;
  var idInput = document.getElementById('certificate_id_input');
  if (!idInput || idInput.dataset.touched === '1') return;
  var domainEl = document.getElementById('domain');
  idInput.value = slugifyCertId(domainEl ? domainEl.value : '');
  checkCertIdConflict(idInput.value);
}
(function() {
  switchAcme(document.getElementById('acme_server').value);
  switchTargetType(document.getElementById('target_type').value);
  updateConfigureHelper();
  var domainEl = document.getElementById('domain');
  if (domainEl) domainEl.addEventListener('input', suggestCertId);
})();
function onClusterModeChange(cb) {
  document.getElementById('cluster-check-bar').style.display = cb.checked ? 'flex' : 'none';
  if (!cb.checked) {
    document.getElementById('cluster-check-results').style.display = 'none';
    document.getElementById('cluster-check-results').innerHTML = '';
  }
}
function runClusterCheck() {
  var host   = (document.querySelector('[name="cppm_host"]') || {}).value || '';
  var cid    = (document.querySelector('[name="cppm_client_id"]') || {}).value || '';
  var sec    = (document.querySelector('[name="cppm_client_secret"]') || {}).value || '';
  var vssl   = (document.querySelector('[name="cppm_verify_ssl"]') || {}).checked ? 'true' : 'false';
  if (!host || !cid || !sec) {
    document.getElementById('cluster-check-results').style.display = 'block';
    document.getElementById('cluster-check-results').innerHTML =
      '<div class="hint" style="color:var(--danger)">Fill in Host / IP, Client ID, and Client Secret before checking nodes.</div>';
    return;
  }
  var btn = document.getElementById('cluster-check-btn');
  var spin = document.getElementById('cluster-check-spinner');
  var res  = document.getElementById('cluster-check-results');
  btn.disabled = true;
  spin.style.display = '';
  res.style.display = 'none';
  res.innerHTML = '';
  var body = 'cppm_host=' + encodeURIComponent(host)
    + '&cppm_client_id=' + encodeURIComponent(cid)
    + '&cppm_client_secret=' + encodeURIComponent(sec)
    + '&cppm_verify_ssl=' + encodeURIComponent(vssl)
    + '&server_id=' + encodeURIComponent((document.getElementById('cluster-server-id') || {}).value || '');
  fetch('/api/server/cluster-check', {method:'POST',
    headers:{'Content-Type':'application/x-www-form-urlencoded'}, body:body})
  .then(function(r){ return r.json(); })
  .then(function(data) {
    btn.disabled = false; spin.style.display = 'none';
    if (data.error) {
      res.innerHTML = '<div class="hint" style="color:var(--danger)">Error: ' + esc(data.error) + '</div>';
      res.style.display = 'block'; return;
    }
    var nodes = data.nodes || [];
    var html = '<div style="font-size:0.75rem;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;margin-bottom:0.4rem">Cluster Node Check</div>';
    var icons = {ok:'&#10003;', warn:'&#9888;', error:'&#10007;'};
    var colors = {ok:'var(--success)', warn:'var(--warning,#e8a000)', error:'var(--danger)'};
    nodes.forEach(function(node) {
      var st = node.status || 'error';
      var icon = icons[st] || icons.error;
      var col  = colors[st] || colors.error;
      var addr = node.address && node.address !== node.host ? ' <span style="color:var(--muted)">(' + esc(node.address) + ')</span>' : '';
      html += '<div style="border:1px solid var(--border);border-radius:0.5rem;padding:0.6rem 0.75rem;margin-bottom:0.5rem">';
      html += '<div style="display:flex;align-items:center;gap:0.4rem;margin-bottom:' + (node.error ? '0.35rem' : '0') + '">';
      html += '<span style="color:' + col + ';font-weight:700">' + icon + '</span>';
      html += '<strong style="font-size:0.82rem">' + esc(node.host || 'Unknown') + '</strong>' + addr;
      html += '</div>';
      if (node.error) {
        html += '<div style="font-size:0.78rem;color:var(--danger);margin-bottom:0.25rem">' + esc(node.error) + '</div>';
      }
      if (node.guidance) {
        html += '<div style="font-size:0.75rem;color:var(--muted);background:var(--bg2,var(--sidebar-bg));border-radius:0.3rem;padding:0.35rem 0.5rem;margin-top:0.2rem">'
          + '<strong>Fix:</strong> ' + esc(node.guidance) + '</div>';
      }
      if (st === 'ok' && node.services && node.services.length) {
        var svcs = node.services.map(function(s){ return s.service_name; }).join(', ');
        html += '<div style="font-size:0.72rem;color:var(--muted);margin-top:0.2rem">Services: ' + esc(svcs) + '</div>';
      }
      html += '</div>';
    });
    if (!nodes.length) html += '<div class="hint">No nodes returned.</div>';
    res.innerHTML = html;
    res.style.display = 'block';
  })
  .catch(function(err) {
    btn.disabled = false; spin.style.display = 'none';
    res.innerHTML = '<div class="hint" style="color:var(--danger)">Request failed: ' + esc(String(err)) + '</div>';
    res.style.display = 'block';
  });
}
function esc(s){var d=document.createElement('div');d.textContent=String(s||'');return d.innerHTML;}
function showDelConfirm(id) {
  document.getElementById('del-btn-' + id).style.display = 'none';
  var c = document.getElementById('del-conf-' + id);
  c.style.display = 'inline-flex';
}
function hideDelConfirm(id) {
  document.getElementById('del-btn-' + id).style.display = '';
  document.getElementById('del-conf-' + id).style.display = 'none';
}
</script>"""

    return _base(title, form + cert_profiles_script + script,
                 nav_user=username, active="settings", show_nav=True)


# ── Overview page (multi-server table) ───────────────────────────────────────
# Rows are rendered server-side in Python so the table is always populated the
# moment the HTML arrives — no JS fetch needed for initial display.

_DNS_DISPLAY = {
    "cloudflare": "Cloudflare", "porkbun": "Porkbun",
    "route53": "AWS Route 53", "digitalocean": "DigitalOcean", "godaddy": "GoDaddy",
    "infoblox": "Infoblox", "rfc2136": "RFC 2136",
}
_ACME_DISPLAY = {
    "letsencrypt":      "Let's Encrypt",
    "letsencrypt_test": "Let's Encrypt (Staging)",
    "zerossl":          "ZeroSSL",
}


def _cert_cls(days) -> str:
    if days is None: return "none"
    if days > 30:    return "ok"
    if days > 14:    return "warn"
    return "danger"


def _fmt_expiry(iso: str) -> str:
    if not iso:
        return "—"
    try:
        dt = datetime.datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return dt.strftime("%b %d, %Y")
    except Exception:
        return iso


def _mini_cert(cert: dict, label: str, service: str = "") -> str:
    svc_html = (f'<div class="mini-svc">{_esc(service)}</div>') if service else ""
    if not cert.get("exists"):
        return (f'<div class="mini-cert none"><div class="mini-days none">—</div>'
                f'<div class="mini-label">{_esc(label)}</div>'
                f'<div class="mini-exp">Not found</div>'
                f'{svc_html}</div>')
    d = cert.get("days_left")
    c = _cert_cls(d)
    return (f'<div class="mini-cert {c}">'
            f'<div class="mini-days {c}">{d if d is not None else "—"}</div>'
            f'<div class="mini-label">days &middot; {_esc(label)}</div>'
            f'<div class="mini-exp">{_esc(_fmt_expiry(cert.get("not_after", "")))}</div>'
            f'{svc_html}'
            f'</div>')


def _sched_cell(sc: dict) -> str:
    return (f'<div class="sched-next">{_esc(sc.get("until", "—"))}</div>'
            f'<div class="sched-label">until next check</div>'
            f'<div class="sched-sub">{_esc(sc.get("schedule", "—"))}</div>')


def _service_badge(name: str, status: str) -> str:
    cls = "badge-ok" if status == "installed" else "badge-none"
    return f'<span class="badge {cls}">{_esc(name)} &middot; {_esc(status)}</span>'


_OVERVIEW_COLSPAN = 5


def _cluster_overview_row(s: dict) -> str:
    """Inline cluster-node breakdown shown directly under a cluster-mode server's row."""
    if not s.get("cluster_mode"):
        return ""
    nodes = s.get("cluster_nodes") or []
    if not nodes:
        body = '<span style="font-size:0.72rem;color:var(--subtle)">No cluster nodes discovered.</span>'
    else:
        chips = []
        for node in nodes:
            name = _esc(node.get("host") or "Unknown node")
            addr = str(node.get("address") or "").strip()
            label = (f'{name} <span class="cluster-node-ip">{_esc(addr)}</span>'
                     if addr and addr != node.get("host") else name)
            if node.get("syncing"):
                hint = _esc(node.get("message") or "")
                chips.append(
                    f'<div class="cluster-node-chip"><span class="cluster-node-name">{label}</span>'
                    f'<span class="badge badge-syncing" title="{hint}">Still syncing</span></div>'
                )
                continue
            if node.get("error"):
                chips.append(
                    f'<div class="cluster-node-chip"><span class="cluster-node-name">{label}</span>'
                    f'<span class="badge badge-danger">{_esc(node["error"])}</span></div>'
                )
                continue
            services = node.get("services") or []
            if services:
                badges = "".join(_service_badge(sv.get("service_name", ""), sv.get("status", ""))
                                  for sv in services)
            else:
                badges = '<span style="font-size:0.7rem;color:var(--subtle)">No certificate service data</span>'
            chips.append(f'<div class="cluster-node-chip"><span class="cluster-node-name">{label}</span>{badges}</div>')
        body = "".join(chips)
    return (f'<tr class="cluster-row"><td colspan="{_OVERVIEW_COLSPAN}">'
            f'<div class="cluster-nodes-inline"><span class="cluster-lbl">Cluster nodes</span>{body}</div>'
            f'</td></tr>')


def _last_used_acme_defaults() -> dict:
    """ACME email/CA from the most recently added server, to prefill a new one."""
    for entry in reversed(load_servers()):
        r = _resolve_target_fields(entry)
        if r.get("acme_email"):
            return {"acme_email": r["acme_email"],
                    "acme_server": r.get("acme_server") or "letsencrypt"}
    return {}


def _get_started_html() -> str:
    """Empty-state checklist shown when no servers exist."""
    try:
        has_dns = bool(list_dns_credentials())
    except Exception:
        has_dns = False

    def step(num, done, title, blurb, body=""):
        mark = "&#10003;" if done else str(num)
        color = "var(--ok, #4ade80)" if done else "var(--accent)"
        return (
            f'<div style="display:flex;gap:0.9rem;margin-bottom:1.4rem">'
            f'<div style="flex:0 0 1.8rem;height:1.8rem;border-radius:50%;'
            f'border:1px solid {color};color:{color};display:flex;align-items:center;'
            f'justify-content:center;font-size:0.85rem">{mark}</div>'
            f'<div style="flex:1;min-width:0">'
            f'<div style="font-weight:600;margin-bottom:0.2rem">{title}</div>'
            f'<div style="font-size:0.8rem;color:var(--muted);margin-bottom:0.6rem">{blurb}</div>'
            f'{body}</div></div>'
        )

    def card(target, title, blurb, needs):
        items = "".join(f"<li>{_esc(n)}</li>" for n in needs)
        return (
            f'<a href="/settings/add?target_type={target}" class="btn btn-primary" '
            f'style="display:block;text-align:left;padding:1rem 1.1rem;flex:1 1 240px;'
            f'white-space:normal;text-decoration:none">'
            f'<strong style="display:block;margin-bottom:0.25rem">{_esc(title)}</strong>'
            f'<span style="display:block;font-size:0.8rem;color:var(--muted);margin-bottom:0.5rem">'
            f'{_esc(blurb)}</span>'
            f'<span style="font-size:0.75rem;color:var(--subtle)">You will need:</span>'
            f'<ul style="margin:0.25rem 0 0 1.1rem;padding:0;font-size:0.78rem;color:var(--muted)">'
            f'{items}</ul></a>'
        )

    dns_body = (
        '' if has_dns else
        '<a href="/settings/dns-credentials/new" class="btn btn-primary">'
        '&#43; Add DNS credential</a>'
    )
    cards = (
        '<div style="display:flex;flex-wrap:wrap;gap:1rem">'
        + "".join(card(t, spec["label"], spec["blurb"], spec["needs"])
                  for t, spec in TARGET_TYPES.items())
        + '</div>'
    )
    return (
        '<div style="padding:2rem 1.5rem">'
        '<div style="font-size:1rem;font-weight:600;margin-bottom:1.2rem">Get started</div>'
        + step(1, has_dns, "Add a DNS credential",
               "The DNS-01 challenge needs API access to your DNS provider. One credential can "
               "be reused by every server. (You can also create it inline in step 2.)", dns_body)
        + step(2, False, "Add your first server",
               "Choose what to deploy certificates to. You can add more servers of either type later.",
               cards)
        + '</div>'
    )


def _svc_tags_html(services) -> str:
    """Render the informational service tags of a Linux SSH entry ('' if none)."""
    if not services:
        return ""
    return ('<div class="svc-tags">'
            + "".join(f'<span class="svc-tag">{_esc(str(n))}</span>' for n in services)
            + '</div>')


def _overview_rows(servers: list) -> str:
    if not servers:
        return f'<tr><td colspan="{_OVERVIEW_COLSPAN}">{_get_started_html()}</td></tr>'
    rows = []
    for s in servers:
        sid  = _esc(str(s.get("id", "")))
        is_linux_ssh = s.get("target_type") == "linux_ssh"
        host = _esc(s.get("host", ""))
        dns  = _esc(_DNS_DISPLAY.get(s.get("dns_provider", ""), s.get("dns_provider", "")))
        _acme_raw = s.get("acme_server", "")
        acme = _esc(_ACME_DISPLAY.get(_acme_raw, "Custom CA" if _acme_raw.startswith("http") else _acme_raw))
        ecc      = s.get("certs", {}).get("ecc", {"exists": False})
        rsa      = s.get("certs", {}).get("rsa", {"exists": False})
        tgts     = s.get("targets") or ["https_ecc", "https_rsa", "radius", "radsec"]
        raw_sid = str(s.get("id", ""))
        def _dot(kind: str) -> str:
            return (f'<span id="ov-{_esc(raw_sid)}-{kind}" class="sdot checking"'
                    f' title="checking…" style="margin-right:0.2rem"></span>')
        if is_linux_ssh:
            dot_items = (("ssh", "SSH"), ("dns", "DNS/ACME"))
        else:
            dot_items = (("cppm", "CPPM"), ("dns", "DNS/ACME"), ("cb", "Callback"))
        dots = (f'<div style="display:flex;align-items:center;gap:0.4rem;margin-top:0.35rem">'
                + f'<span style="color:var(--border2);margin:0 0.15rem">·</span>'.join(
                    f'{_dot(kind)}<span style="font-size:0.68rem;color:var(--subtle)">{label}</span>'
                    for kind, label in dot_items
                )
                + f'</div>')
        cert_badges = (
            (f'{_mini_cert(ecc, "HTTPS(ECC)")}' if "https_ecc" in tgts else "")
            + (f'{_mini_cert(rsa, "HTTPS(RSA)")}' if "https_rsa" in tgts else "")
            + (f'{_mini_cert(rsa, "RadSec")}' if "radsec" in tgts else "")
            + (f'{_mini_cert(rsa, "RADIUS")}' if "radius" in tgts else "")
        )
        rows.append(
            f'<tr class="server-row" onclick="window.location.href=\'/server/{sid}\'">'
            f'<td>'
            f'<div class="srv-label">{_esc(s.get("label", "") or host)}</div>'
            f'<div class="srv-host">{host}</div>'
            f'{_svc_tags_html(s.get("services"))}'
            f'{dots}</td>'
            f'<td>'
            f'{dns}'
            f'<div style="font-size:0.65rem;color:var(--subtle);margin-top:0.18rem">{acme}</div>'
            f'</td>'
            f'<td><div class="cert-badges">{cert_badges}</div></td>'
            f'<td>{_sched_cell(s.get("schedule", {}))}</td>'
            f'<td style="text-align:right">'
            f'<a href="/server/{sid}" class="btn btn-ghost" onclick="event.stopPropagation()">Details &#8594;</a>'
            f'</td></tr>'
        )
        rows.append(_cluster_overview_row(s))
    return "".join(rows)


# ── Notification settings pages ───────────────────────────────────────────────

_EVENT_LABELS = {
    "cert_issued":    "Cert Issued / Renewed",
    "upload_success": "Upload Succeeded",
    "upload_failed":  "Upload Failed",
    "cert_expiry":    "Cert Expiry Warning",
    "acme_error":     "ACME / DNS Error",
}


def _parse_channel_form(f: dict) -> tuple:
    """Parse a channel add/edit form submission. Returns (channel_dict, error_str)."""
    ch_type = f.get("type", "slack").strip()
    name    = f.get("name", "").strip()
    enabled = f.get("enabled", "") == "true"
    events  = [k for k in _EVENT_LABELS if f.get(f"event_{k}") == "true"]

    if not name:
        return {}, "Channel name is required."
    if ch_type not in ("slack", "discord", "teams", "webhook"):
        return {}, f"Unknown channel type: {ch_type!r}"

    channel: dict = {"type": ch_type, "name": name, "enabled": enabled, "events": events}

    if ch_type in ("slack", "discord", "teams"):
        url = f.get("webhook_url", "").strip()
        if not url:
            return channel, "Webhook URL is required."
        channel["webhook_url"] = url

    elif ch_type == "webhook":
        url = f.get("url", "").strip()
        if not url:
            return channel, "URL is required."
        channel["url"]    = url
        channel["method"] = f.get("method", "POST").upper()
        raw = f.get("headers", "").strip()
        headers = {}
        for line in raw.splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                headers[k.strip()] = v.strip()
        channel["headers"] = headers

    elif ch_type == "email":
        smtp_host = f.get("smtp_host", "").strip()
        to_raw    = f.get("to", "").strip()
        if not smtp_host:
            return channel, "SMTP Host is required."
        if not to_raw:
            return channel, "At least one To address is required."
        to_list = [a.strip() for a in to_raw.replace(",", "\n").splitlines() if a.strip()]
        channel.update({
            "smtp_host": smtp_host,
            "smtp_port": (lambda v: int(v) if str(v).isdigit() else 587)(f.get("smtp_port") or 587),
            "smtp_user": f.get("smtp_user", "").strip(),
            "smtp_pass": f.get("smtp_pass", ""),
            "smtp_tls":  f.get("smtp_tls", "") == "true",
            "from_addr": f.get("from_addr", "").strip(),
            "to":        to_list,
        })

    return channel, ""


_CH_TYPES = ["slack", "discord", "teams", "webhook"]

_WEBHOOK_URL_PLACEHOLDERS = {
    "slack":   "https://hooks.slack.com/services/T.../B.../...",
    "discord": "https://discord.com/api/webhooks/1234567890/...",
    "teams":   "https://outlook.office.com/webhook/.../IncomingWebhook/...",
}


def _notifications_page(server_id: str, username: str,
                        flash_type: str = "", flash_msg: str = "") -> str:
    srv = get_server(server_id)
    if not srv:
        return _settings_list_page(load_servers(), username, "err", "Server not found")

    flash_html = ""
    if flash_msg:
        flash_html = f'<div class="flash flash-{_esc(flash_type)}">{_esc(flash_msg)}</div>'

    label     = _esc(srv.get("label") or server_host(srv))
    sid       = _esc(server_id)
    notif_cfg = srv.get("notifications") or {}
    channels  = notif_cfg.get("channels") or []
    threshold = int(notif_cfg.get("expiry_warning_days") or 14)

    if channels:
        rows = ""
        for ch in channels:
            cid     = _esc(str(ch.get("id", "")))
            ch_name = _esc(ch.get("name") or ch.get("type", ""))
            ch_type = ch.get("type", "")
            enabled = ch.get("enabled", True)
            evts    = ", ".join(_EVENT_LABELS.get(e, e) for e in (ch.get("events") or []))
            badge   = f'<span class="ch-type ch-type-{_esc(ch_type)}">{_esc(ch_type)}</span>'
            en_badge = ('<span class="badge badge-ok">Enabled</span>' if enabled
                        else '<span class="badge badge-none">Disabled</span>')
            rows += (
                f'<tr>'
                f'<td><strong>{ch_name}</strong></td>'
                f'<td>{badge}</td>'
                f'<td style="font-size:0.75rem;color:var(--muted)">{_esc(evts) or "—"}</td>'
                f'<td>{en_badge}</td>'
                f'<td style="text-align:right;white-space:nowrap">'
                f'<a href="/settings/notifications/{sid}/edit/{cid}" class="btn btn-ghost" style="margin-right:0.4rem">Edit</a>'
                f'<form method="POST" action="/settings/notifications/{sid}/test/{cid}" style="display:inline;margin-right:0.4rem">'
                f'<button type="submit" class="btn btn-ghost">&#9654; Test</button></form>'
                f'<button type="button" class="btn btn-danger" id="del-ch-btn-{cid}" onclick="showChDel(\'{cid}\')">'
                f'Delete</button>'
                f'<span id="del-ch-conf-{cid}" style="display:none;align-items:center;gap:0.4rem">'
                f'<span style="font-size:0.75rem;color:var(--muted)">Delete {ch_name}?</span>'
                f'<form method="POST" action="/settings/notifications/{sid}/delete" style="display:inline">'
                f'<input type="hidden" name="channel_id" value="{cid}">'
                f'<button type="submit" class="btn btn-danger">Yes</button></form>'
                f'<button type="button" class="btn btn-ghost" onclick="hideChDel(\'{cid}\')">No</button>'
                f'</span>'
                f'</td></tr>'
            )
    else:
        rows = (f'<tr><td colspan="5"><div class="empty">'
                f'No notification channels configured yet.&nbsp; '
                f'<a href="/settings/notifications/{sid}/add" style="color:var(--accent)">Add the first channel</a>.'
                f'</div></td></tr>')

    body = f"""
<div class="app">
  <div class="page-hdr">
    <div>
      <span class="page-title">Notifications — {label}</span>
      <div style="font-size:0.75rem;color:var(--muted);margin-top:0.2rem">
        Expiry warning threshold: <strong>{threshold} days</strong>
        &nbsp;·&nbsp;
        <a href="/settings/notifications/{sid}/threshold" style="color:var(--accent);font-size:0.73rem">Change</a>
      </div>
    </div>
    <a href="/settings/notifications/{sid}/add" class="btn btn-primary">&#43; Add Channel</a>
  </div>
  {flash_html}
  <div style="margin-bottom:1rem">
    <a href="/settings" class="btn btn-ghost">&#8592; Back to Servers</a>
  </div>
  <div class="card">
    <table class="settings-table">
      <thead><tr>
        <th>Name</th><th>Type</th><th>Events</th><th>Status</th><th></th>
      </tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
</div>
<script>
function showChDel(id) {{
  document.getElementById('del-ch-btn-'+id).style.display='none';
  document.getElementById('del-ch-conf-'+id).style.display='inline-flex';
}}
function hideChDel(id) {{
  document.getElementById('del-ch-btn-'+id).style.display='';
  document.getElementById('del-ch-conf-'+id).style.display='none';
}}
</script>"""
    return _base(f"Notifications — {srv.get('label', '')}", body,
                 nav_user=username, active="settings", show_nav=True)


def _notification_form_page(server_id: str, channel: dict = None,
                             error: str = "", username: str = "") -> str:
    srv = get_server(server_id)
    if not srv:
        return _settings_list_page(load_servers(), username, "err", "Server not found")

    is_edit  = bool(channel and channel.get("id"))
    sid      = _esc(server_id)
    label    = _esc(srv.get("label") or server_host(srv))
    ch       = channel or {}
    cid      = _esc(str(ch.get("id", "")))
    action   = (f"/settings/notifications/{sid}/edit/{cid}" if is_edit
                else f"/settings/notifications/{sid}/add")
    title    = "Edit Channel" if is_edit else "Add Notification Channel"
    submit   = "Save Changes" if is_edit else "Add Channel"
    err_html = f'<div class="flash flash-err">{_esc(error)}</div>' if error else ""

    def fv(k, d=""):  return _esc(str(ch.get(k, d)))
    def checked(k, default=True): return " checked" if ch.get(k, default) else ""
    def ev_checked(evt): return " checked" if evt in (ch.get("events") or list(_EVENT_LABELS)) else ""
    def sel(v, t):  return " selected" if v == t else ""
    def vis(t):     return "" if t == ch.get("type", "slack") else ' style="display:none"'

    events_html = "".join(
        f'<label><input type="checkbox" name="event_{k}" value="true"{ev_checked(k)}> {_esc(v)}</label>'
        for k, v in _EVENT_LABELS.items()
    )

    cur_type    = ch.get("type", "slack")
    webhook_ph  = _WEBHOOK_URL_PLACEHOLDERS.get(cur_type, _WEBHOOK_URL_PLACEHOLDERS["slack"])
    type_opts   = "".join(
        f'<option value="{t}"{sel(cur_type, t)}>{t.capitalize()}</option>'
        for t in _CH_TYPES
    )

    # Webhook headers as key:value text
    raw_headers = ch.get("headers") or {}
    headers_txt = "\n".join(f"{k}: {v}" for k, v in raw_headers.items()) if isinstance(raw_headers, dict) else str(raw_headers)

    body = f"""
<div class="app">
  <div class="page-hdr">
    <span class="page-title">{_esc(title)} — {label}</span>
  </div>
  <div style="margin-bottom:1rem">
    <a href="/settings/notifications/{sid}" class="btn btn-ghost">&#8592; Back</a>
  </div>
  {err_html}
  <div class="card">
    <form method="POST" action="{action}">
      <div class="form-section-title">Channel</div>
      <div class="form-2col">
        <div class="field">
          <label>Name</label>
          <input type="text" name="name" value="{fv('name')}" placeholder="e.g. Ops Slack" required>
        </div>
        <div class="field">
          <label>Type</label>
          <select name="type" id="ch-type-sel" onchange="switchType(this.value)">
            {type_opts}
          </select>
        </div>
      </div>
      <div class="field" style="margin-top:0.5rem">
        <label><input type="checkbox" name="enabled" value="true"{checked('enabled')}
               style="margin-right:0.4rem;accent-color:var(--accent)"> Enabled</label>
      </div>

      <div class="form-section-title" style="margin-top:1.25rem">Events</div>
      <div class="events-grid">{events_html}</div>

      <div class="form-section-title" style="margin-top:1.25rem">Channel Settings</div>

      <div class="ch-fields{' active' if cur_type in ('slack','discord','teams') else ''}" id="fields-webhook-url"{vis('slack') if cur_type not in ('slack','discord','teams') else ''}>
        <div class="field">
          <label>Webhook URL</label>
          <input type="url" name="webhook_url" value="{fv('webhook_url')}" placeholder="{webhook_ph}" id="webhook-url-input">
        </div>
      </div>

      <div class="ch-fields{' active' if cur_type == 'webhook' else ''}" id="fields-webhook"{vis('webhook')}>
        <div class="form-2col">
          <div class="field">
            <label>URL</label>
            <input type="url" name="url" value="{fv('url')}" placeholder="https://example.com/hook">
          </div>
          <div class="field">
            <label>Method</label>
            <select name="method">
              <option value="POST"{sel(ch.get('method','POST'),'POST')}>POST</option>
              <option value="GET"{sel(ch.get('method','POST'),'GET')}>GET</option>
            </select>
          </div>
        </div>
        <div class="field">
          <label>Extra Headers <span class="hint">(one per line: Key: Value)</span></label>
          <textarea name="headers" rows="3" style="width:100%;background:#0f172a;border:1px solid var(--border2);border-radius:0.4rem;padding:0.5rem;color:var(--text);font-size:0.82rem;font-family:monospace;resize:vertical">{_esc(headers_txt)}</textarea>
        </div>
      </div>

      <div style="margin-top:1.5rem;display:flex;gap:0.75rem">
        <button type="submit" class="btn btn-primary">{_esc(submit)}</button>
        <a href="/settings/notifications/{sid}" class="btn btn-ghost">Cancel</a>
      </div>
    </form>
  </div>
</div>
<script>
var _TYPE_GROUPS = {{
  slack: ['fields-webhook-url'],
  discord: ['fields-webhook-url'],
  teams: ['fields-webhook-url'],
  webhook: ['fields-webhook'],
}};
var _WEBHOOK_PLACEHOLDERS = {{
  slack:   'https://hooks.slack.com/services/T.../B.../...',
  discord: 'https://discord.com/api/webhooks/1234567890/...',
  teams:   'https://outlook.office.com/webhook/.../IncomingWebhook/...',
}};
function switchType(t) {{
  ['fields-webhook-url','fields-webhook'].forEach(function(id) {{
    var el = document.getElementById(id);
    if (el) {{ el.className = 'ch-fields'; el.removeAttribute('style'); }}
  }});
  (_TYPE_GROUPS[t] || []).forEach(function(id) {{
    var el = document.getElementById(id);
    if (el) {{ el.className = 'ch-fields active'; el.removeAttribute('style'); }}
  }});
  var ph = _WEBHOOK_PLACEHOLDERS[t];
  if (ph) {{
    var inp = document.getElementById('webhook-url-input');
    if (inp) inp.placeholder = ph;
  }}
}}
</script>"""
    return _base(title, body, nav_user=username, active="settings", show_nav=True)


def _notification_threshold_page(server_id: str, error: str = "",
                                  username: str = "") -> str:
    srv = get_server(server_id)
    if not srv:
        return _settings_list_page(load_servers(), username, "err", "Server not found")
    sid      = _esc(server_id)
    label    = _esc(srv.get("label") or server_host(srv))
    notif    = srv.get("notifications") or {}
    threshold = int(notif.get("expiry_warning_days") or 14)
    err_html  = f'<div class="flash flash-err">{_esc(error)}</div>' if error else ""
    body = f"""
<div class="app">
  <div class="page-hdr"><span class="page-title">Expiry Warning Threshold — {label}</span></div>
  <div style="margin-bottom:1rem">
    <a href="/settings/notifications/{sid}" class="btn btn-ghost">&#8592; Back</a>
  </div>
  {err_html}
  <div class="card" style="max-width:480px">
    <form method="POST" action="/settings/notifications/{sid}/threshold">
      <div class="field">
        <label>Warn when certificate expires within <span class="hint">(days)</span></label>
        <input type="number" name="expiry_warning_days" value="{threshold}" min="1" max="90" style="width:120px">
      </div>
      <div style="margin-top:1rem;display:flex;gap:0.75rem">
        <button type="submit" class="btn btn-primary">Save</button>
        <a href="/settings/notifications/{sid}" class="btn btn-ghost">Cancel</a>
      </div>
    </form>
  </div>
</div>"""
    return _base("Expiry Warning Threshold", body,
                 nav_user=username, active="settings", show_nav=True)


_OVERVIEW_SCRIPT = """
<script>
var REFRESH_MS = 30000;
var HEALTH_MS  = 300000;

function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function cls(d){if(d==null)return'none';if(d>30)return'ok';if(d>14)return'warn';return'danger';}
function fmtDate(iso){if(!iso)return'—';try{return new Date(iso).toLocaleDateString('en-US',{year:'numeric',month:'short',day:'numeric'});}catch(e){return iso;}}
function dnsLabel(p){var m={cloudflare:'Cloudflare',porkbun:'Porkbun',route53:'AWS Route 53',digitalocean:'DigitalOcean',godaddy:'GoDaddy',infoblox:'Infoblox',rfc2136:'RFC 2136'};return m[p]||p||'—';}
function acmeLabel(s){var m={letsencrypt:"Let's Encrypt",letsencrypt_test:"Let's Encrypt (Staging)",zerossl:'ZeroSSL'};return m[s]||(s&&s.startsWith('http')?'Custom CA':s)||'—';}

function renderMiniCert(cert,label){
  if(!cert||!cert.exists){return'<div class="mini-cert none"><div class="mini-days none">—</div><div class="mini-label">'+esc(label)+'</div><div class="mini-exp">Not found</div></div>';}
  var d=cert.days_left,c=cls(d);
  return'<div class="mini-cert '+c+'"><div class="mini-days '+c+'">'+(d!=null?d:'—')+'</div><div class="mini-label">days &middot; '+esc(label)+'</div><div class="mini-exp">'+esc(fmtDate(cert.not_after))+'</div></div>';
}
function svcBadge(name,status){
  var c=status==='installed'?'badge-ok':'badge-none';
  return'<span class="badge '+c+'">'+esc(name)+' &middot; '+esc(status)+'</span>';
}
function svcTags(list){
  if(!list||!list.length)return'';
  return'<div class="svc-tags">'+list.map(function(n){return'<span class="svc-tag">'+esc(n)+'</span>';}).join('')+'</div>';
}
function renderClusterRow(s){
  if(!s.cluster_mode)return'';
  var nodes=s.cluster_nodes||[];
  var body;
  if(!nodes.length){
    body='<span style="font-size:0.72rem;color:var(--subtle)">No cluster nodes discovered.</span>';
  }else{
    body=nodes.map(function(node){
      var name=esc(node.host||'Unknown node');
      var addr=(node.address||'').trim();
      var label=(addr&&addr!==node.host)?name+' <span class="cluster-node-ip">'+esc(addr)+'</span>':name;
      if(node.syncing){
        return'<div class="cluster-node-chip"><span class="cluster-node-name">'+label+'</span>'
          +'<span class="badge badge-syncing" style="cursor:default" title="'+esc(node.message||'')+'">Still syncing</span></div>';
      }
      if(node.error){
        var shortErr=node.error.length>80?node.error.slice(0,77)+'…':node.error;
        return'<div class="cluster-node-chip"><span class="cluster-node-name">'+label+'</span>'
          +'<span class="badge badge-danger" style="cursor:default;max-width:260px;white-space:normal;text-align:left" title="'+esc(node.error)+'">'+esc(shortErr)+'</span></div>';
      }
      var services=node.services||[];
      var badges=services.length?services.map(function(sv){return svcBadge(sv.service_name,sv.status);}).join(''):'<span style="font-size:0.7rem;color:var(--subtle)">No certificate service data</span>';
      return'<div class="cluster-node-chip"><span class="cluster-node-name">'+label+'</span>'+badges+'</div>';
    }).join('');
  }
  return'<tr class="cluster-row"><td colspan="5"><div class="cluster-nodes-inline"><span class="cluster-lbl">Cluster nodes</span>'+body+'</div></td></tr>';
}
function renderSched(sc){sc=sc||{};return'<div class="sched-next">'+esc(sc.until||'—')+'</div><div class="sched-label">until next check</div><div class="sched-sub">'+esc(sc.schedule||'—')+'</div>';}
function ovDot(sid,kind){
  var sh=(_ovHealth&&_ovHealth.servers&&_ovHealth.servers[sid])||{};
  var hkey=kind==='cb'?'callback':kind;
  var h=sh[hkey]||null;
  var state=h?(h.status||'unknown'):'checking';
  var tip=h?(state+(h.message?': '+h.message:'')):'checking…';
  return'<span id="ov-'+esc(sid)+'-'+kind+'" class="sdot '+state+'" data-tooltip="'+esc(tip)+'" style="margin-right:0.2rem"></span>';
}
function renderDots(sid,targetType){
  var sep='<span style="color:var(--border2);margin:0 0.15rem">\xb7</span>';
  var items=targetType==='linux_ssh'
    ?[['ssh','SSH'],['dns','DNS/ACME']]
    :[['cppm','CPPM'],['dns','DNS/ACME'],['cb','Callback']];
  return'<div style="display:flex;align-items:center;gap:0.4rem;margin-top:0.35rem">'
    +items.map(function(it){return ovDot(sid,it[0])+'<span style="font-size:0.68rem;color:var(--subtle)">'+it[1]+'</span>';}).join(sep)
    +'</div>';
}
function nav(el){window.location.href='/server/'+el.dataset.sid;}
function renderRow(s){
  var sid=s.id||'';
  var ecc=(s.certs&&s.certs.ecc)||{exists:false};
  var rsa=(s.certs&&s.certs.rsa)||{exists:false};
  var tgts=s.targets||['https_ecc','https_rsa','radius','radsec'];
  var certBadges=''
    +(tgts.indexOf('https_ecc')>=0?renderMiniCert(ecc,'HTTPS(ECC)'):'')
    +(tgts.indexOf('https_rsa')>=0?renderMiniCert(rsa,'HTTPS(RSA)'):'')
    +(tgts.indexOf('radsec')>=0?renderMiniCert(rsa,'RadSec'):'')
    +(tgts.indexOf('radius')>=0?renderMiniCert(rsa,'RADIUS'):'');
  var host=s.host||'';
  return'<tr class="server-row" data-sid="'+esc(sid)+'" onclick="nav(this)">'
    +'<td><div class="srv-label">'+esc(s.label||host)+'</div>'
    +'<div class="srv-host">'+esc(host)+'</div>'
    +svcTags(s.services)
    +renderDots(sid,s.target_type)+'</td>'
    +'<td>'+esc(dnsLabel(s.dns_provider))
    +'<div style="font-size:0.65rem;color:var(--subtle);margin-top:0.18rem">'+esc(acmeLabel(s.acme_server))+'</div></td>'
    +'<td><div class="cert-badges">'+certBadges+'</div></td>'
    +'<td>'+renderSched(s.schedule)+'</td>'
    +'<td style="text-align:right"><a href="/server/'+esc(sid)+'" class="btn btn-ghost" onclick="event.stopPropagation()">Details &#8594;</a></td></tr>'
    +renderClusterRow(s);
}

function applyDot(el,h){var s=h.status||'unknown',m=h.message||'';el.className='sdot '+s;var tip=m?(s+': '+m):s;el.title=tip;el.dataset.tooltip=tip;}
var _ovHealth={};
function applyAllHealthDots(){
  var servers=(_ovHealth&&_ovHealth.servers)||{};
  Object.keys(servers).forEach(function(sid){
    var sh=servers[sid]||{};
    Object.keys(sh).forEach(function(k){
      var elId='ov-'+sid+'-'+(k==='callback'?'cb':k);
      var el=document.getElementById(elId);
      if(el&&sh[k])applyDot(el,sh[k]);
    });
  });
}
var _healthRetry=0;
async function loadHealth(){
  console.log('[overview] loadHealth fired, retry='+_healthRetry);
  var ok=false;
  try{
    var res=await fetch('/api/health');
    console.log('[overview] /api/health status='+res.status);
    if(res.ok){
      _ovHealth=await res.json();
      var sids=Object.keys((_ovHealth&&_ovHealth.servers)||{});
      console.log('[overview] health data received, servers='+JSON.stringify(sids));
      applyAllHealthDots();
      ok=true;
    }else{
      var body=await res.text().catch(function(){return'';});
      console.warn('[overview] /api/health error '+res.status+': '+body.slice(0,200));
    }
  }catch(e){
    console.error('[overview] loadHealth exception: '+e);
  }
  if(ok){
    _healthRetry=0;
    setTimeout(loadHealth,HEALTH_MS);
  }else{
    var delay=_healthRetry<3?[5000,10000,30000][_healthRetry]:HEALTH_MS;
    _healthRetry=Math.min(_healthRetry+1,3);
    setTimeout(loadHealth,delay);
  }
}

async function loadStatus(){
  var pulse=document.getElementById('pulse');
  console.log('[overview] loadStatus fired, pulse='+(pulse?'found':'NOT FOUND'));
  try{
    if(pulse)pulse.classList.add('active');
    var res=await fetch('/api/status');
    console.log('[overview] /api/status status='+res.status);
    if(res.status===401){window.location.href='/login';return;}
    if(!res.ok)throw new Error('HTTP '+res.status);
    var data=await res.json();
    console.log('[overview] status data: isArray='+Array.isArray(data)+' len='+(Array.isArray(data)?data.length:'n/a'));
    if(Array.isArray(data)&&data.length){
      document.getElementById('servers-body').innerHTML=data.map(renderRow).join('');
      document.getElementById('last-updated').textContent='Updated '+new Date().toLocaleTimeString('en-US',{hour:'2-digit',minute:'2-digit',second:'2-digit'});
    }
  }catch(e){
    console.error('[overview] loadStatus exception: '+e);
    document.getElementById('last-updated').textContent='Refresh error: '+e.message;
  }finally{
    if(pulse)setTimeout(function(){pulse.classList.remove('active');},800);
  }
}

setInterval(loadStatus,REFRESH_MS);
loadStatus();
loadHealth();
</script>
"""


# ── Per-server detail page ─────────────────────────────────────────────────────

_DETAIL_BODY = """
<div id="detail-back" style="padding:1rem 1rem 0">
  <a href="/" class="btn btn-ghost">&#8592; All Servers</a>
</div>

<div class="app">

<div class="hdr">
  <div class="hdr-left">
    <span class="hdr-domain" id="hdr-domain">&hellip;</span>
  </div>
  <div class="hdr-right">
    <span class="pulse" id="pulse" title="Auto-refreshes every 30s">&#8635;</span>
    <span id="last-updated">Loading&hellip;</span>
  </div>
</div>

<div class="grid-2" id="cert-cards"></div>
<div id="cluster-cards"></div>
<div class="grid-2" id="info-cards"></div>

<div class="log-card">
  <div class="log-hdr">
    <div class="log-tabs" id="log-tabs">
      <button class="log-tab active" data-tab="activity" onclick="switchLogTab(this,'activity')">Activity Log</button>
      <button class="log-tab" data-tab="renewal" id="log-tab-renewal" onclick="switchLogTab(this,'renewal')">ACME Renewal</button>
      <button class="log-tab" data-tab="upload" id="log-tab-upload" onclick="switchLogTab(this,'upload')">Upload</button>
    </div>
    <span class="log-count" id="log-count"></span>
    <a class="btn btn-ghost" id="log-download-btn" style="font-size:0.72rem;padding:0.2rem 0.6rem;display:none" href="#" download>&#8681; Download Logs</a>
  </div>

  <div id="log-pane-activity">
    <table class="log-table">
      <tbody id="log-body">
        <tr><td colspan="4"><div class="empty">Loading&hellip;</div></td></tr>
      </tbody>
    </table>
  </div>

  <div id="log-pane-renewal" style="display:none">
    <div class="raw-log-wrap">
      <div class="raw-log-toolbar">
        <span class="raw-log-hint" id="renewal-hint"></span>
        <button class="btn btn-ghost" style="font-size:0.7rem;padding:0.2rem 0.5rem" onclick="reloadRawLog('renewal')">&#8635; Refresh</button>
      </div>
      <div class="raw-log" id="raw-log-renewal">Loading&hellip;</div>
    </div>
  </div>

  <div id="log-pane-upload" style="display:none">
    <div class="raw-log-wrap">
      <div class="raw-log-toolbar">
        <span class="raw-log-hint" id="upload-hint"></span>
        <button class="btn btn-ghost" style="font-size:0.7rem;padding:0.2rem 0.5rem" onclick="reloadRawLog('upload')">&#8635; Refresh</button>
      </div>
      <div class="raw-log" id="raw-log-upload">Loading&hellip;</div>
    </div>
  </div>
</div>

</div>

<div class="overlay" id="overlay" onclick="overlayClick(event)">
  <div class="modal">
    <div class="modal-hdr">
      <span class="modal-title" id="modal-title">Certificate Details</span>
      <button class="modal-x" onclick="closeModal()">&#x2715;</button>
    </div>
    <div class="modal-body" id="modal-body"></div>
  </div>
</div>
"""

_DETAIL_SCRIPT = """
<script>
// SERVER_ID is injected as a <script> block immediately before this file
var REFRESH_MS = 30000;
var HEALTH_MS  = 300000;
var _certData  = {ecc: null, rsa: null, https_ecc: null, https_rsa: null, radius: null, radsec: null};
var _statusData = null;
var _healthData = {};
var _SERVER_ID  = (typeof SERVER_ID !== 'undefined') ? SERVER_ID : 'env';

function esc(s) {
  return String(s??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}
function cls(d) {
  if(d==null)return'none';if(d>30)return'ok';if(d>14)return'warn';return'danger';
}
function fmtDate(iso){if(!iso)return'—';try{return new Date(iso).toLocaleDateString('en-US',{year:'numeric',month:'short',day:'numeric'});}catch(e){return iso;}}
function fmtDT(iso){if(!iso)return'—';try{return new Date(iso).toLocaleString('en-US',{year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',timeZoneName:'short'});}catch(e){return iso;}}
function dnsLabel(p){var m={cloudflare:'Cloudflare',cf:'Cloudflare',porkbun:'Porkbun',route53:'AWS Route53',aws:'AWS Route53',r53:'AWS Route53',digitalocean:'DigitalOcean',do:'DigitalOcean',godaddy:'GoDaddy',gd:'GoDaddy',infoblox:'Infoblox',rfc2136:'RFC 2136'};return m[p]||p;}
function caLabel(s){var m={letsencrypt:"Let's Encrypt",letsencrypt_test:"Let's Encrypt (Staging)",zerossl:'ZeroSSL'};return m[s]||(s&&s.startsWith('http')?'Custom CA':s);}
function lvlBadge(l){var c={OK:'lvl-ok',WARN:'lvl-warn',FAILED:'lvl-failed',INFO:'lvl-info'}[l]||'lvl-info';return'<span class="lvl '+c+'">'+esc(l)+'</span>';}
function keyLabel(cert){if(!cert.key_type)return'—';if(cert.key_type==='ECDSA'&&cert.key_curve)return cert.key_type+' ('+cert.key_curve+')';if(cert.key_size)return cert.key_type+' '+cert.key_size+'-bit';return cert.key_type;}

function renderCertCard(cert,label,service,key){
  if(!cert.exists){return'<div class="cert-card"><div class="cert-header"><span class="cert-title">'+esc(label)+'</span><span class="badge badge-none">Not Found</span></div><div class="days-num none">—</div><div class="days-label">days remaining</div><div class="meta"><div class="row"><span class="lbl">Service</span><span class="val">'+esc(service)+'</span></div></div></div>';}
  var d=cert.days_left,c=cls(d);
  var slbl=c==='ok'?'Valid':c==='warn'?'Expiring Soon':c==='danger'?'Critical':'Unknown';
  return'<div class="cert-card '+c+'"><div class="cert-header"><span class="cert-title">'+esc(label)+'</span><span class="badge badge-'+c+'">'+slbl+'</span></div>'
    +'<div class="days-num '+c+'">'+(d!=null?d:'—')+'</div><div class="days-label">days remaining</div>'
    +'<div class="meta">'
    +'<div class="row"><span class="lbl">Expires</span><span class="val">'+fmtDate(cert.not_after)+'</span></div>'
    +'<div class="row"><span class="lbl">Issued</span><span class="val">'+fmtDate(cert.not_before)+'</span></div>'
    +'<div class="row"><span class="lbl">Issuer</span><span class="val">'+esc(cert.issuer_cn||'—')+'</span></div>'
    +'<div class="row"><span class="lbl">Key</span><span class="val">'+esc(keyLabel(cert))+'</span></div>'
    +'<div class="row"><span class="lbl">Service</span><span class="val">'+esc(service)+'</span></div>'
    +'</div>'
    +'<div class="actions"><button class="btn btn-primary" data-key="'+key+'" onclick="showCert(this.dataset.key)">View Details</button></div>'
    +'</div>';
}

function applyDot(el,h){var s=h.status||'unknown',msg=h.message||'';el.className='sdot '+s;var tip=msg?(s+': '+msg):s;el.title=tip;el.dataset.tooltip=tip;}
function sdot(id,h){
  var s=(h&&h.status)||'checking',m=(h&&h.message)||'';
  var tip=m?(s+': '+m):(s==='checking'?'Checking…':s);
  return '<span id="'+id+'" class="sdot '+s+'" data-tooltip="'+esc(tip)+'"></span>';
}
function renderInfoCards(data, health){
  health=health||{};
  var sc=data.schedule||{};
  var sh=(health.servers&&health.servers[_SERVER_ID])||{};
  var sched='<div class="card"><div class="card-title">Renewal Schedule</div><div class="big-val">'+esc(sc.until||'—')+'</div><div class="sub-val">until next check</div><div class="meta">'
    +'<div class="row"><span class="lbl">Next check</span><span class="val">'+esc(fmtDT(sc.next_dt))+'</span></div>'
    +'<div class="row"><span class="lbl">Schedule</span><span class="val">'+esc(sc.schedule||'—')+'</span></div>'
    +'<div class="row"><span class="lbl">Renews at</span><span class="val">'+esc(sc.threshold||'—')+'</span></div>'
    +'</div></div>';
  var isLinuxSsh=data.target_type==='linux_ssh';
  var targetRow=isLinuxSsh
    ?'<div class="row"><span class="lbl">Host</span><span class="val">'+sdot('d-dot-cppm',sh.ssh)+esc(data.host)+'</span></div>'
      +((data.services&&data.services.length)?'<div class="row"><span class="lbl">Services</span><span class="val">'+data.services.map(esc).join(', ')+'</span></div>':'')
    :'<div class="row"><span class="lbl">ClearPass</span><span class="val">'+sdot('d-dot-cppm',sh.cppm)+esc(data.host)+'</span></div>';
  var cfg='<div class="card"><div class="card-title">Configuration</div><div class="meta">'
    +'<div class="row"><span class="lbl">Domain</span><span class="val">'+esc(data.domain)+'</span></div>'
    +'<div class="row"><span class="lbl">DNS</span><span class="val">'+sdot('d-dot-dns',sh.dns)+esc(dnsLabel(data.dns_provider))+'</span></div>'
    +'<div class="row"><span class="lbl">CA</span><span class="val">'+esc(caLabel(data.acme_server))+'</span></div>'
    +targetRow
    +(data.callback_host
      ?'<div class="row"><span class="lbl">Callback</span><span class="val">'+sdot('d-dot-cb',sh.callback)+'http://'+esc(data.callback_host)+':'+esc(data.callback_port)+'/'+'</span></div>'
      :'')
    +'</div></div>';
  return sched+cfg;
}

function renderClusterNodes(data){
  if(!data.cluster_mode)return'';
  var nodes=data.cluster_nodes||[];
  if(!nodes.length)return'<div class="card"><div class="card-title">Cluster Nodes</div><div class="empty">No cluster nodes discovered.</div></div>';
  return'<div class="card" style="margin-bottom:1rem"><div class="card-title">ClearPass Cluster Nodes</div>'
    +nodes.map(function(node){
      var rowStyle='display:block;padding:.65rem 0;border-bottom:1px solid var(--border)';
      if(node.syncing){
        return'<div class="row" style="'+rowStyle+'"><strong>'+esc(node.host||'Unknown node')+'</strong> <span class="badge badge-syncing">Still syncing</span>'
          +'<div class="hint">'+esc(node.message||'')+'</div></div>';
      }
      var services=(node.services||[]).map(function(s){return'<span class="badge badge-ok" style="margin:0 .3rem .3rem 0">'+esc(s.service_name)+' · '+esc(s.status)+'</span>';}).join('');
      var note=node.sync_attempts?'<div class="hint">Accepted after '+node.sync_attempts+' attempts (replication lag)</div>':'';
      return'<div class="row" style="'+rowStyle+'"><strong>'+esc(node.host||'Unknown node')+'</strong>'
        +(node.error?'<div class="hint">'+esc(node.error)+'</div>':(note+(services||'<div class="hint">No certificate service data</div>')))+'</div>';
    }).join('')+'</div>';
}

function renderLog(activity){
  if(!activity||!activity.length)return'<tr><td colspan="4"><div class="empty">No activity recorded yet.</div></td></tr>';
  return activity.map(function(e){return'<tr><td class="ts">'+esc(e.ts)+'</td><td class="lvl-cell">'+lvlBadge(e.level)+'</td><td class="cat">'+esc(e.category)+'</td><td class="msg">'+esc(e.message)+'</td></tr>';}).join('');
}

function render(data){
  _statusData=data;
  document.getElementById('hdr-domain').textContent=data.domain||'—';
  document.getElementById('log-tab-upload').textContent=data.target_type==='linux_ssh'?'Linux Upload':'ClearPass Upload';
  document.getElementById('last-updated').textContent='Updated '+new Date().toLocaleTimeString('en-US',{hour:'2-digit',minute:'2-digit',second:'2-digit'});
  var ecc=(data.certs&&data.certs.ecc)||{exists:false};
  var rsa=(data.certs&&data.certs.rsa)||{exists:false};
  _certData.ecc=ecc; _certData.rsa=rsa;
  _certData.https_ecc=ecc; _certData.https_rsa=rsa; _certData.radius=rsa; _certData.radsec=rsa;
  var targets=data.targets||['https_ecc','https_rsa','radius','radsec'];
  var certCards='';
  if(targets.indexOf('https_ecc')>=0) certCards+=renderCertCard(ecc,'HTTPS (ECC)','HTTPS(ECC)','https_ecc');
  if(targets.indexOf('https_rsa')>=0) certCards+=renderCertCard(rsa,'HTTPS (RSA)','HTTPS(RSA)','https_rsa');
  if(targets.indexOf('radius')>=0) certCards+=renderCertCard(rsa,'RADIUS','RADIUS','radius');
  if(targets.indexOf('radsec')>=0) certCards+=renderCertCard(rsa,'RadSec','RadSec','radsec');
  document.getElementById('cert-cards').innerHTML=certCards;
  document.getElementById('cluster-cards').innerHTML=renderClusterNodes(data);
  document.getElementById('info-cards').innerHTML=renderInfoCards(data,_healthData);
  document.getElementById('log-body').innerHTML=renderLog(data.activity);
  if(_activeLogTab==='activity'){
    var cnt=(data.activity||[]).length;
    document.getElementById('log-count').textContent=cnt+' event'+(cnt!==1?'s':'');
  }
}

function showCert(key){
  var labels={ecc:'ECC Certificate',rsa:'RSA Certificate',https_ecc:'HTTPS (ECC)',https_rsa:'HTTPS (RSA)',radius:'RADIUS',radsec:'RadSec'};
  showModal(_certData[key]||{exists:false},labels[key]||key);
}

async function loadStatus(){
  var pulse=document.getElementById('pulse');
  pulse.classList.add('active');
  try{
    var res=await fetch('/api/status/'+_SERVER_ID);
    if(res.status===401){window.location.href='/login';return;}
    if(!res.ok)throw new Error('HTTP '+res.status);
    var data=await res.json();
    render(data);
  }catch(e){
    document.getElementById('last-updated').textContent='Error: '+e.message;
  }finally{
    setTimeout(function(){pulse.classList.remove('active');},800);
  }
}
var _healthRetry=0;
async function loadHealth(){
  var ok=false;
  try{
    var res=await fetch('/api/health');
    if(res.ok){
      _healthData=await res.json();
      var sh=(_healthData.servers&&_healthData.servers[_SERVER_ID])||{};
      var ce=document.getElementById('d-dot-cppm');
      var de=document.getElementById('d-dot-dns');
      var cbe=document.getElementById('d-dot-cb');
      var targetCheck=(_statusData&&_statusData.target_type==='linux_ssh')?sh.ssh:sh.cppm;
      if(ce&&targetCheck) applyDot(ce,targetCheck);
      if(de&&sh.dns)     applyDot(de,sh.dns);
      if(cbe&&sh.callback) applyDot(cbe,sh.callback);
      ok=true;
    }
  }catch(e){}
  if(ok){
    _healthRetry=0;
    setTimeout(loadHealth,HEALTH_MS);
  }else{
    var delay=_healthRetry<3?[5000,10000,30000][_healthRetry]:HEALTH_MS;
    _healthRetry=Math.min(_healthRetry+1,3);
    setTimeout(loadHealth,delay);
  }
}
setInterval(loadStatus,REFRESH_MS);
loadStatus();
loadHealth();

function showModal(cert,label){
  var kl=keyLabel(cert);
  var sans=(cert.san||[]).join(', ')||'—';
  var serial=cert.serial?(cert.serial.match(/.{1,2}/g)||[cert.serial]).join(':'):'—';
  var issuer=[cert.issuer_cn,cert.issuer_org].filter(Boolean).join(' / ')||'—';
  var html='<div class="detail-grid">'
    +'<span class="dl">Subject CN</span><span class="dv">'+esc(cert.cn||'—')+'</span>'
    +'<span class="dl">SANs</span><span class="dv">'+esc(sans)+'</span>'
    +'<span class="dl">Issuer</span><span class="dv">'+esc(issuer)+'</span>'
    +'<span class="dl">Serial</span><span class="dv">'+esc(serial)+'</span>'
    +'<span class="dl">Key</span><span class="dv">'+esc(kl)+'</span>'
    +'<span class="dl">Valid From</span><span class="dv">'+esc(fmtDT(cert.not_before))+'</span>'
    +'<span class="dl">Valid Until</span><span class="dv">'+esc(fmtDT(cert.not_after))+'</span>'
    +'<span class="dl">Days Left</span><span class="dv">'+(cert.days_left!=null?cert.days_left+' days':'—')+'</span>'
    +'</div>';
  if(cert.pem){
    html+='<div class="pem-section"><div class="pem-hdr"><span>Public Certificate (PEM)</span>'
      +'<button class="btn btn-ghost" style="font-size:0.72rem;padding:0.2rem 0.6rem" onclick="copyPEM()">Copy</button></div>'
      +'<pre class="pem-pre" id="pem-pre">'+esc(cert.pem)+'</pre></div>';
  }
  document.getElementById('modal-title').textContent=label+' Details';
  document.getElementById('modal-body').innerHTML=html;
  document.getElementById('overlay').classList.add('open');
}
function closeModal(){document.getElementById('overlay').classList.remove('open');}
function overlayClick(e){if(e.target===document.getElementById('overlay'))closeModal();}
function copyPEM(){
  var pre=document.getElementById('pem-pre');
  if(!pre)return;
  var btn=pre.closest('.pem-section').querySelector('button');
  navigator.clipboard.writeText(pre.textContent).then(function(){var orig=btn.textContent;btn.textContent='Copied!';setTimeout(function(){btn.textContent=orig;},2000);}).catch(function(){var r=document.createRange();r.selectNode(pre);window.getSelection().removeAllRanges();window.getSelection().addRange(r);});
}
document.addEventListener('keydown',function(e){if(e.key==='Escape')closeModal();});

// ── Log tabs ──────────────────────────────────────────────────────────────────
var _activeLogTab='activity';
var _rawLogLoaded={renewal:false,upload:false};
var _logNameMap={renewal:'acme_renewal',upload:'cppm_upload'};

(function initLogTabs(){
  var isAuth=(typeof IS_AUTH!=='undefined')?IS_AUTH:false;
  if(!isAuth){
    var r=document.getElementById('log-tab-renewal');
    var u=document.getElementById('log-tab-upload');
    if(r)r.style.display='none';
    if(u)u.style.display='none';
  }else{
    var dl=document.getElementById('log-download-btn');
    if(dl){
      dl.href='/api/logs/'+_SERVER_ID+'/bundle';
      dl.style.display='';
    }
  }
})();

function switchLogTab(btn,tab){
  document.querySelectorAll('.log-tab').forEach(function(b){b.classList.remove('active');});
  ['activity','renewal','upload'].forEach(function(t){
    var p=document.getElementById('log-pane-'+t);
    if(p)p.style.display=(t===tab?'':'none');
  });
  btn.classList.add('active');
  _activeLogTab=tab;
  if(tab==='activity'){
    var cnt=(_statusData&&_statusData.activity||[]).length;
    document.getElementById('log-count').textContent=cnt+' event'+(cnt!==1?'s':'');
  }else{
    document.getElementById('log-count').textContent='';
    if(!_rawLogLoaded[tab])loadRawLog(tab);
  }
}

function reloadRawLog(tab){
  _rawLogLoaded[tab]=false;
  loadRawLog(tab);
}

async function loadRawLog(tab){
  var logName=_logNameMap[tab]||tab;
  var el=document.getElementById('raw-log-'+tab);
  var hint=document.getElementById(tab+'-hint');
  if(el)el.textContent='Loading…';
  if(hint)hint.textContent='';
  try{
    var res=await fetch('/api/logs/'+_SERVER_ID+'/'+logName);
    if(res.status===401){
      if(el)el.textContent='Sign in to view this log.';
      return;
    }
    if(!res.ok){
      if(el)el.textContent='Failed to load log (HTTP '+res.status+').';
      return;
    }
    var data=await res.json();
    if(!data.lines||!data.lines.length){
      if(el)el.textContent='(log is empty or does not exist yet)';
      return;
    }
    if(el)el.textContent=data.lines.join('\\n');
    if(hint)hint.textContent=data.truncated
      ?'Showing last '+data.lines.length+' of '+data.total+' lines'
      :data.total+' lines';
    _rawLogLoaded[tab]=true;
    if(el)el.scrollTop=el.scrollHeight;
  }catch(e){
    if(el)el.textContent='Error: '+e.message;
  }
}
</script>
"""


# ── HTTP request handler ──────────────────────────────────────────────────────

class Handler(BaseHTTPRequestHandler):

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _get_session_user(self):
        """Return authenticated username from session cookie, or None."""
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            k, _, v = part.strip().partition("=")
            if k.strip() == COOKIE_NAME and v.strip():
                return verify_session_token(v.strip(), _SESSION_SECRET)
        return None

    def _session_cookie_header(self, username: str) -> str:
        token = make_session_token(username, _SESSION_SECRET)
        return f"{COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_LIFETIME}"

    def _clear_cookie_header(self) -> str:
        return f"{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"

    def _redirect(self, location: str, status: int = 302) -> None:
        self.send_response(status)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _serve_html(self, html: str, status: int = 200,
                    extra_headers: list = None) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in (extra_headers or []):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _serve_image(self, path: Path) -> None:
        ext = path.suffix.lower()
        mime = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg",
                "gif": "image/gif", "webp": "image/webp"}.get(ext.lstrip("."), "application/octet-stream")
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=3600")
        self.end_headers()
        self.wfile.write(body)

    def _serve_json(self, data, status: int = 200) -> None:
        body = json.dumps(data, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _serve_bytes(self, body: bytes, content_type: str,
                     filename: str = "", status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def _parse_form(self) -> dict:
        """Parse application/x-www-form-urlencoded POST body."""
        length = int(self.headers.get("Content-Length", 0))
        body   = self.rfile.read(length).decode("utf-8", errors="replace")
        return {k: v[0] if v else "" for k, v in parse_qs(body, keep_blank_values=True).items()}

    # ── Request logging ───────────────────────────────────────────────────────

    def log_message(self, format, *args):  # noqa: A002
        _log.info("%s %s", self.address_string(), format % args)

    def log_error(self, format, *args):  # noqa: A002
        _log.error("%s %s", self.address_string(), format % args)

    # ── GET routing ───────────────────────────────────────────────────────────

    def do_GET(self):
        try:
            self._do_GET()
        except Exception:
            _log.error("Unhandled exception in GET %s:\n%s",
                       self.path, traceback.format_exc())
            self._serve_500()

    def _do_GET(self):
        path = urlparse(self.path).path

        # Setup wizard — only available when no users exist
        if path == "/setup":
            if not needs_setup():
                return self._redirect("/login")
            qs   = parse_qs(urlparse(self.path).query)
            step = qs.get("step", [""])[0]
            skip = qs.get("skip_traefik", [""])[0]
            if step == "admin" or skip == "1":
                return self._serve_html(_setup_page())
            return self._serve_html(_traefik_page(get_traefik_config(), is_setup=True))

        # Login / logout — always accessible
        if path == "/login":
            if self._get_session_user():
                return self._redirect("/")
            from urllib.parse import parse_qs as _pqs
            qs = parse_qs(urlparse(self.path).query)
            msg = qs.get("msg", [""])[0]
            ok_msgs = {"setup_complete": "Admin account created. Please sign in."}
            flash_ok = ok_msgs.get(msg, "")
            if flash_ok:
                html = _base("Sign In", f"""
<div class="auth-wrap"><div class="auth-card">
  <div class="auth-logo">ACME Certificate Manager</div>
  <h1 class="auth-title">Sign In</h1>
  <div class="flash flash-ok">{_esc(flash_ok)}</div>
  <form method="POST" action="/login">
    <div class="field"><label>Username</label>
      <input type="text" name="username" autocomplete="username" autofocus required></div>
    <div class="field"><label>Password</label>
      <input type="password" name="password" autocomplete="current-password" required></div>
    <button type="submit" class="btn-submit">Sign In</button>
  </form>
</div></div>""")
                return self._serve_html(html)
            return self._serve_html(_login_page())

        if path == "/logout":
            self._serve_html(
                _login_page(),
                extra_headers=[("Set-Cookie", self._clear_cookie_header())],
            )
            return

        # ── Help pages — public, no auth required ────────────────────────────
        username = self._get_session_user()
        if path == "/help":
            return self._serve_html(_help_index_page(username or ""))

        if path.startswith("/help/screenshots/"):
            fname = path[len("/help/screenshots/"):].strip("/")
            img = _DOCS_DIR / "screenshots" / Path(fname).name
            if img.exists() and img.suffix.lower() in (".png", ".jpg", ".jpeg", ".gif", ".webp"):
                return self._serve_image(img)
            self._serve_404(); return

        if path.startswith("/help/"):
            slug = path[len("/help/"):].strip("/")
            page, status = _help_doc_page(slug, username or "")
            return self._serve_html(page, status=status)

        # ── Dashboard and status API ─────────────────────────────────────────
        # Public by default (REQUIRE_AUTH_FOR_STATUS=false).
        # When auth IS required these behave like the admin routes below.
        is_public_path = (
            path in ("/", "/index.html", "/api/status", "/api/health")
            or path.startswith("/server/")
            or path.startswith("/api/status/")
        )
        if is_public_path:
            username = self._get_session_user()

            if REQUIRE_AUTH_FOR_STATUS:
                if needs_setup():
                    return self._redirect("/setup")
                if not username:
                    if path.startswith("/api/"):
                        return self._serve_json({"error": "Unauthorized"}, status=401)
                    return self._redirect("/login")

            # ── JSON APIs ────────────────────────────────────────────────────
            if path == "/api/status":
                try:
                    return self._serve_json(build_all_status())
                except Exception as e:
                    return self._serve_json({"error": str(e)}, status=500)

            if path.startswith("/api/status/"):
                server_id = path[len("/api/status/"):].strip("/")
                try:
                    srv = get_server(server_id)
                    if srv:
                        return self._serve_json(build_server_status(srv))
                    return self._serve_json({"error": "Not found"}, status=404)
                except Exception as e:
                    return self._serve_json({"error": str(e)}, status=500)

            if path == "/api/health":
                try:
                    return self._serve_json(_build_health())
                except Exception as e:
                    return self._serve_json({"error": str(e)}, status=500)

            # ── Pages ────────────────────────────────────────────────────────
            if path.startswith("/server/"):
                server_id = path[len("/server/"):].strip("/")
                qs        = parse_qs(urlparse(self.path).query)
                ftype     = qs.get("ft", [""])[0]
                fmsg      = qs.get("fm", [""])[0]
                servers   = load_servers()
                valid = (any(s.get("id") == server_id for s in servers)
                         if servers else server_id == "env")
                if not valid:
                    return self._redirect("/")
                return self._serve_html(
                    _server_detail_page(server_id, username or "", ftype, fmsg)
                )

            # "/" and "/index.html" → overview
            return self._serve_html(_overview_page(username or ""))

        # ── Admin routes — always require authentication ──────────────────────
        if needs_setup():
            return self._redirect("/setup")

        username = self._get_session_user()
        if not username:
            # Return JSON 401 for API calls so JS can handle it cleanly;
            # redirect to login only for browser page requests.
            if path.startswith("/api/"):
                return self._serve_json({"error": "Unauthorized"}, status=401)
            return self._redirect("/login")

        # ── Raw log API — authenticated only, regardless of REQUIRE_AUTH_FOR_STATUS
        if path.startswith("/api/logs/"):
            parts = path[len("/api/logs/"):].strip("/").split("/")
            if len(parts) == 2:
                log_server_id, log_name = parts
                srv = get_server(log_server_id)
                if not srv:
                    return self._serve_json({"error": "Server not found"}, status=404)
                if log_name == "bundle":
                    try:
                        import re
                        slug = re.sub(r"[^\w.-]", "_",
                                       str(server_host(srv) or srv.get("label") or log_server_id))
                        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                        data = build_log_bundle(srv)
                        return self._serve_bytes(
                            data, "application/zip",
                            filename=f"cppm-logs-{slug}-{stamp}.zip",
                        )
                    except Exception as e:
                        return self._serve_json({"error": str(e)}, status=500)
                if log_name not in _ALLOWED_RAW_LOGS:
                    return self._serve_json({"error": "Unknown log name"}, status=404)
                try:
                    return self._serve_json(read_raw_log(srv, log_name))
                except Exception as e:
                    return self._serve_json({"error": str(e)}, status=500)
            return self._serve_json({"error": "Not found"}, status=404)

        # ── Traefik status + log API ─────────────────────────────────────────
        if path == "/api/traefik/status":
            cfg = get_traefik_config()
            host = str(cfg.get("host", "")).strip()
            if not cfg.get("enabled") or not host:
                return self._serve_json({"status": "disabled"})
            try:
                return self._serve_json(_traefik_probe(host))
            except Exception as exc:
                return self._serve_json({"status": "error", "detail": str(exc)})

        if path == "/api/traefik/log":
            try:
                return self._serve_json({"lines": get_traefik_log(150)})
            except Exception as exc:
                return self._serve_json({"error": str(exc)}, status=500)

        if path == "/admin/users":
            qs     = parse_qs(urlparse(self.path).query)
            ftype  = qs.get("ft", [""])[0]
            fmsg   = qs.get("fm", [""])[0]
            return self._serve_html(
                _users_page(load_users(), username, ftype, fmsg)
            )

        if path == "/settings":
            qs    = parse_qs(urlparse(self.path).query)
            ftype = qs.get("ft", [""])[0]
            fmsg  = qs.get("fm", [""])[0]
            return self._serve_html(
                _settings_list_page(load_servers(), username, ftype, fmsg)
            )

        if path == "/settings/add":
            blank = _default_server_from_env()
            blank.update(_last_used_acme_defaults())
            wanted = parse_qs(urlparse(self.path).query).get("target_type", [""])[0]
            if wanted in TARGET_TYPES:
                blank["target_type"] = wanted
            return self._serve_html(_settings_form_page(blank, username=username))

        if path.startswith("/settings/edit/"):
            server_id = path[len("/settings/edit/"):].strip("/")
            srv = get_server(server_id)
            if srv is None:
                return self._redirect("/settings?ft=err&fm=Server+not+found")
            return self._serve_html(
                _settings_form_page(srv, is_edit=True, username=username)
            )

        if path == "/settings/profiles":
            qs    = parse_qs(urlparse(self.path).query)
            ftype = qs.get("ft", [""])[0]
            fmsg  = qs.get("fm", [""])[0]
            return self._serve_html(_profile_list_page(username, ftype, fmsg))

        if path == "/settings/profiles/new":
            return self._serve_html(_profile_form_page("", {}, username=username))

        if path.startswith("/settings/profiles/edit/"):
            profile_id = path[len("/settings/profiles/edit/"):].strip("/")
            members = list_profile_members(profile_id)
            values = members[0] if members else get_profile(profile_id)
            if not values:
                return self._redirect("/settings/profiles?ft=err&fm=Certificate+profile+not+found")
            return self._serve_html(
                _profile_form_page(profile_id, values, username=username)
            )

        if path == "/settings/dns-credentials":
            qs    = parse_qs(urlparse(self.path).query)
            ftype = qs.get("ft", [""])[0]
            fmsg  = qs.get("fm", [""])[0]
            return self._serve_html(_dns_credential_list_page(username, ftype, fmsg))

        if path == "/settings/dns-credentials/new":
            return self._serve_html(
                _dns_credential_form_page("", {}, username=username)
            )

        if path.startswith("/settings/dns-credentials/edit/"):
            cred_id = path[len("/settings/dns-credentials/edit/"):].strip("/")
            credential = get_dns_credential(cred_id)
            if credential is None:
                return self._redirect("/settings/dns-credentials?ft=err&fm=DNS+Credential+not+found")
            return self._serve_html(
                _dns_credential_form_page(cred_id, credential, username=username)
            )

        if path == "/settings/traefik":
            return self._serve_html(
                _traefik_page(get_traefik_config(), username=username)
            )

        if path.startswith("/settings/notifications/"):
            rest = path[len("/settings/notifications/"):].strip("/")
            parts = rest.split("/")
            sid = parts[0] if parts else ""
            if len(parts) == 1:
                qs    = parse_qs(urlparse(self.path).query)
                ftype = qs.get("ft", [""])[0]
                fmsg  = qs.get("fm", [""])[0]
                return self._serve_html(
                    _notifications_page(sid, username, ftype, fmsg)
                )
            if len(parts) == 2 and parts[1] == "add":
                return self._serve_html(_notification_form_page(sid, username=username))
            if len(parts) == 2 and parts[1] == "threshold":
                return self._serve_html(_notification_threshold_page(sid, username=username))
            if len(parts) == 3 and parts[1] == "edit":
                cid     = parts[2]
                notif   = get_server_notifications(sid)
                channel = next((c for c in (notif.get("channels") or [])
                                if c.get("id") == cid), None)
                if channel is None:
                    return self._redirect(f"/settings/notifications/{sid}?ft=err&fm=Channel+not+found")
                return self._serve_html(
                    _notification_form_page(sid, channel=channel, username=username)
                )

        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _serve_500(self):
        try:
            body = b"500 Internal Server Error"
            self.send_response(500)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except Exception:
            pass

    # ── POST routing ──────────────────────────────────────────────────────────

    def do_POST(self):
        try:
            self._do_POST()
        except Exception:
            _log.error("Unhandled exception in POST %s:\n%s",
                       self.path, traceback.format_exc())
            self._serve_500()

    def _do_POST(self):
        path = urlparse(self.path).path

        if path == "/setup":
            self._handle_setup()
        elif path == "/setup/traefik":
            if needs_setup():
                self._handle_traefik_save(is_setup=True)
            else:
                self._redirect("/login")
        elif path == "/settings/traefik":
            username = self._get_session_user()
            if not username:
                return self._redirect("/login")
            self._handle_traefik_save(is_setup=False)
        elif path == "/login":
            self._handle_login()
        elif path == "/admin/users/add":
            self._handle_users_add()
        elif path == "/admin/users/delete":
            self._handle_users_delete()
        elif path == "/admin/users/passwd":
            self._handle_users_passwd()
        elif path == "/settings/add":
            self._handle_settings_add()
        elif path == "/settings/delete":
            self._handle_settings_delete()
        elif path.startswith("/settings/edit/"):
            self._handle_settings_edit(path[len("/settings/edit/"):].strip("/"))
        elif path.startswith("/settings/detach/"):
            self._handle_settings_detach(path[len("/settings/detach/"):].strip("/"))
        elif path == "/settings/profiles/new":
            self._handle_profile_create()
        elif path.startswith("/settings/profiles/") and path.endswith("/delete"):
            profile_id = path[len("/settings/profiles/"):-len("/delete")].strip("/")
            self._handle_profile_delete(profile_id)
        elif path.startswith("/settings/profiles/") and path.endswith("/detach"):
            profile_id = path[len("/settings/profiles/"):-len("/detach")].strip("/")
            self._handle_profile_detach(profile_id)
        elif path.startswith("/settings/profiles/") and path.endswith("/rename"):
            profile_id = path[len("/settings/profiles/"):-len("/rename")].strip("/")
            self._handle_profile_rename(profile_id)
        elif path.startswith("/settings/profiles/edit/"):
            self._handle_profile_edit(path[len("/settings/profiles/edit/"):].strip("/"))
        elif path == "/settings/dns-credentials/new":
            self._handle_dns_credential_add()
        elif path.startswith("/settings/dns-credentials/") and path.endswith("/delete"):
            cred_id = path[len("/settings/dns-credentials/"):-len("/delete")].strip("/")
            self._handle_dns_credential_delete(cred_id)
        elif path.startswith("/settings/dns-credentials/") and path.endswith("/rename"):
            cred_id = path[len("/settings/dns-credentials/"):-len("/rename")].strip("/")
            self._handle_dns_credential_rename(cred_id)
        elif path.startswith("/settings/dns-credentials/edit/"):
            self._handle_dns_credential_edit(path[len("/settings/dns-credentials/edit/"):].strip("/"))
        elif path.startswith("/settings/run/"):
            self._handle_settings_run(path[len("/settings/run/"):].strip("/"))
        elif path.startswith("/settings/upload/"):
            self._handle_settings_upload(path[len("/settings/upload/"):].strip("/"))
        elif path == "/api/server/cluster-check":
            username = self._get_session_user()
            if not username:
                return self._serve_json({"error": "Unauthorized"}, status=401)
            f          = self._parse_form()
            host       = f.get("cppm_host", "").strip()
            client_id  = f.get("cppm_client_id", "").strip()
            secret     = f.get("cppm_client_secret", "").strip()
            verify_ssl = f.get("cppm_verify_ssl", "") == "true"
            server_id  = f.get("server_id", "").strip()
            if not host or not client_id or not secret:
                return self._serve_json({"error": "cppm_host, cppm_client_id, and cppm_client_secret are required"}, status=400)
            try:
                started = time.monotonic()
                nodes = _cluster_check_probe(host, client_id, secret, verify_ssl)
                server = get_server(server_id) if server_id else None
                if server:
                    _log_cluster_check(server, nodes, time.monotonic() - started)
                return self._serve_json({"nodes": nodes})
            except Exception as exc:
                return self._serve_json({"error": str(exc)}, status=500)
        elif path == "/api/server/test-ssh":
            username = self._get_session_user()
            if not username:
                return self._serve_json({"error": "Unauthorized"}, status=401)
            f = self._parse_form()
            entry = {
                "ssh_host":        f.get("ssh_host", "").strip(),
                "ssh_port":        f.get("ssh_port", "22").strip() or "22",
                "ssh_user":        f.get("ssh_user", "").strip(),
                "ssh_private_key": f.get("ssh_private_key", ""),
                "ssh_password":    f.get("ssh_password", ""),
                "remote_cert_dir": f.get("remote_cert_dir", "").strip(),
                "reload_command":  f.get("reload_command", "").strip(),
            }
            try:
                import ssh_upload
                return self._serve_json(ssh_upload.test_ssh_target(entry))
            except Exception as exc:
                return self._serve_json({"status": "error", "message": str(exc)[:300]}, status=500)
        elif path.startswith("/settings/notifications/"):
            rest  = path[len("/settings/notifications/"):].strip("/")
            parts = rest.split("/")
            sid   = parts[0] if parts else ""
            if len(parts) == 2 and parts[1] == "add":
                self._handle_notifications_add(sid)
            elif len(parts) == 2 and parts[1] == "threshold":
                self._handle_notifications_threshold(sid)
            elif len(parts) == 2 and parts[1] == "delete":
                self._handle_notifications_delete(sid)
            elif len(parts) == 3 and parts[1] == "edit":
                self._handle_notifications_edit(sid, parts[2])
            elif len(parts) == 3 and parts[1] == "test":
                self._handle_notifications_test(sid, parts[2])
            else:
                self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers()
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    # ── POST handlers ─────────────────────────────────────────────────────────

    def _handle_setup(self):
        if not needs_setup():
            return self._redirect("/login")
        f = self._parse_form()
        username = f.get("username", "").strip()
        password = f.get("password", "")
        confirm  = f.get("confirm", "")
        if not username:
            return self._serve_html(_setup_page("Username is required."))
        if password != confirm:
            return self._serve_html(_setup_page("Passwords do not match."))
        try:
            save_user(username, password)
        except Exception as e:
            _log.error("setup: save_user('%s') failed: %s\n%s",
                       username, e, traceback.format_exc())
            return self._serve_html(_setup_page(f"Could not create user: {e}"))
        _log.info("setup: admin user '%s' created", username)
        self._redirect("/login?msg=setup_complete")

    def _handle_traefik_save(self, is_setup: bool = False):
        _ALL_CRED_KEYS = [
            "CF_Token", "CF_Zone_ID", "CF_Account_ID", "CF_Key", "CF_Email",
            "PORKBUN_API_KEY", "PORKBUN_SECRET_API_KEY",
            "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_DEFAULT_REGION",
            "DO_API_KEY", "GD_Key", "GD_Secret",
            "INFOBLOX_HOST", "INFOBLOX_USERNAME", "INFOBLOX_PASSWORD",
            "INFOBLOX_VIEW", "INFOBLOX_WAPI_VERSION", "INFOBLOX_SSL_VERIFY",
            "RFC2136_NAMESERVER", "RFC2136_TSIG_KEY", "RFC2136_TSIG_SECRET",
            "RFC2136_TSIG_ALGORITHM", "RFC2136_DNS_TIMEOUT",
        ]
        f         = self._parse_form()
        enabled   = f.get("enabled", "") == "true"
        host      = f.get("host", "").strip().lower()
        email     = f.get("email", "").strip()
        challenge = f.get("challenge", "http")
        dns_prov  = f.get("dns_provider", "cloudflare")
        dns_creds = {k: f.get(k, "") for k in _ALL_CRED_KEYS if f.get(k, "").strip()}
        cfg = {
            "enabled":         enabled,
            "host":            host,
            "email":           email,
            "challenge":       challenge,
            "dns_provider":    dns_prov,
            "dns_credentials": dns_creds,
        }
        if enabled and not host:
            return self._serve_html(_traefik_page(cfg, error="Hostname is required.",
                                                  is_setup=is_setup))
        if enabled and not email:
            return self._serve_html(_traefik_page(cfg, error="Let's Encrypt email is required.",
                                                  is_setup=is_setup))
        try:
            save_traefik_config(cfg)
        except Exception as e:
            _log.error("traefik save failed: %s\n%s", e, traceback.format_exc())
            return self._serve_html(_traefik_page(cfg, error=f"Save failed: {e}",
                                                  is_setup=is_setup))
        _log.info("traefik config saved: enabled=%s host=%s challenge=%s",
                  enabled, host, challenge)
        uname = self._get_session_user() or ""
        self._serve_html(_traefik_page(
            cfg,
            success="Configuration saved. Dynamic routing updated." if enabled else "Traefik disabled.",
            is_setup=is_setup,
            username=uname,
        ))

    def _handle_login(self):
        f        = self._parse_form()
        username = f.get("username", "").strip()
        password = f.get("password", "")
        try:
            users = load_users()
        except Exception as e:
            _log.error("login: load_users failed: %s\n%s", e, traceback.format_exc())
            return self._serve_html(_login_page("Server error loading credentials."))
        if username and username in users and verify_password(password, users[username]):
            _log.info("login: '%s' authenticated", username)
            self.send_response(302)
            self.send_header("Location", "/")
            self.send_header("Set-Cookie", self._session_cookie_header(username))
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            _log.warning("login: failed attempt for username '%s'", username)
            self._serve_html(_login_page("Invalid username or password.", username))

    def _handle_users_add(self):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        f    = self._parse_form()
        uname = f.get("username", "").strip()
        pw    = f.get("password", "")
        conf  = f.get("confirm", "")
        if pw != conf:
            return self._redirect("/admin/users?ft=err&fm=Passwords+do+not+match")
        try:
            save_user(uname, pw)
            _log.info("users: '%s' added user '%s'", username, uname)
            self._redirect(f"/admin/users?ft=ok&fm=User+%27{uname}%27+added")
        except Exception as e:
            _log.error("users: add '%s' failed: %s\n%s", uname, e, traceback.format_exc())
            self._redirect(f"/admin/users?ft=err&fm={_url_enc(str(e))}")

    def _handle_users_delete(self):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        f     = self._parse_form()
        uname = f.get("username", "").strip()
        if uname == username:
            return self._redirect("/admin/users?ft=err&fm=Cannot+delete+your+own+account")
        if delete_user(uname):
            self._redirect(f"/admin/users?ft=ok&fm=User+%27{uname}%27+deleted")
        else:
            self._redirect(f"/admin/users?ft=err&fm=User+%27{uname}%27+not+found")

    def _handle_users_passwd(self):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        f     = self._parse_form()
        uname = f.get("username", "").strip()
        pw    = f.get("password", "")
        conf  = f.get("confirm", "")
        if pw != conf:
            return self._redirect("/admin/users?ft=err&fm=Passwords+do+not+match")
        try:
            save_user(uname, pw)
            _log.info("users: '%s' changed password for '%s'", username, uname)
            self._redirect(f"/admin/users?ft=ok&fm=Password+updated+for+%27{uname}%27")
        except Exception as e:
            _log.error("users: passwd '%s' failed: %s\n%s", uname, e, traceback.format_exc())
            self._redirect(f"/admin/users?ft=err&fm={_url_enc(str(e))}")

    def _handle_settings_add(self):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        f     = self._parse_form()
        entry = _parse_server_form(f)
        try:
            server_id = add_server(entry)
            _log.info("settings: '%s' added server '%s'", username, entry.get("label"))
            _spawn_cert_pipeline(server_id, force=True)
            warning = _split_horizon_preflight(entry)
            msg = "Server+added.+Certificate+pipeline+started."
            if warning:
                msg = f"{msg}+Warning:+{_url_enc(warning)}"
            self._redirect(f"/settings?ft=ok&fm={msg}")
        except Exception as e:
            _log.error("settings: add failed: %s\n%s", e, traceback.format_exc())
            self._serve_html(
                _settings_form_page(entry, str(e), is_edit=False, username=username)
            )

    def _handle_settings_edit(self, server_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        f     = self._parse_form()
        entry = _parse_server_form(f)
        try:
            found = update_server(server_id, entry)
            if not found:
                return self._redirect("/settings?ft=err&fm=Server+not+found")
            _log.info("settings: '%s' updated server '%s'", username, entry.get("label"))
            warning = _split_horizon_preflight(entry)
            msg = "Server+updated"
            if warning:
                msg = f"{msg}.+Warning:+{_url_enc(warning)}"
            self._redirect(f"/settings?ft=ok&fm={msg}")
        except Exception as e:
            _log.error("settings: edit '%s' failed: %s\n%s",
                       server_id, e, traceback.format_exc())
            entry["id"] = server_id
            self._serve_html(
                _settings_form_page(entry, str(e), is_edit=True, username=username)
            )

    def _handle_settings_delete(self):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        f         = self._parse_form()
        server_id = f.get("id", "").strip()
        if delete_server(server_id):
            _log.info("settings: '%s' deleted server id '%s'", username, server_id)
            self._redirect("/settings?ft=ok&fm=Server+deleted")
        else:
            self._redirect("/settings?ft=err&fm=Server+not+found")

    def _handle_settings_detach(self, server_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        entry = get_server(server_id)
        if entry is None:
            return self._redirect("/settings?ft=err&fm=Server+not+found")
        entry = dict(entry)
        entry["certificate_id"] = ""
        update_server(server_id, entry)
        _log.info("settings: '%s' detached server '%s' from its certificate profile",
                  username, entry.get("label"))
        self._redirect(f"/settings/edit/{server_id}")

    def _handle_profile_create(self):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        f = self._parse_form()
        pid = f.get("certificate_id", "").strip()
        fields = _parse_identity_fields(f)
        try:
            create_profile(pid, fields)
            _log.info("settings: '%s' created certificate profile '%s'", username, pid)
            self._redirect(f"/settings/profiles?ft=ok&fm=Profile+{_url_quote(pid)}+created.")
        except Exception as e:
            _log.error("settings: profile create '%s' failed: %s\n%s",
                       pid, e, traceback.format_exc())
            values = dict(fields)
            values["certificate_id"] = pid
            self._serve_html(
                _profile_form_page("", values, str(e), username=username)
            )

    def _handle_profile_delete(self, profile_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        try:
            if remove_profile(profile_id):
                _log.info("settings: '%s' deleted certificate profile '%s'", username, profile_id)
                return self._redirect("/settings/profiles?ft=ok&fm=Profile+deleted.")
            self._redirect("/settings/profiles?ft=err&fm=Certificate+profile+not+found")
        except ValueError as e:
            self._redirect(f"/settings/profiles?ft=err&fm={_url_quote(str(e))}")

    def _handle_profile_edit(self, profile_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        f      = self._parse_form()
        fields = _parse_identity_fields(f)
        try:
            n = update_certificate_profile(profile_id, fields)
            _log.info("settings: '%s' updated certificate profile '%s' (%d target(s))",
                      username, profile_id, n)
            self._redirect(f"/settings/profiles?ft=ok&fm={n}+target(s)+updated.")
        except Exception as e:
            _log.error("settings: profile edit '%s' failed: %s\n%s",
                       profile_id, e, traceback.format_exc())
            values = dict(fields)
            values["certificate_id"] = profile_id
            self._serve_html(
                _profile_form_page(profile_id, values, str(e), username=username)
            )

    def _handle_profile_rename(self, profile_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        f = self._parse_form()
        new_id = f.get("certificate_id", "").strip()
        try:
            n = rename_certificate_profile(profile_id, new_id)
            _log.info("settings: '%s' renamed certificate profile '%s' -> '%s' (%d target(s))",
                      username, profile_id, new_id, n)
            self._redirect(f"/settings/profiles/edit/{new_id or profile_id}?ft=ok&fm={n}+target(s)+renamed.")
        except Exception as e:
            _log.error("settings: profile rename '%s' -> '%s' failed: %s\n%s",
                       profile_id, new_id, e, traceback.format_exc())
            members = list_profile_members(profile_id)
            values = dict(members[0] if members else (get_profile(profile_id) or {}))
            values.setdefault("certificate_id", profile_id)
            self._serve_html(
                _profile_form_page(profile_id, values, str(e), username=username)
            )

    def _handle_profile_detach(self, profile_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        n = delete_certificate_profile(profile_id)
        if n:
            _log.info("settings: '%s' detached %d target(s) from profile '%s'",
                      username, n, profile_id)
            self._redirect(f"/settings/profiles?ft=ok&fm={n}+target(s)+detached.")
        else:
            self._redirect("/settings/profiles?ft=err&fm=Certificate+profile+not+found")

    def _handle_dns_credential_add(self):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        f       = self._parse_form()
        cred_id = f.get("dns_credential_id", "").strip()
        fields  = _parse_dns_credential_fields(f)
        try:
            add_dns_credential(cred_id, fields["dns_provider"], fields["dns_credentials"])
            _log.info("settings: '%s' created DNS credential '%s'", username, cred_id)
            self._redirect(f"/settings/dns-credentials/edit/{cred_id}?ft=ok&fm=DNS+Credential+created.")
        except Exception as e:
            _log.error("settings: DNS credential add '%s' failed: %s\n%s",
                       cred_id, e, traceback.format_exc())
            self._serve_html(
                _dns_credential_form_page(cred_id, fields, str(e), username=username)
            )

    def _handle_dns_credential_edit(self, cred_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        f      = self._parse_form()
        fields = _parse_dns_credential_fields(f)
        try:
            update_dns_credential(cred_id, fields)
            n = len(dns_credential_owner_ids(cred_id))
            _log.info("settings: '%s' updated DNS credential '%s' (%d profile(s))",
                      username, cred_id, n)
            self._redirect(f"/settings/dns-credentials?ft=ok&fm=DNS+Credential+updated.")
        except Exception as e:
            _log.error("settings: DNS credential edit '%s' failed: %s\n%s",
                       cred_id, e, traceback.format_exc())
            self._serve_html(
                _dns_credential_form_page(cred_id, fields, str(e), username=username)
            )

    def _handle_dns_credential_rename(self, cred_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        f      = self._parse_form()
        new_id = f.get("new_id", "").strip()
        try:
            rename_dns_credential(cred_id, new_id)
            _log.info("settings: '%s' renamed DNS credential '%s' -> '%s'",
                      username, cred_id, new_id)
            self._redirect(f"/settings/dns-credentials/edit/{new_id or cred_id}?ft=ok&fm=DNS+Credential+renamed.")
        except Exception as e:
            _log.error("settings: DNS credential rename '%s' -> '%s' failed: %s\n%s",
                       cred_id, new_id, e, traceback.format_exc())
            credential = get_dns_credential(cred_id) or {}
            self._serve_html(
                _dns_credential_form_page(cred_id, credential, str(e), username=username)
            )

    def _handle_dns_credential_delete(self, cred_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        existed = get_dns_credential(cred_id) is not None
        n = delete_dns_credential(cred_id)
        if existed:
            _log.info("settings: '%s' deleted DNS credential '%s' (%d profile(s) detached)",
                      username, cred_id, n)
            self._redirect(f"/settings/dns-credentials?ft=ok&fm=DNS+Credential+deleted.")
        else:
            self._redirect("/settings/dns-credentials?ft=err&fm=DNS+Credential+not+found")

    def _handle_settings_run(self, server_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        srv = get_server(server_id)
        if srv is None:
            return self._redirect("/settings?ft=err&fm=Server+not+found")
        debug = self._parse_form().get("debug") == "1"
        _log.info("settings: '%s' triggered cert pipeline for '%s' (debug=%s)",
                   username, srv.get("label"), debug)
        _spawn_cert_pipeline(server_id, force=True, debug=debug)
        suffix = "+%28verbose+logging+enabled%29" if debug else ""
        self._redirect(
            f"/server/{server_id}?ft=ok&fm=Certificate+pipeline+started{suffix}."
            f"+Results+will+appear+in+the+Activity+Log+below."
        )

    def _handle_settings_upload(self, server_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        srv = get_server(server_id)
        if srv is None:
            return self._redirect("/settings?ft=err&fm=Server+not+found")
        debug = self._parse_form().get("debug") == "1"
        _log.info("settings: '%s' triggered upload pipeline for '%s' (debug=%s)",
                   username, srv.get("label"), debug)
        _spawn_upload_pipeline(server_id, debug=debug)
        suffix = "+%28verbose+logging+enabled%29" if debug else ""
        self._redirect(
            f"/server/{server_id}?ft=ok&fm=Upload+pipeline+started{suffix}."
            f"+Results+will+appear+in+the+Activity+Log+below."
        )

    # ── Notification POST handlers ────────────────────────────────────────────

    def _handle_notifications_add(self, server_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        if not get_server(server_id):
            return self._redirect("/settings?ft=err&fm=Server+not+found")
        f = self._parse_form()
        channel, err = _parse_channel_form(f)
        if err:
            return self._serve_html(
                _notification_form_page(server_id, channel=channel, error=err, username=username)
            )
        import uuid as _uuid
        channel["id"] = str(_uuid.uuid4())
        notif = get_server_notifications(server_id)
        notif.setdefault("channels", []).append(channel)
        update_server_notifications(server_id, notif)
        _log.info("notifications: '%s' added channel '%s' for server %s",
                  username, channel.get("name"), server_id)
        self._redirect(f"/settings/notifications/{server_id}?ft=ok&fm=Channel+added.")

    def _handle_notifications_edit(self, server_id: str, channel_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        if not get_server(server_id):
            return self._redirect("/settings?ft=err&fm=Server+not+found")
        f = self._parse_form()
        channel, err = _parse_channel_form(f)
        if err:
            channel["id"] = channel_id
            return self._serve_html(
                _notification_form_page(server_id, channel=channel, error=err, username=username)
            )
        channel["id"] = channel_id
        notif = get_server_notifications(server_id)
        channels = notif.get("channels") or []
        notif["channels"] = [channel if c.get("id") == channel_id else c for c in channels]
        if not any(c.get("id") == channel_id for c in channels):
            notif["channels"].append(channel)
        update_server_notifications(server_id, notif)
        _log.info("notifications: '%s' edited channel %s for server %s",
                  username, channel_id, server_id)
        self._redirect(f"/settings/notifications/{server_id}?ft=ok&fm=Channel+updated.")

    def _handle_notifications_delete(self, server_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        f          = self._parse_form()
        channel_id = f.get("channel_id", "")
        notif      = get_server_notifications(server_id)
        before     = len(notif.get("channels") or [])
        notif["channels"] = [c for c in (notif.get("channels") or [])
                              if c.get("id") != channel_id]
        if len(notif["channels"]) < before:
            update_server_notifications(server_id, notif)
            _log.info("notifications: '%s' deleted channel %s for server %s",
                      username, channel_id, server_id)
        self._redirect(f"/settings/notifications/{server_id}?ft=ok&fm=Channel+deleted.")

    def _handle_notifications_test(self, server_id: str, channel_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        try:
            import notify as _notify
            ok, msg = _notify.send_test(server_id, channel_id)
        except ImportError:
            ok, msg = False, "notify.py not available (run inside the container)"
        except Exception as exc:
            ok, msg = False, str(exc)
        ft  = "ok" if ok else "err"
        fm  = _url_enc(msg)
        self._redirect(f"/settings/notifications/{server_id}?ft={ft}&fm={fm}")

    def _handle_notifications_threshold(self, server_id: str):
        username = self._get_session_user()
        if not username:
            return self._redirect("/login")
        if not get_server(server_id):
            return self._redirect("/settings?ft=err&fm=Server+not+found")
        f = self._parse_form()
        try:
            days = int(f.get("expiry_warning_days", "14"))
            if not 1 <= days <= 90:
                raise ValueError()
        except (ValueError, TypeError):
            return self._serve_html(
                _notification_threshold_page(server_id,
                                             error="Warning threshold must be between 1 and 90 days.",
                                             username=username)
            )
        notif = get_server_notifications(server_id)
        notif["expiry_warning_days"] = days
        update_server_notifications(server_id, notif)
        self._redirect(f"/settings/notifications/{server_id}?ft=ok&fm=Threshold+updated.")

    # log_message and log_error are defined earlier in the class alongside the
    # other request-logging helpers — do not add a duplicate here.


def _url_enc(s: str) -> str:
    from urllib.parse import quote_plus
    return quote_plus(s)


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    try:
        _init_session_secret()
    except Exception:
        # Log the error but continue — the server can still start; auth will
        # fail gracefully for individual requests if the secret is unavailable.
        _log.error("Failed to initialise session secret:\n%s", traceback.format_exc())

    _log.info("Starting on 0.0.0.0:%d", STATUS_PORT)

    if not HAS_BCRYPT:
        _log.warning(
            "py3-bcrypt not installed — authentication will not work. "
            "Rebuild the image: docker compose build --no-cache"
        )
    if not HAS_CRYPTOGRAPHY:
        _log.warning(
            "cryptography library not installed — "
            "certificate details will be limited to raw PEM display."
        )

    try:
        server = ThreadingHTTPServer(("0.0.0.0", STATUS_PORT), Handler)
    except OSError as e:
        _log.error(
            "Cannot bind to port %d: %s\n"
            "Another instance may already be running. "
            "Check with: docker exec cppm-acme-cert-manager "
            "ss -tlnp | grep %d",
            STATUS_PORT, e, STATUS_PORT,
        )
        sys.exit(1)

    _log.info("Listening — ready to serve requests")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        _log.info("Shutting down")
