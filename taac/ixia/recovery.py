# (c) Meta Platforms, Inc. and affiliates. Confidential and proprietary.

# pyre-unsafe

from __future__ import annotations

"""
IXIA recovery helper library.

Pure-function building blocks for safely restarting the IxNetwork REST API tier
(`ixnetworkweb` platform app) when chassis hardware is healthy but the Jetty
backend rejects new session creation with 5xx errors.

Consumed by:
  - `ixia_recovery_cli`            (Phase 1 standalone CLI)
  - `ixia.py::Ixia.connect`        (Phase 2 in-band recovery)

Safety rails — enforced here so callers cannot bypass:
  1. Cooldown — refuse repeat attempts on this host within N minutes.
  2. Active-session guard — refuse soft-restart if other users have ACTIVE sessions.
"""

import json
import logging
import os
import socket
import time
import typing as t

import requests
import urllib3


logger: logging.Logger = logging.getLogger(__name__)

DEFAULT_POLL_TIMEOUT_SEC: int = 300
DEFAULT_COOLDOWN_MINUTES: int = 30
DEFAULT_AUTH_TIMEOUT_SEC: int = 15
DEFAULT_HTTP_TIMEOUT_SEC: int = 15


class HealthStatus:
    """String constants used by `classify_health` and the CLI JSON output."""

    HEALTHY = "HEALTHY"
    API_DOWN_502 = "API_DOWN_502"
    API_DOWN_OTHER = "API_DOWN_OTHER"
    CHASSIS_DOWN = "CHASSIS_DOWN"
    AUTH_FAILED = "AUTH_FAILED"
    UNREACHABLE = "UNREACHABLE"


# ---------------------------------------------------------------------------
# Networking helpers (mirror ixia_preflight_cli.py)
# ---------------------------------------------------------------------------


def suppress_insecure_warnings() -> None:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def resolve_to_ip(hostname: str) -> str:
    fqdn = hostname
    if not fqdn.endswith(".facebook.com"):
        fqdn = f"{fqdn}.facebook.com"
    try:
        # @nolint PATTERNLINT(python-dns-deps)
        addr_info = socket.getaddrinfo(fqdn, None, socket.AF_INET6)
        if addr_info:
            # pyrefly: ignore [bad-return]
            return addr_info[0][4][0]
    except socket.gaierror:
        pass
    try:
        # @nolint PATTERNLINT(python-dns-deps)
        return socket.gethostbyname(fqdn)
    except socket.gaierror:
        pass
    return hostname


def host_fmt(ip: str) -> str:
    if ":" in ip and not ip.startswith("["):
        return f"[{ip}]"
    return ip


def http_request(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    auth: tuple[str, str] | None = None,
    json_body: t.Any = None,
    timeout: int = DEFAULT_HTTP_TIMEOUT_SEC,
) -> tuple[int, t.Any]:
    """Single sync HTTP call. Returns `(status_code, parsed_body_or_text)`.

    - `status_code == 0` means a transport-level failure (connect/DNS/timeout)
      and `body` is the exception string.
    - For 2xx/4xx/5xx, attempts JSON decode and falls back to raw text on failure.
    """
    try:
        resp = requests.request(
            method=method,
            url=url,
            headers=headers or {},
            auth=auth,
            json=json_body,
            verify=False,  # @nolint PATTERNLINT(python-ssl-verify)
            timeout=timeout,
        )
        try:
            body = resp.json()
        except (ValueError, json.JSONDecodeError):
            body = resp.text
        return resp.status_code, body
    except requests.RequestException as e:
        return 0, str(e)


def authenticate(host: str, username: str, password: str) -> str | None:
    """Get an IxOS API key. Returns None if all auth endpoints fail."""
    for ep in [
        "/platform/api/v1/auth/session",
        "/platform/api/v2/auth/session",
        "/chassis/api/v2/auth/session",
    ]:
        status, body = http_request(
            "POST",
            f"https://{host}{ep}",
            json_body={"username": username, "password": password},
            timeout=DEFAULT_AUTH_TIMEOUT_SEC,
        )
        if status == 200 and isinstance(body, dict):
            key = body.get("apiKey") or body.get("api_key")
            if key:
                return key
    return None


def auth_headers(
    api_key: str | None,
) -> tuple[dict[str, str], tuple[str, str] | None]:
    if api_key:
        return {"x-api-key": api_key}, None
    return {}, None


def fetch_password() -> str | None:
    """Fetch IXIA admin password. Returns None on failure.

    Resolution order:
    1. `IXIA_PASSWORD` env var — explicit override for operators running
       the CLI outside an fbcode runtime where the Keychain dep isn't
       wired (the canonical out-of-process pattern is
       `IXIA_PASSWORD=$(secrets_tool get_from_group NETCASTLE_IXIA_PASS NETCASTLE_LAB)`).
       Env vars don't show in `ps aux`, unlike `--password <pw>` which
       would leak via `/proc/*/cmdline` per Meta's Secrets Management
       Standard (see `discover_ixia_diagnostics_components.py`).
    2. Keychain via `IxiaLib.fetch_ixia_credentials` — the in-process
       path used by `libs/traffic_generator.py` and other TAAC binaries
       that have `internal_utils` in their dep closure.

    Callers MUST handle `None` — typically by raising / aborting the
    operation and surfacing a clear error to the operator. We do NOT
    fall back to a hardcoded default (that would defeat the secret
    management policy and silently degrade to a well-known credential).
    """
    env_pwd = os.environ.get("IXIA_PASSWORD")
    if env_pwd:
        return env_pwd
    try:
        from neteng.test_infra.ixia.ixnetwork_restpy.ixia_lib import Ixia as IxiaLib

        pwd = IxiaLib.fetch_ixia_credentials(
            secret_name="NETCASTLE_IXIA_PASS",
            secret_group="NETCASTLE_LAB",
        )
        if pwd is not None:
            return pwd
    except Exception as e:
        logger.warning(f"Keychain fetch failed: {e!r}")
    return None


# ---------------------------------------------------------------------------
# Health classification
# ---------------------------------------------------------------------------


def _classify_from_status_codes(c_status: int, s_status: int) -> tuple[str, str]:
    """Pure-function classifier from the two endpoint status codes.

    Extracted from `classify_health` so the branch ordering can be unit
    tested independently of the HTTP / auth plumbing, and so the function
    body stays under the 50-line Python-style ceiling.

    Branch order matters:
    - Transport-level failure (both status_code == 0) → UNREACHABLE
      (DNS/TCP failure — we never reached the chassis).
    - Both 200 → HEALTHY.
    - Chassis endpoint 5xx → CHASSIS_DOWN (genuine server error;
      sessions-endpoint state is moot).
    - Sessions 502, chassis 200 → API_DOWN_502 (the wedged-Jetty case).
    - Either endpoint returns 401/403 → AUTH_FAILED (server responded,
      we just lack valid credentials). This includes the smoke-test
      case of an unauthenticated probe against a healthy chassis —
      both endpoints answer 401 because there's no api-key in headers,
      and the chassis is fine: do not misclassify as CHASSIS_DOWN.
    - Sessions non-200 (chassis 200) → API_DOWN_OTHER.
    """
    if c_status == 0 and s_status == 0:
        return (
            HealthStatus.UNREACHABLE,
            "Both endpoints failed at transport level (network/DNS).",
        )
    if c_status == 200 and s_status == 200:
        return HealthStatus.HEALTHY, "Both REST endpoints returned 200."
    if c_status >= 500:
        return (
            HealthStatus.CHASSIS_DOWN,
            f"Chassis IxOS REST returned {c_status} (likely hardware/OS issue).",
        )
    if c_status == 200 and s_status == 502:
        return (
            HealthStatus.API_DOWN_502,
            "IxNetwork REST API tier returned 502 (Jetty unhealthy).",
        )
    if c_status in (401, 403) or s_status in (401, 403):
        return (
            HealthStatus.AUTH_FAILED,
            f"Auth rejected (chassis={c_status}, sessions={s_status}).",
        )
    if c_status != 200:
        # Anything else on the chassis endpoint (e.g. 404 from a wrong path,
        # 3xx redirect we didn't follow): treat as chassis-side oddity.
        return (
            HealthStatus.CHASSIS_DOWN,
            f"Chassis IxOS REST returned {c_status} (unexpected non-2xx).",
        )
    return (
        HealthStatus.API_DOWN_OTHER,
        f"IxNetwork REST API tier returned {s_status} (chassis OS healthy).",
    )


def classify_health(
    chassis_hostname: str,
    username: str = "admin",
    password: str | None = None,
) -> dict[str, t.Any]:
    """Probe `/api/v1/sessions` + `/chassis/api/v2/ixos/chassis`. Classify.

    Probes both endpoints with whatever credentials are available
    (including None / failed auth). The response status codes are what
    drive classification — a 502 returned by a wedged Jetty looks like
    a 502 whether or not the request was authenticated. Auth-rejection
    (401/403) is distinguished from 5xx by the helper. This avoids the
    earlier bug where auth failure short-circuited and masked the very
    `API_DOWN_502` / `CHASSIS_DOWN` / `UNREACHABLE` conditions this tool
    is designed to detect.
    """
    suppress_insecure_warnings()
    chassis_ip = resolve_to_ip(chassis_hostname)
    host = host_fmt(chassis_ip)
    pwd = password or fetch_password()

    result: dict[str, t.Any] = {
        "chassis": chassis_hostname,
        "resolved_ip": chassis_ip,
        "status": HealthStatus.HEALTHY,
        "sessions_endpoint": {},
        "chassis_endpoint": {},
        "summary": "",
    }

    api_key = authenticate(host, username, pwd) if pwd else None
    hdrs, _ = auth_headers(api_key)

    s_status, s_body = http_request(
        "GET", f"https://{host}/api/v1/sessions", headers=hdrs
    )
    result["sessions_endpoint"] = {
        "url": f"https://{host}/api/v1/sessions",
        "status_code": s_status,
        "body_snippet": _snippet(s_body),
    }

    c_status, c_body = http_request(
        "GET", f"https://{host}/chassis/api/v2/ixos/chassis", headers=hdrs
    )
    result["chassis_endpoint"] = {
        "url": f"https://{host}/chassis/api/v2/ixos/chassis",
        "status_code": c_status,
        "body_snippet": _snippet(c_body),
    }

    status, summary = _classify_from_status_codes(c_status, s_status)
    result["status"] = status
    result["summary"] = summary
    return result


def _snippet(body: t.Any, max_len: int = 200) -> str:
    if body is None:
        return ""
    s = body if isinstance(body, str) else json.dumps(body, default=str)
    return s[:max_len]


# ---------------------------------------------------------------------------
# Active-session guard
# ---------------------------------------------------------------------------


def list_active_sessions(
    chassis_hostname: str, username: str, password: str
) -> list[dict[str, t.Any]]:
    """Return list of `{id, name, user}` for ACTIVE sessions, or [] on failure."""
    suppress_insecure_warnings()
    host = host_fmt(resolve_to_ip(chassis_hostname))
    api_key = authenticate(host, username, password)
    if api_key is None:
        return []
    hdrs, _ = auth_headers(api_key)
    status, body = http_request("GET", f"https://{host}/api/v1/sessions", headers=hdrs)
    if status != 200 or not isinstance(body, list):
        return []
    out: list[dict[str, t.Any]] = []
    for s in body:
        if not isinstance(s, dict):
            continue
        if str(s.get("state", "")).upper() != "ACTIVE":
            continue
        out.append(
            {
                "id": s.get("id"),
                "name": s.get("sessionName") or s.get("name", ""),
                "user": s.get("userName", ""),
            }
        )
    return out


def count_other_user_sessions(
    sessions: list[dict[str, t.Any]], caller_user: str
) -> int:
    """Count ACTIVE sessions whose `user` is non-empty AND != `caller_user`."""
    n = 0
    for s in sessions:
        u = (s.get("user") or "").strip()
        if u and u != caller_user:
            n += 1
    return n


# ---------------------------------------------------------------------------
# Local cooldown
# ---------------------------------------------------------------------------


def is_in_cooldown(
    chassis_hostname: str,
    cooldown_minutes: int = DEFAULT_COOLDOWN_MINUTES,
) -> tuple[bool, float | None]:
    """Return cooldown status and the age of the last local attempt in minutes."""
    age = _read_local_attempt_age(chassis_hostname, cooldown_minutes)
    if age is None:
        return False, None
    return age < cooldown_minutes, age


_LOCAL_STATE_DIR: str = "/var/tmp/taac_ixia_recovery"


def _read_local_attempt_age(chassis: str, lookback_minutes: int) -> float | None:
    """Read last-attempt timestamp from a local file; return age in minutes."""
    path = os.path.join(_LOCAL_STATE_DIR, f"{chassis}.last_attempt")
    if not os.path.exists(path):
        return None
    try:
        with open(path) as f:
            ts = float(f.read().strip())
    except (OSError, ValueError):
        return None
    age_minutes = (time.time() - ts) / 60.0
    # Clamp negative ages to 0 — a negative value indicates clock skew or a
    # corrupt write where the on-disk timestamp is in the future. Without
    # the clamp, `age < cooldown_minutes` would trap the chassis in
    # cooldown until the future timestamp passes (potentially forever).
    if age_minutes < 0:
        age_minutes = 0.0
    if age_minutes > lookback_minutes * 10:
        return None
    return age_minutes


def _write_local_attempt(chassis: str) -> None:
    os.makedirs(_LOCAL_STATE_DIR, exist_ok=True)
    path = os.path.join(_LOCAL_STATE_DIR, f"{chassis}.last_attempt")
    try:
        with open(path, "w") as f:
            f.write(str(time.time()))
    except OSError as e:
        logger.warning(f"Could not write local cooldown state {path}: {e!r}")


# ---------------------------------------------------------------------------
# Restart `ixnetworkweb` (the actual recovery action)
# ---------------------------------------------------------------------------


def _find_app_restart_link(
    host: str, hdrs: dict[str, str], app_name: str = "ixnetworkweb"
) -> tuple[int | None, str | None, t.Any]:
    """Return `(app_id, restart_url, raw_apps_response)`."""
    status, body = http_request(
        "GET", f"https://{host}/platform/api/v2/platform/apps", headers=hdrs
    )
    if status != 200 or not isinstance(body, list):
        return None, None, body
    for app in body:
        if not isinstance(app, dict):
            continue
        if app.get("name") != app_name:
            continue
        app_id = app.get("id")
        restart_url = None
        for link in app.get("links") or []:
            if not isinstance(link, dict):
                continue
            rel = (link.get("rel") or "").lower()
            # IxOS exposes restart as `rel: "restart operation"` (matches
            # netcastle's `PLATFORM_OPERATION_NAME_MAP[RESTART]`). The bare
            # "restart" rel does not exist — verified against IxOS 26.0.2600
            # on ixia18.netcastle.ash6 during live e2e. Accept either form
            # so we're robust to future minor naming changes.
            if rel == "restart operation" or rel == "restart":
                restart_url = link.get("href")
                break
        return app_id, restart_url, app
    return None, None, body


DEFAULT_CONSECUTIVE_200_REQUIRED: int = 3


def _wait_for_api_alive(
    host: str,
    hdrs: dict[str, str],
    timeout_sec: int,
    poll_interval_sec: int = 5,
    consecutive_200_required: int = DEFAULT_CONSECUTIVE_200_REQUIRED,
) -> bool:
    """Poll `/api/v1/sessions` until N consecutive 200s within `timeout_sec`.

    Requiring N>1 catches the premature-200 race we observed in the wild
    on ixia18.netcastle.ash6 during the first real e2e: Jetty briefly
    returned 200 ~1s after the restart POST, then dropped back to 502 as
    it continued cycling, then recovered to a sustained 200 ~60s later.
    A single 200 is not proof of stability — N=3 (10s of stable response
    at the 5s default poll interval) is. Non-200 resets the counter.
    """
    deadline = time.time() + timeout_sec
    consecutive_200 = 0
    while time.time() < deadline:
        status, _ = http_request(
            "GET", f"https://{host}/api/v1/sessions", headers=hdrs, timeout=10
        )
        if status == 200:
            consecutive_200 += 1
            if consecutive_200 >= consecutive_200_required:
                return True
        else:
            if consecutive_200 > 0:
                logger.debug(
                    f"{host}: stability counter reset after "
                    f"{consecutive_200} consecutive 200s (saw {status})"
                )
            consecutive_200 = 0
        time.sleep(poll_interval_sec)
    return False


def _make_result(chassis: str) -> dict[str, t.Any]:
    return {
        "chassis": chassis,
        "action": "restart-ixnetwork",
        "success": False,
        "blocked_reason": None,
        "duration_s": 0.0,
        "details": {},
    }


def _blocked_result(
    out: dict[str, t.Any],
    reason: str,
    t0: float,
    success: bool = False,
) -> dict[str, t.Any]:
    out["blocked_reason"] = reason
    out["success"] = success
    out["duration_s"] = time.time() - t0
    return out


def _check_cooldown(
    chassis: str, cooldown_minutes: int, skip: bool
) -> tuple[bool, float | None]:
    """Returns `(blocked, age_minutes)`. blocked=False when `skip=True`."""
    if skip:
        return False, None
    return is_in_cooldown(chassis, cooldown_minutes)


def _check_session_guard(
    chassis: str,
    username: str,
    password: str,
    max_other_sessions: int,
    skip: bool,
) -> tuple[bool, list[dict[str, t.Any]], int]:
    """Returns `(blocked, sessions, other_user_count)`."""
    if skip:
        return False, [], 0
    sessions = list_active_sessions(chassis, username, password)
    other = count_other_user_sessions(sessions, username)
    return other > max_other_sessions, sessions, other


def _post_restart_and_wait(
    host: str,
    hdrs: dict[str, str],
    poll_timeout_sec: int,
) -> tuple[int | None, str | None, int | None, t.Any, bool]:
    """POST the restart action and poll until the API is alive again.

    Returns `(app_id, restart_url, post_status, post_body, alive)`. Caller
    interprets None URL / non-2xx status / alive=False as failures.

    `post_status` is `None` when no restart link was found.
    """
    app_id, restart_url, _raw = _find_app_restart_link(host, hdrs, "ixnetworkweb")
    if not restart_url:
        return app_id, None, None, None, False
    post_url = (
        f"https://{host}{restart_url}" if restart_url.startswith("/") else restart_url
    )
    status, body = http_request(
        "POST", post_url, headers={**hdrs, "Content-Type": "application/json"}
    )
    if status not in (200, 202, 204):
        return app_id, restart_url, status, body, False
    alive = _wait_for_api_alive(host, hdrs, poll_timeout_sec)
    return app_id, restart_url, status, body, alive


def restart_ixnetwork(
    chassis_hostname: str,
    username: str = "admin",
    password: str | None = None,
    poll_timeout_sec: int = DEFAULT_POLL_TIMEOUT_SEC,
    cooldown_minutes: int = DEFAULT_COOLDOWN_MINUTES,
    max_active_other_user_sessions: int = 0,
    dry_run: bool = False,
    *,
    skip_cooldown_check: bool = False,
    skip_session_guard: bool = False,
) -> dict[str, t.Any]:
    """Soft-restart the `ixnetworkweb` platform app on `chassis_hostname`.

    Top-level orchestrator. Delegates the safety rails, POST+poll, and
    refusal paths to focused helpers above so each piece stays under the
    Python-style 50-line ceiling and the control flow reads as a short
    linear sequence.
    """
    t0 = time.time()
    out = _make_result(chassis_hostname)
    suppress_insecure_warnings()
    host = host_fmt(resolve_to_ip(chassis_hostname))
    pwd = password or fetch_password()

    # ── Safety rail 1: cooldown ───────────────────────────────────────
    in_cooldown, age = _check_cooldown(
        chassis_hostname, cooldown_minutes, skip_cooldown_check
    )
    if in_cooldown:
        out["details"]["last_attempt_age_minutes"] = age
        return _blocked_result(out, "cooldown", t0)

    # ── Safety rail 2: active-session guard ───────────────────────────
    blocked, sessions, other = _check_session_guard(
        chassis_hostname,
        username,
        # `pwd` may be None when Keychain fetch failed; pass through so the
        # downstream auth check produces a clear `auth_failed` refusal
        # instead of silently using a hardcoded default.
        pwd or "",
        max_active_other_user_sessions,
        skip_session_guard,
    )
    out["details"]["active_sessions"] = sessions
    out["details"]["other_user_session_count"] = other
    if blocked:
        return _blocked_result(
            out, "other_user_sessions", t0
        )

    # ── Dry-run short-circuit ─────────────────────────────────────────
    if dry_run:
        out["details"]["would_restart"] = True
        return _blocked_result(
            out, "dry_run", t0, success=True
        )

    if pwd is None:
        # Keychain fetch failed AND caller did not provide a password.
        # Refuse cleanly rather than attempting auth with a default.
        return _blocked_result(out, "no_password", t0)
    return _auth_post_finalize(
        out, chassis_hostname, host, username, pwd, poll_timeout_sec, t0
    )


def _auth_post_finalize(
    out: dict[str, t.Any],
    chassis_hostname: str,
    host: str,
    username: str,
    pwd: str,
    poll_timeout_sec: int,
    t0: float,
) -> dict[str, t.Any]:
    """Auth + POST restart + poll + record outcome.

    Extracted from `restart_ixnetwork` so the top-level orchestrator stays
    under the 50-line Python-style ceiling.
    """
    api_key = authenticate(host, username, pwd)
    if api_key is None:
        return _blocked_result(out, "auth_failed", t0)
    hdrs, _ = auth_headers(api_key)
    # Refusals and dry runs must not extend the cooldown.
    _write_local_attempt(chassis_hostname)
    app_id, restart_url, post_status, post_body, alive = _post_restart_and_wait(
        host, hdrs, poll_timeout_sec
    )
    out["details"]["app_id"] = app_id
    out["details"]["restart_url"] = restart_url
    out["details"]["restart_post_status"] = post_status
    out["details"]["restart_post_body_snippet"] = _snippet(post_body)
    out["details"]["api_alive_after_restart"] = alive
    if not restart_url:
        return _blocked_result(
            out, "restart_link_not_found", t0
        )
    if post_status not in (200, 202, 204):
        return _blocked_result(
            out,
            f"restart_post_status_{post_status}",
            t0,
        )
    if not alive:
        return _blocked_result(
            out, "api_did_not_recover", t0
        )
    out["success"] = True
    out["duration_s"] = time.time() - t0
    return out


# ---------------------------------------------------------------------------
# Chassis reboot probe (NEVER auto-invoked)
# ---------------------------------------------------------------------------


_REBOOT_RELS: tuple[str, ...] = ("reboot", "powerCycle", "hardReset")


def probe_reboot_endpoint(
    chassis_hostname: str,
    username: str = "admin",
    password: str | None = None,
) -> dict[str, t.Any]:
    """Probe `/chassis/api/v2/ixos/operations` for a reboot-capable action.

    Returns:
        {
          "available": bool,
          "action_url": str | None,
          "action_name": str | None,
          "dcrc_template": str,
        }
    """
    suppress_insecure_warnings()
    host = host_fmt(resolve_to_ip(chassis_hostname))
    pwd = password or fetch_password()
    out: dict[str, t.Any] = {
        "available": False,
        "action_url": None,
        "action_name": None,
        "dcrc_template": _dcrc_template(chassis_hostname),
    }
    if pwd is None:
        return out
    api_key = authenticate(host, username, pwd)
    if api_key is None:
        return out
    hdrs, _ = auth_headers(api_key)
    status, body = http_request(
        "GET", f"https://{host}/chassis/api/v2/ixos/operations", headers=hdrs
    )
    if status != 200 or not isinstance(body, (list, dict)):
        return out
    items = body if isinstance(body, list) else body.get("links") or []
    for it in items:
        if not isinstance(it, dict):
            continue
        rel = (it.get("rel") or it.get("name") or "").lower()
        href = it.get("href") or it.get("url")
        if href and any(r.lower() in rel for r in _REBOOT_RELS):
            out["available"] = True
            out["action_url"] = href
            out["action_name"] = rel
            return out
    return out


def _dcrc_template(chassis_hostname: str) -> str:
    return (
        "DCRC ticket template — hard chassis reboot required.\n"
        f"  Chassis: {chassis_hostname}\n"
        "  Symptom: IxNetwork REST API tier wedged; soft restart of\n"
        "    `ixnetworkweb` platform app did not recover the API.\n"
        "  Requested action: physical power-cycle of the chassis at the\n"
        "    rack. Coordinate with TAAC oncall (dne_pit) before reboot —\n"
        "    other tests may be using sibling ports.\n"
    )
