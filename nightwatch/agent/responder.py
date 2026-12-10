"""Responder: enforce SOAR containment decisions on the monitored host.

Playbooks only *decide* (they write a row to the ``containment`` table).  The
responder runs on the host with the privileges needed to act, polls the API
and turns ``block_ip`` decisions into real firewall blocks.  This split is
how real SOAR / EDR integrations work: the SIEM never gets root on the host,
and the host side keeps the final say.

Defence in depth - the responder re-checks every target with its **own**
guardrails, even though the playbook engine already did:

* only ``block_ip`` actions with a syntactically valid IP address
* never internal ranges (RFC 1918, loopback, link-local, CGNAT/Tailscale ...)
* never anything in the local ``allowlist`` (e.g. the admin Mac)
* at most ``max_active`` blocks at once - a runaway rule cannot lock out the
  whole internet

Each outcome is reported back (``POST /api/containment/{id}/enforcement``) so
the analyst sees in the case timeline what really happened on the host.

Backends:

* ``crowdsec`` (default) - ``cscli decisions add``; the existing firewall
  bouncer enforces it in the INPUT *and* DOCKER-USER chains (UFW rules do not
  cover ports published by Docker) and the decision expires by itself.
* ``dry-run`` - log only, for testing.
"""

from __future__ import annotations

import logging
import subprocess
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence

from ..netutil import in_cidr, is_internal, is_ip
from . import ApiClient, ApiError, load_config, read_token

log = logging.getLogger("nightwatch.responder")

Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess[str]"]


def _run(cmd: Sequence[str]) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(list(cmd), capture_output=True, text=True, timeout=30)


class BackendError(RuntimeError):
    pass


class CrowdSecBackend:
    name = "crowdsec"

    def __init__(self, cscli: str = "cscli", runner: Runner = _run):
        self.cscli = cscli
        self.runner = runner

    def _call(self, args: List[str]) -> str:
        res = self.runner([self.cscli, *args])
        if res.returncode != 0:
            raise BackendError((res.stderr or res.stdout or "").strip()[:300] or f"exit {res.returncode}")
        return (res.stdout or "").strip()

    def block(self, ip: str, seconds: int, reason: str) -> str:
        self._call(["decisions", "add", "--ip", ip, "--duration", f"{seconds}s", "--type", "ban",
                    "--reason", reason])
        return f"CrowdSec ban {ip} for {seconds // 3600}h{(seconds % 3600) // 60:02d}m"

    def unblock(self, ip: str) -> str:
        self._call(["decisions", "delete", "--ip", ip, "--origin", "cscli"])
        return f"CrowdSec decision for {ip} removed"


class DryRunBackend:
    name = "dry-run"

    def __init__(self) -> None:
        self.calls: List[tuple] = []

    def block(self, ip: str, seconds: int, reason: str) -> str:
        self.calls.append(("block", ip, seconds, reason))
        return f"dry-run: would ban {ip} for {seconds}s"

    def unblock(self, ip: str) -> str:
        self.calls.append(("unblock", ip))
        return f"dry-run: would unban {ip}"


def _parse_ts(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class Responder:
    def __init__(self, client: ApiClient, backend: Any, allowlist: Sequence[str] = (),
                 max_active: int = 50, default_seconds: int = 24 * 3600, name: str = "responder",
                 now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self.client = client
        self.backend = backend
        self.allowlist = list(allowlist)
        self.max_active = max_active
        self.default_seconds = default_seconds
        self.name = name
        self.now = now

    # ------------------------------------------------------------- guardrails
    def refusal(self, ip: str) -> Optional[str]:
        if not is_ip(ip):
            return f"{ip!r} is not an IP address"
        if is_internal(ip):
            return f"{ip} is an internal address"
        hit = next((c for c in self.allowlist if in_cidr(ip, c)), None)
        if hit:
            return f"{ip} is allow-listed ({hit})"
        return None

    def _report(self, cid: int, state: str, detail: str) -> None:
        self.client.post(f"/api/containment/{cid}/enforcement",
                         {"state": state, "detail": detail, "enforcer": self.name})
        log.info("containment #%s -> %s: %s", cid, state, detail)

    # ------------------------------------------------------------------ loop
    def run_once(self) -> Dict[str, int]:
        counts = {"enforced": 0, "refused": 0, "failed": 0, "removed": 0, "expired": 0}
        active = [a for a in self.client.get("/api/containment?status=active")["actions"]
                  if a["action"] == "block_ip"]
        enforced_now = sum(1 for a in active if a.get("enforcement") == "enforced")
        for a in sorted(active, key=lambda x: x["id"]):
            if a.get("enforcement"):
                continue
            ip = str(a["target"])
            why = self.refusal(ip)
            if why is None and enforced_now >= self.max_active:
                why = f"rate limit: already {enforced_now} active blocks (max {self.max_active})"
            if why:
                self._report(a["id"], "refused", f"guardrail: {why}")
                counts["refused"] += 1
                continue
            expires = _parse_ts(a.get("expires_at"))
            seconds = int((expires - self.now()).total_seconds()) if expires else self.default_seconds
            if seconds < 60:
                self._report(a["id"], "refused", "already expired")
                counts["expired"] += 1
                continue
            try:
                detail = self.backend.block(ip, seconds, f"nightwatch #{a['id']}: {a.get('reason') or 'SOAR'}"[:200])
            except (BackendError, OSError, subprocess.SubprocessError) as exc:
                self._report(a["id"], "failed", f"{self.backend.name}: {exc}")
                counts["failed"] += 1
                continue
            self._report(a["id"], "enforced", detail)
            enforced_now += 1
            counts["enforced"] += 1

        for a in self.client.get("/api/containment?status=reverted")["actions"]:
            if a["action"] != "block_ip" or a.get("enforcement") != "enforced":
                continue
            try:
                detail = self.backend.unblock(str(a["target"]))
            except (BackendError, OSError, subprocess.SubprocessError) as exc:
                self._report(a["id"], "failed", f"unblock failed: {exc}")
                counts["failed"] += 1
                continue
            self._report(a["id"], "removed", detail)
            counts["removed"] += 1
        return counts

    def run_forever(self, interval: float = 5.0) -> None:
        while True:
            try:
                counts = self.run_once()
                if any(counts.values()):
                    log.info("cycle: %s", counts)
            except ApiError as exc:
                log.warning("Nightwatch unavailable: %s", exc)
            time.sleep(interval)


def from_config(cfg: Dict[str, Any]) -> Responder:
    client = ApiClient(cfg.get("api", "http://127.0.0.1:8000"), read_token(cfg.get("token_file")))
    kind = cfg.get("backend", "crowdsec")
    if kind == "crowdsec":
        backend: Any = CrowdSecBackend(cscli=cfg.get("cscli", "cscli"))
    elif kind == "dry-run":
        backend = DryRunBackend()
    else:
        raise ValueError(f"unknown responder backend '{kind}'")
    return Responder(client, backend, allowlist=cfg.get("allowlist", []),
                     max_active=int(cfg.get("max_active", 50)), name=cfg.get("name", "responder"))


def main(config_path: str, once: bool = False, interval: float = 5.0) -> int:
    responder = from_config(load_config(config_path))
    if once:
        print(responder.run_once())
        return 0
    log.info("responder running (backend %s, allowlist %s)", responder.backend.name, responder.allowlist)
    responder.run_forever(interval=interval)
    return 0
