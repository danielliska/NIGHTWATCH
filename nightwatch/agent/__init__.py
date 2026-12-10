"""Host agents that connect Nightwatch to a real machine.

* ``shipper``   - follows log files (auth.log, ufw.log, audit.log, Suricata EVE)
                  and pushes new lines to ``POST /api/ingest`` - the role Filebeat
                  or Vector play in a commercial SIEM.
* ``responder`` - polls containment actions decided by SOAR playbooks and
                  enforces ``block_ip`` on the host (CrowdSec decision / UFW),
                  with its own guardrails - the role of an EDR / firewall
                  connector.

Both are deliberately **standard library only** so they run with the system
``python3`` on the monitored host, without a virtualenv or extra packages.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Dict, Optional


class ApiError(RuntimeError):
    pass


class ApiClient:
    """Tiny JSON client for the Nightwatch API (``urllib`` only)."""

    def __init__(self, base_url: str, token: str = "", timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base_url + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        req.add_header("User-Agent", "nightwatch-agent")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            raise ApiError(f"{method} {path}: HTTP {exc.code} {exc.read()[:200]!r}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise ApiError(f"{method} {path}: {exc}") from exc
        return json.loads(raw) if raw else None

    def get(self, path: str) -> Any:
        return self.request("GET", path)

    def post(self, path: str, body: Dict[str, Any]) -> Any:
        return self.request("POST", path, body)


def read_token(path: Optional[str]) -> str:
    if not path:
        return ""
    with open(path, encoding="utf-8") as fh:
        return fh.read().strip()


def load_config(path: str) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)
