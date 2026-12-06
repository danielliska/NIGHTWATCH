"""Threat intelligence providers.

* :class:`LocalIntel` - CSV feed shipped with the project (works offline)
* :class:`AbuseIPDB` - IP reputation, enabled when ``ABUSEIPDB_API_KEY`` is set
* :class:`VirusTotal` - IP / domain / hash reputation, enabled when ``VT_API_KEY`` is set

Every provider returns the same shape::

    {"provider": "...", "verdict": "malicious|suspicious|benign|unknown",
     "score": 0-100, "summary": "...", "raw": {...}}

API keys are only ever read from the environment - never written to disk,
logs or the database.
"""

from __future__ import annotations

import csv
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

log = logging.getLogger(__name__)

Verdict = Dict[str, Any]


def verdict_from_score(score: int) -> str:
    if score >= 75:
        return "malicious"
    if score >= 25:
        return "suspicious"
    return "unknown"


class LocalIntel:
    name = "local_feed"

    def __init__(self, path: Optional[str] = None):
        self.path = path or str(Path(__file__).resolve().parent.parent / "data" / "threat_intel.csv")
        self.entries: Dict[str, Dict[str, Any]] = {}
        self.load()

    def load(self) -> None:
        self.entries.clear()
        p = Path(self.path)
        if not p.exists():
            return
        with p.open(encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                key = row["indicator"].strip().lower()
                if key:
                    self.entries[key] = row

    def supports(self, ioc_type: str) -> bool:
        return True

    def lookup(self, value: str, ioc_type: str) -> Optional[Verdict]:
        v = value.strip().lower()
        row = self.entries.get(v)
        if row is None and ioc_type in ("domain", "url"):
            # match parent domains: evil.example also covers a.b.evil.example
            host = v.split("://")[-1].split("/")[0]
            parts = host.split(".")
            for i in range(len(parts) - 1):
                row = self.entries.get(".".join(parts[i:]))
                if row:
                    break
        if row is None:
            return None
        score = int(row.get("confidence") or 80)
        return {"provider": self.name, "verdict": "malicious" if score >= 70 else "suspicious",
                "score": score, "summary": row.get("threat", ""),
                "raw": {"source": row.get("source"), "first_seen": row.get("first_seen")}}


class AbuseIPDB:
    name = "abuseipdb"
    URL = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, api_key: Optional[str] = None, timeout: float = 6.0):
        self.api_key = api_key or os.environ.get("ABUSEIPDB_API_KEY")
        self.timeout = timeout

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    def supports(self, ioc_type: str) -> bool:
        return self.enabled and ioc_type == "ip"

    def lookup(self, value: str, ioc_type: str) -> Optional[Verdict]:
        try:
            r = httpx.get(self.URL, params={"ipAddress": value, "maxAgeInDays": 90},
                          headers={"Key": self.api_key, "Accept": "application/json"}, timeout=self.timeout)
            r.raise_for_status()
            data = r.json().get("data", {})
        except (httpx.HTTPError, ValueError) as exc:
            log.warning("AbuseIPDB lookup failed for %s: %s", value, exc)
            return None
        score = int(data.get("abuseConfidenceScore", 0))
        return {"provider": self.name, "verdict": verdict_from_score(score), "score": score,
                "summary": f"{data.get('totalReports', 0)} reports, ISP {data.get('isp', '?')}, "
                           f"country {data.get('countryCode', '?')}",
                "raw": {k: data.get(k) for k in ("countryCode", "isp", "domain", "usageType",
                                                 "totalReports", "lastReportedAt", "isTor")}}


class VirusTotal:
    name = "virustotal"
    BASE = "https://www.virustotal.com/api/v3"
    PATHS = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}

    def __init__(self, api_key: Optional[str] = None, timeout: float = 8.0):
        self.api_key = api_key or os.environ.get("VT_API_KEY")
        self.timeout = timeout

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    def supports(self, ioc_type: str) -> bool:
        return self.enabled and ioc_type in self.PATHS

    def lookup(self, value: str, ioc_type: str) -> Optional[Verdict]:
        try:
            r = httpx.get(f"{self.BASE}/{self.PATHS[ioc_type]}/{value}",
                          headers={"x-apikey": self.api_key}, timeout=self.timeout)
            if r.status_code == 404:
                return {"provider": self.name, "verdict": "unknown", "score": 0,
                        "summary": "not found in VirusTotal", "raw": {}}
            r.raise_for_status()
            attrs = r.json()["data"]["attributes"]
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            log.warning("VirusTotal lookup failed for %s: %s", value, exc)
            return None
        stats = attrs.get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values()) or 1
        score = min(100, int(100 * (malicious + 0.5 * suspicious) / total))
        verdict = "malicious" if malicious >= 3 else ("suspicious" if malicious + suspicious >= 1 else "benign")
        return {"provider": self.name, "verdict": verdict, "score": score,
                "summary": f"{malicious}/{total} engines flag it as malicious",
                "raw": {"stats": stats, "reputation": attrs.get("reputation"),
                        "country": attrs.get("country"), "as_owner": attrs.get("as_owner")}}


def default_providers() -> List[Any]:
    providers: List[Any] = [LocalIntel()]
    for cls in (AbuseIPDB, VirusTotal):
        p = cls()
        if p.enabled:
            providers.append(p)
    return providers
