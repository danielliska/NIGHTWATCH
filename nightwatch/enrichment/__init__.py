"""Alert enrichment: IOC extraction, threat intel, asset context and risk scoring.

An analyst's first questions about any alert are always the same: *is this
IP / domain / file known bad?* and *how important is the affected machine?*
The enricher answers both automatically and folds the answers into a risk
score, so the queue can be sorted by what actually matters.
"""

from __future__ import annotations

import json
import re
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import yaml

from ..netutil import in_cidr, is_internal, is_ip
from ..schema import Event, parse_iso, to_iso, utc_now
from .intel import default_providers

CRITICALITY_BONUS = {"low": 0, "medium": 3, "high": 8, "critical": 12}
VERDICT_BONUS = {"malicious": 15, "suspicious": 6, "benign": -5, "unknown": 0, "internal": 0}
VERDICT_RANK = {"malicious": 3, "suspicious": 2, "unknown": 1, "benign": 0, "internal": 0}
CACHE_TTL = timedelta(hours=24)

URL_RE = re.compile(r"https?://[^\s'\"<>()]+", re.I)
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", re.I)
HASH_RE = re.compile(r"\b(?:SHA256=)?([A-Fa-f0-9]{64})\b")
DOC_RANGES = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")


def classify_ioc(value: str) -> Optional[str]:
    v = value.strip()
    if is_ip(v):
        return "ip"
    if re.fullmatch(r"[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}", v):
        return "hash"
    if v.lower().startswith(("http://", "https://")):
        return "url"
    if DOMAIN_RE.match(v):
        return "domain"
    return None


def extract_iocs(events: Iterable[Event]) -> Dict[str, str]:
    """Pull observables (IPs, domains, URLs, hashes) out of a set of events."""
    found: Dict[str, str] = {}
    for e in events:
        for f in ("source.ip", "destination.ip"):
            v = e.get(f)
            if v and is_ip(v):
                found[str(v)] = "ip"
        for f in ("dns.question.name", "url.domain"):
            v = e.get(f)
            if v and DOMAIN_RE.match(str(v)):
                found[str(v).lower()] = "domain"
        for f in ("process.command_line", "winlog.event_data.ScriptBlockText"):
            for url in URL_RE.findall(str(e.get(f) or "")):
                url = url.rstrip(".,;'\"")
                found[url] = "url"
                host = url.split("://", 1)[1].split("/")[0].split(":")[0]
                found[host.lower()] = classify_ioc(host) or "domain"
        hashes = e.get("winlog.event_data.Hashes")
        if hashes:
            for h in HASH_RE.findall(str(hashes)):
                found[h.lower()] = "hash"
    return found


class Enricher:
    def __init__(self, store, assets_path: Optional[str] = None, providers: Optional[List[Any]] = None):
        self.store = store
        self.providers = providers if providers is not None else default_providers()
        path = Path(assets_path or Path(__file__).resolve().parent.parent / "data" / "assets.yaml")
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {}
        self.assets: List[Dict[str, Any]] = list((doc or {}).get("assets", []))
        self.allowlist: List[str] = list((doc or {}).get("allowlist", []))
        self._by_name = {a["name"].lower(): a for a in self.assets}
        self._by_ip = {str(a["ip"]): a for a in self.assets if a.get("ip")}

    # ----------------------------------------------------------------- assets
    def asset(self, host: Optional[str] = None, ip: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if host and str(host).lower() in self._by_name:
            return self._by_name[str(host).lower()]
        if ip and str(ip) in self._by_ip:
            return self._by_ip[str(ip)]
        return None

    def host_for_ip(self, ip: Any) -> Optional[str]:
        a = self._by_ip.get(str(ip))
        return a["name"] if a else None

    def is_allowlisted(self, ip: str) -> bool:
        return any(in_cidr(ip, cidr) for cidr in self.allowlist)

    # ------------------------------------------------------------------- iocs
    def lookup(self, value: str, ioc_type: Optional[str] = None, use_cache: bool = True) -> Dict[str, Any]:
        ioc_type = ioc_type or classify_ioc(value) or "unknown"
        if ioc_type == "ip" and is_internal(value):
            a = self.asset(ip=value)
            return {"value": value, "type": ioc_type, "verdict": "internal", "score": 0,
                    "summary": "Internal address" + (f" - {a['name']} ({a['role']})" if a else ""),
                    "sources": []}

        if use_cache:
            rows = self.store.query("SELECT * FROM iocs WHERE value=?", (value,))
            if rows:
                cached = self.store.row_to_dict(rows[0], "iocs")
                if parse_iso(cached["updated_at"]) > utc_now() - CACHE_TTL:
                    return {"value": value, "type": cached["type"], "verdict": cached["verdict"],
                            "score": cached["score"], **cached["details"], "cached": True}

        results = []
        for p in self.providers:
            if not p.supports(ioc_type):
                continue
            r = p.lookup(value, ioc_type)
            if r:
                results.append(r)

        verdict, score = "unknown", 0
        for r in results:
            if VERDICT_RANK.get(r["verdict"], 0) > VERDICT_RANK.get(verdict, 0):
                verdict = r["verdict"]
            score = max(score, int(r.get("score", 0)))
        notes = []
        if ioc_type == "ip" and any(in_cidr(value, c) for c in DOC_RANGES):
            notes.append("RFC 5737 documentation range (simulated internet address)")
        summary = "; ".join([r["summary"] for r in results if r.get("summary")] + notes) or "No intelligence"
        details = {"summary": summary, "sources": results}
        self.store.execute(
            "INSERT INTO iocs(value, type, verdict, score, details, updated_at) VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(value) DO UPDATE SET type=excluded.type, verdict=excluded.verdict, "
            "score=excluded.score, details=excluded.details, updated_at=excluded.updated_at",
            (value, ioc_type, verdict, score, json.dumps(details), to_iso(utc_now())))
        return {"value": value, "type": ioc_type, "verdict": verdict, "score": score, **details}

    # ------------------------------------------------------------------ alert
    def enrich(self, events: List[Event], entities: Dict[str, Any], base_score: int) -> Dict[str, Any]:
        iocs = extract_iocs(events[:50])
        for f in ("source.ip", "destination.ip"):
            v = entities.get(f)
            if v and is_ip(v):
                iocs[str(v)] = "ip"
        lookups = {v: self.lookup(v, t) for v, t in list(iocs.items())[:25]}

        hosts = set()
        for e in events[:50]:
            if e.get("host.name"):
                hosts.add(e["host.name"])
        if entities.get("host.name"):
            hosts.add(entities["host.name"])
        for f in ("source.ip", "destination.ip"):
            name = self.host_for_ip(entities.get(f))
            if name:
                hosts.add(name)
        assets = [a for a in (self.asset(host=h) for h in sorted(hosts)) if a]

        worst = max((l["verdict"] for l in lookups.values()), key=lambda v: VERDICT_RANK.get(v, 0),
                    default="unknown")
        crit = max((a.get("criticality", "low") for a in assets),
                   key=lambda c: CRITICALITY_BONUS.get(c, 0), default="low")
        intel_bonus = VERDICT_BONUS.get(worst, 0)
        asset_bonus = CRITICALITY_BONUS.get(crit, 0)
        score = max(1, min(100, base_score + intel_bonus + asset_bonus))
        return {
            "iocs": lookups,
            "assets": assets,
            "risk": {"base": base_score, "intel_bonus": intel_bonus, "asset_bonus": asset_bonus,
                     "score": score, "worst_verdict": worst, "asset_criticality": crit},
        }
