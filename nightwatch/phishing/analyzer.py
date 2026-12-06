"""Phishing e-mail analyzer.

Triage of user-reported e-mails is one of the most common tasks of a junior
SOC analyst.  Given a raw ``.eml`` file the analyzer:

1. parses headers and reconstructs the delivery path (``Received`` chain)
2. evaluates sender authentication (SPF / DKIM / DMARC results)
3. compares the visible sender with Return-Path and Reply-To
4. extracts every link, compares link *text* with the real *target*, and
   detects lookalike / typosquatted / punycode domains
5. hashes attachments and flags dangerous file types
6. looks for social-engineering language (English and Czech)
7. checks observables against threat intelligence

Each finding carries a weight and a human-readable explanation, so the verdict
is transparent - exactly what an analyst needs to justify a decision.
"""

from __future__ import annotations

import hashlib
import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

PROTECTED_DOMAINS = [
    "acme-logistics.example", "microsoft.com", "microsoftonline.com", "office.com", "office365.com",
    "outlook.com", "live.com", "windows.net", "sharepoint.com",
    "google.com", "apple.com", "paypal.com", "amazon.com", "dhl.com", "fedex.com", "ups.com",
    "linkedin.com", "dropbox.com", "docusign.net", "csob.cz", "kb.cz", "fio.cz", "airbank.cz",
    "moneta.cz", "rb.cz", "seznam.cz", "ceskaposta.cz", "zasilkovna.cz",
]
BRAND_WORDS = ["microsoft", "office 365", "microsoft 365", "outlook", "paypal", "apple", "dhl", "fedex",
               "docusign", "dropbox", "linkedin", "amazon", "google", "česká pošta", "zásilkovna", "csob", "čsob"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at"}
SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "work", "rest", "support"}
RISKY_EXT = {
    "exe": 35, "scr": 35, "com": 30, "bat": 30, "cmd": 30, "ps1": 30, "vbs": 30, "js": 30, "jse": 30,
    "wsf": 30, "hta": 35, "lnk": 30, "iso": 25, "img": 25, "vhd": 25, "msi": 25, "jar": 25,
    "docm": 30, "xlsm": 30, "pptm": 25, "dotm": 25, "xlam": 25, "html": 20, "htm": 20, "svg": 15,
    "zip": 10, "rar": 12, "7z": 12, "one": 25,
}
URGENCY = [
    "urgent", "immediately", "within 24 hours", "account will be suspended", "verify your account",
    "password expires", "unusual sign-in", "confirm your identity", "final notice", "action required",
    "invoice overdue", "payment failed", "click here", "reset your password", "security alert",
    "urgentní", "okamžitě", "do 24 hodin", "bude zablokován", "ověřte svůj účet", "vypršení hesla",
    "neuhrazená faktura", "upomínka", "potvrďte", "klikněte zde", "poslední výzva", "platba selhala",
]
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: List[Tuple[str, str]] = []
        self._href: Optional[str] = None
        self._text: List[str] = []
        self.text: List[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None

    def handle_data(self, data):
        self.text.append(data)
        if self._href is not None:
            self._text.append(data)


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def registrable(domain: str) -> str:
    """Rough registrable domain (last two labels; good enough for triage)."""
    parts = domain.lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain.lower()


def lookalike_of(domain: str) -> Optional[str]:
    d = registrable(domain)
    if d.startswith("xn--") or ".xn--" in domain:
        return "punycode / IDN homograph"
    # Exact match against *any* protected domain first, so legitimate
    # siblings (microsoftonline.com vs microsoft.com) are never flagged.
    if any(d == legit or domain.lower().endswith("." + legit) for legit in PROTECTED_DOMAINS):
        return None
    for legit in PROTECTED_DOMAINS:
        dist = levenshtein(d, legit)
        if 0 < dist <= 2 and len(legit) > 6:
            return legit
        brand = legit.split(".")[0]
        if len(brand) >= 5 and brand in d and d != legit:
            return legit
    return None


def _domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower().strip(">").strip() if "@" in address else ""


def _auth_results(msg: EmailMessage) -> Dict[str, str]:
    out: Dict[str, str] = {}
    headers = (msg.get_all("Authentication-Results") or []) + (msg.get_all("ARC-Authentication-Results") or [])
    for h in headers:
        for mech in ("spf", "dkim", "dmarc"):
            m = re.search(rf"\b{mech}=(\w+)", str(h), re.I)
            if m and mech not in out:
                out[mech] = m.group(1).lower()
    if "spf" not in out and msg.get("Received-SPF"):
        out["spf"] = str(msg["Received-SPF"]).split()[0].lower()
    return out


def _received_chain(msg: EmailMessage) -> List[Dict[str, Any]]:
    hops = []
    for raw in reversed(msg.get_all("Received") or []):  # oldest first
        h = " ".join(str(raw).split())
        frm = re.search(r"from\s+(\S+)(?:\s+\(([^)]*)\))?", h, re.I)
        by = re.search(r"\bby\s+(\S+)", h, re.I)
        ip = re.search(r"\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]+)\]", h, re.I)
        date = h.rsplit(";", 1)[-1].strip() if ";" in h else None
        hops.append({"from": frm.group(1) if frm else None, "by": by.group(1) if by else None,
                     "ip": ip.group(1) if ip else None, "date": date})
    return hops


def analyze_email(raw: bytes, enricher=None) -> Dict[str, Any]:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)  # type: ignore[assignment]
    findings: List[Dict[str, Any]] = []

    def flag(weight: int, category: str, title: str, detail: str) -> None:
        findings.append({"weight": weight, "category": category, "title": title, "detail": detail})

    # ---------------------------------------------------------------- headers
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    from_domain = _domain_of(from_addr)
    reply_to = [a for _, a in getaddresses([str(x) for x in msg.get_all("Reply-To") or []])]
    return_path = parseaddr(str(msg.get("Return-Path", "")))[1]
    subject = str(msg.get("Subject", ""))
    auth = _auth_results(msg)
    hops = _received_chain(msg)
    try:
        sent = parsedate_to_datetime(str(msg["Date"])).isoformat() if msg.get("Date") else None
    except (TypeError, ValueError):
        sent = None

    if auth.get("spf") in ("fail", "softfail"):
        flag(20, "authentication", f"SPF {auth['spf']}",
             f"The sending server is not authorised to send mail for {from_domain or 'the sender domain'}.")
    if auth.get("dkim") in ("fail", "none", "neutral"):
        flag(10, "authentication", f"DKIM {auth['dkim']}", "The message is not (validly) signed by the sender domain.")
    if auth.get("dmarc") == "fail":
        flag(20, "authentication", "DMARC fail", "The sender domain's DMARC policy rejects this message.")
    if not auth:
        flag(5, "authentication", "No authentication results", "Cannot verify SPF / DKIM / DMARC.")

    rp_domain = _domain_of(return_path)
    if rp_domain and from_domain and registrable(rp_domain) != registrable(from_domain):
        flag(10, "sender", "Return-Path differs from From",
             f"Bounces go to {rp_domain} while the visible sender is {from_domain}.")
    for rt in reply_to:
        rtd = _domain_of(rt)
        if rtd and from_domain and registrable(rtd) != registrable(from_domain):
            flag(15, "sender", "Reply-To points elsewhere",
                 f"Replies would go to {rt} instead of {from_addr} - typical for BEC / invoice fraud.")
    look = lookalike_of(from_domain) if from_domain else None
    if look:
        flag(30, "sender", "Lookalike sender domain",
             f"{from_domain} imitates {look}." if "." in look else f"{from_domain}: {look}.")
    lname = (from_name or "").lower()
    for brand in BRAND_WORDS:
        if brand in lname and brand.replace(" ", "") not in from_domain.replace("-", ""):
            flag(15, "sender", "Display name impersonation",
                 f'Display name "{from_name}" claims to be {brand.title()} but the address is {from_addr}.')
            break

    # ------------------------------------------------------------------- body
    text_parts: List[str] = []
    links: List[Tuple[str, str]] = []
    attachments: List[Dict[str, Any]] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = part.get_content_disposition()
        ctype = part.get_content_type()
        if disposition == "attachment" or (part.get_filename() and disposition != "inline"):
            payload = part.get_payload(decode=True) or b""
            name = part.get_filename() or "unnamed"
            attachments.append({"filename": name, "content_type": ctype, "size": len(payload),
                                "sha256": hashlib.sha256(payload).hexdigest(),
                                "md5": hashlib.md5(payload).hexdigest()})  # noqa: S324 - IOC format, not security
            continue
        if ctype == "text/html":
            html = part.get_content()
            p = _LinkParser()
            p.feed(html)
            links.extend(p.links)
            text_parts.append(" ".join(p.text))
        elif ctype == "text/plain":
            body = part.get_content()
            text_parts.append(body)
            links.extend((u, "") for u in URL_RE.findall(body))
    text = " ".join(text_parts)
    low = (subject + " " + text).lower()

    hits = [w for w in URGENCY if w in low]
    if hits:
        flag(min(20, 6 * len(hits)), "content", "Social-engineering language",
             "Urgency / credential bait phrases: " + ", ".join(f'"{h}"' for h in hits[:6]))

    url_info: List[Dict[str, Any]] = []
    seen = set()
    for href, label in links:
        href = (href or "").strip()
        if not href.lower().startswith(("http://", "https://")) or href in seen:
            continue
        seen.add(href)
        u = urlparse(href)
        host = (u.hostname or "").lower()
        issues = []
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            issues.append("IP address instead of a domain")
        if registrable(host) in SHORTENERS:
            issues.append("URL shortener hides the destination")
        if "@" in u.netloc:
            issues.append("'@' in URL (user-info trick)")
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            issues.append(f"suspicious TLD .{host.rsplit('.', 1)[-1]}")
        lk = lookalike_of(host) if host else None
        if lk:
            issues.append(f"lookalike of {lk}")
        shown = URL_RE.search(label or "")
        if shown:
            shown_host = (urlparse(shown.group(0)).hostname or "").lower()
            if shown_host and registrable(shown_host) != registrable(host):
                issues.append(f"link text shows {shown_host} but points to {host}")
        if u.scheme == "http" and re.search(r"login|signin|verify|account|password|auth", href, re.I):
            issues.append("credential page over plain HTTP")
        url_info.append({"url": href, "text": label, "domain": host, "issues": issues})
        for issue in issues:
            weight = 25 if ("link text" in issue or "lookalike" in issue) else 12
            flag(weight, "links", "Suspicious link", f"{href} - {issue}")

    for a in attachments:
        name = a["filename"].lower()
        ext = name.rsplit(".", 1)[-1] if "." in name else ""
        parts = name.split(".")
        if len(parts) >= 3 and parts[-2] in ("pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"):
            flag(30, "attachments", "Double file extension", f"{a['filename']} hides its real type (.{ext}).")
        if ext in RISKY_EXT:
            what = "macro-enabled Office document" if ext.endswith("m") and ext in ("docm", "xlsm", "pptm", "dotm") else f".{ext} file"
            flag(RISKY_EXT[ext], "attachments", "Dangerous attachment type", f"{a['filename']} is a {what}.")

    # ------------------------------------------------------------ intel check
    iocs: Dict[str, Dict[str, Any]] = {}
    observables: Dict[str, str] = {}
    if from_domain:
        observables[from_domain] = "domain"
    for u in url_info:
        if u["domain"]:
            observables[u["domain"]] = "ip" if re.fullmatch(r"[\d.]+", u["domain"]) else "domain"
    for hop in hops:
        if hop.get("ip"):
            observables[hop["ip"]] = "ip"
    for a in attachments:
        observables[a["sha256"]] = "hash"
    if enricher is not None:
        for value, kind in list(observables.items())[:25]:
            info = enricher.lookup(value, kind)
            iocs[value] = info
            if info.get("verdict") == "malicious":
                flag(35, "intel", "Known malicious indicator", f"{value}: {info.get('summary', '')}")
            elif info.get("verdict") == "suspicious":
                flag(15, "intel", "Suspicious indicator", f"{value}: {info.get('summary', '')}")
    else:
        iocs = {v: {"value": v, "type": t, "verdict": "not checked"} for v, t in observables.items()}

    score = min(100, sum(f["weight"] for f in findings))
    if score >= 70:
        verdict = "phishing"
    elif score >= 35:
        verdict = "suspicious"
    else:
        verdict = "likely_benign"
    findings.sort(key=lambda f: -f["weight"])

    actions = []
    if verdict == "phishing":
        actions = ["Block sender domain and all malicious URLs at the mail gateway / proxy",
                   "Search all mailboxes for the same subject / sender and purge copies",
                   "Identify recipients who clicked or opened attachments; reset their credentials",
                   "Submit attachment hashes to the sandbox and add IOCs to the blocklist"]
    elif verdict == "suspicious":
        actions = ["Detonate links and attachments in a sandbox before deciding",
                   "Contact the supposed sender through a known channel to verify",
                   "Keep the message quarantined until verified"]
    else:
        actions = ["Release to the user and thank them for reporting"]

    return {
        "verdict": verdict, "score": score,
        "headers": {"from": from_addr, "from_name": from_name, "from_domain": from_domain,
                    "reply_to": reply_to, "return_path": return_path, "subject": subject,
                    "date": sent, "message_id": str(msg.get("Message-ID", "")),
                    "x_mailer": str(msg.get("X-Mailer", "")) or None},
        "authentication": auth, "received_chain": hops, "urls": url_info,
        "attachments": attachments, "findings": findings, "iocs": iocs,
        "recommended_actions": actions,
        "body_preview": " ".join(text.split())[:600],
    }
