"""The simulated environment: a small fictional company, "Acme Logistics".

Addresses from the IETF documentation ranges (RFC 5737) stand in for the
public internet so the demo never points at real third-party hosts:

* ``192.0.2.0/24``    - benign internet visitors
* ``198.51.100.0/24`` - attacker infrastructure
* ``203.0.113.0/24``  - attacker infrastructure
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List


@dataclass
class Host:
    name: str
    ip: str
    os: str
    role: str


LINUX_HOSTS = {
    "web01": Host("web01", "10.0.1.10", "linux", "Public web shop (nginx + PHP)"),
    "db01": Host("db01", "10.0.1.20", "linux", "MySQL database"),
    "bastion": Host("bastion", "10.0.1.5", "linux", "SSH jump host"),
}
WINDOWS_HOSTS = {
    "DC01": Host("DC01", "10.0.2.5", "windows", "Domain controller"),
    "FS01": Host("FS01", "10.0.2.10", "windows", "File server"),
    "WS-ANNA": Host("WS-ANNA", "10.0.2.21", "windows", "Workstation - Finance"),
    "WS-PETR": Host("WS-PETR", "10.0.2.22", "windows", "Workstation - Sales"),
    "WS-JANA": Host("WS-JANA", "10.0.2.23", "windows", "Workstation - HR"),
}
ALL_HOSTS: Dict[str, Host] = {**LINUX_HOSTS, **WINDOWS_HOSTS}

LINUX_ADMINS = ["deploy", "jnovak", "backup"]
WINDOWS_USERS = {
    "WS-ANNA": "anna.svobodova",
    "WS-PETR": "petr.dvorak",
    "WS-JANA": "jana.kralova",
}
DOMAIN = "ACME"

BROWSER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
    "Mozilla/5.0 (Linux; Android 15; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36",
]

BENIGN_DOMAINS = [
    "www.google.com", "outlook.office365.com", "teams.microsoft.com", "login.microsoftonline.com",
    "update.microsoft.com", "www.seznam.cz", "cdn.jsdelivr.net", "slack.com", "github.com",
    "fonts.googleapis.com", "acme-logistics.example",
]


def benign_ip(rng: random.Random) -> str:
    return f"192.0.2.{rng.randint(2, 250)}"


def bot_ip(rng: random.Random) -> str:
    # internet background scanners - spread over both "attacker" ranges
    return f"{rng.choice(['198.51.100', '203.0.113'])}.{rng.randint(150, 250)}"


@dataclass
class Clock:
    """Moves forward through a scenario timeline with human-like jitter."""
    now: datetime
    rng: random.Random = field(default_factory=random.Random)

    def tick(self, min_s: float = 0.2, max_s: float = 2.0) -> datetime:
        self.now += timedelta(seconds=self.rng.uniform(min_s, max_s))
        return self.now

    def wait(self, seconds: float) -> datetime:
        self.now += timedelta(seconds=seconds)
        return self.now


def ports(rng: random.Random) -> int:
    return rng.randint(32768, 60999)


TOP_PORTS: List[int] = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
                        1433, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017]
