"""Benign background activity.

A detection that fires on clean traffic is worthless, so the simulator
generates realistic "normal day at the office" noise around the attacks:
shop visitors, admin SSH sessions, cron jobs, Windows logons, DNS lookups,
internet background scanning that stays *below* alert thresholds, and so on.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from typing import List

from . import formats as f
from .env import (BENIGN_DOMAINS, BROWSER_AGENTS, DOMAIN, LINUX_ADMINS, LINUX_HOSTS, WINDOWS_HOSTS,
                  WINDOWS_USERS, benign_ip, bot_ip, ports)

SHOP_PAGES = ["/", "/index.php", "/products.php?id={n}", "/category.php?c={c}", "/cart.php",
              "/search.php?q={q}", "/about.html", "/contact.php", "/static/css/app.css",
              "/static/js/app.js", "/static/img/logo.png", "/product-images/{n}.jpg"]
SEARCH_TERMS = ["pallet", "shipping+box", "tape", "forklift", "label+printer", "stretch+film"]
CATEGORIES = ["packaging", "warehouse", "office", "safety"]
BOT_USERS = ["root", "admin", "test", "ubuntu", "user", "oracle", "postgres", "guest", "pi", "ftpuser"]


def _times(rng: random.Random, start: datetime, minutes: int, per_hour: float) -> List[datetime]:
    """Poisson-ish arrival times for an activity with the given hourly rate."""
    out = []
    count = max(0, int(rng.gauss(per_hour * minutes / 60.0, (per_hour * minutes / 60.0) ** 0.5 + 0.01)))
    for _ in range(count):
        out.append(start + timedelta(seconds=rng.uniform(0, minutes * 60)))
    return sorted(out)


def web_traffic(rng: random.Random, start: datetime, minutes: int, level: float) -> List[f.RawLine]:
    out = []
    for ts in _times(rng, start, minutes, 240 * level):
        ip = benign_ip(rng)
        agent = rng.choice(BROWSER_AGENTS)
        # a visit is a handful of page + asset requests
        for i in range(rng.randint(1, 5)):
            page = rng.choice(SHOP_PAGES).format(n=rng.randint(1, 240), c=rng.choice(CATEGORIES),
                                                 q=rng.choice(SEARCH_TERMS))
            status, size = 200, rng.randint(800, 48000)
            if rng.random() < 0.03:
                page, status, size = rng.choice(["/favicon.ico", "/apple-touch-icon.png", "/old-promo.html"]), 404, 162
            t = ts + timedelta(seconds=i * rng.uniform(0.3, 6))
            out.append(f.web_access(t, ip, "GET", page, status, size, agent, referrer="https://acme-logistics.example/"))
        if rng.random() < 0.08:
            t = ts + timedelta(seconds=rng.uniform(5, 30))
            out.append(f.web_access(t, ip, "POST", "/login.php", 302, 0, agent))
    return out


def linux_activity(rng: random.Random, start: datetime, minutes: int, level: float) -> List[f.RawLine]:
    out: List[f.RawLine] = []
    hosts = list(LINUX_HOSTS)

    # admins logging in from the bastion with SSH keys
    for ts in _times(rng, start, minutes, 4 * level):
        host = rng.choice(["web01", "db01"])
        user = rng.choice(LINUX_ADMINS)
        pid = rng.randint(2000, 30000)
        out.append(f.syslog(ts, host, "sshd", f"Accepted publickey for {user} from 10.0.1.5 port {ports(rng)} ssh2: ED25519 SHA256:k3yF1ng3rpr1nt", pid))
        out.append(f.syslog(ts + timedelta(seconds=0.1), host, "sshd",
                            f"pam_unix(sshd:session): session opened for user {user}(uid=1001) by (uid=0)", pid))
        t = ts + timedelta(seconds=rng.uniform(10, 120))
        cmd = rng.choice(["/usr/bin/systemctl restart nginx", "/usr/bin/apt-get update",
                          "/usr/bin/journalctl -u nginx --since today", "/usr/bin/systemctl status mysql",
                          "/usr/bin/tail -n 100 /var/log/nginx/error.log"])
        out.append(f.syslog(t, host, "sudo", f"  {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}"))
        out.append(f.execve(t + timedelta(seconds=0.05), host, cmd.split(" ")))
        for c in rng.sample([["ls", "-la"], ["df", "-h"], ["free", "-m"], ["uptime"], ["git", "pull"],
                             ["cat", "/var/log/nginx/access.log"], ["top", "-bn1"]], 2):
            t += timedelta(seconds=rng.uniform(3, 40))
            out.append(f.execve(t, host, c))

    # internet SSH background noise - a few attempts per bot, below the brute-force threshold
    for ts in _times(rng, start, minutes, 10 * level):
        ip = bot_ip(rng)
        for i in range(rng.randint(1, 3)):
            user = rng.choice(BOT_USERS)
            t = ts + timedelta(seconds=i * rng.uniform(1, 4))
            pid = rng.randint(2000, 30000)
            if user not in ("root",):
                out.append(f.syslog(t, "web01", "sshd", f"Invalid user {user} from {ip} port {ports(rng)}", pid))
                out.append(f.syslog(t, "web01", "sshd", f"Failed password for invalid user {user} from {ip} port {ports(rng)} ssh2", pid))
            else:
                out.append(f.syslog(t, "web01", "sshd", f"Failed password for root from {ip} port {ports(rng)} ssh2", pid))

    # cron jobs every few minutes on every host
    t = start
    while t < start + timedelta(minutes=minutes):
        host = rng.choice(hosts)
        job = rng.choice(["/usr/local/bin/backup.sh", "cd / && run-parts --report /etc/cron.hourly",
                          "/usr/bin/php /var/www/shop/cron/send-newsletter.php",
                          "[ -x /usr/lib/php/sessionclean ] && /usr/lib/php/sessionclean"])
        user = "backup" if "backup" in job else ("www-data" if "php" in job else "root")
        out.append(f.syslog(t, host, "CRON", f"({user}) CMD ({job})", rng.randint(2000, 30000)))
        t += timedelta(minutes=rng.uniform(2, 8))

    # internet port probes hitting the firewall (few ports each -> no port scan alert)
    for ts in _times(rng, start, minutes, 30 * level):
        ip = bot_ip(rng)
        for dpt in rng.sample([23, 445, 3389, 5900, 8080, 6379], rng.randint(1, 2)):
            out.append(f.syslog(ts, "web01", "kernel",
                                f"[{rng.randint(10000, 99999)}.{rng.randint(100, 999)}] [UFW BLOCK] IN=eth0 OUT= "
                                f"MAC=00:16:3e:aa:bb:cc SRC={ip} DST=10.0.1.10 LEN=44 TOS=0x00 TTL={rng.randint(40, 250)} "
                                f"ID={rng.randint(1, 65000)} PROTO=TCP SPT={ports(rng)} DPT={dpt} WINDOW=1024 SYN URGP=0"))
    return out


def windows_activity(rng: random.Random, start: datetime, minutes: int, level: float) -> List[f.RawLine]:
    out: List[f.RawLine] = []
    workstations = list(WINDOWS_USERS)
    for ts in _times(rng, start, minutes, 40 * level):
        ws = rng.choice(workstations)
        user = WINDOWS_USERS[ws]
        ip = WINDOWS_HOSTS[ws].ip
        target = rng.choice(["DC01", "FS01"])
        out.append(f.windows(ts, target, 4624, {
            "TargetUserName": user, "TargetDomainName": DOMAIN, "LogonType": "3",
            "IpAddress": ip, "IpPort": str(ports(rng)), "WorkstationName": ws,
            "AuthenticationPackageName": "Kerberos"}))
        out.append(f.windows(ts + timedelta(seconds=rng.uniform(30, 600)), target, 4634, {
            "TargetUserName": user, "TargetDomainName": DOMAIN, "LogonType": "3"}))

    # occasional typo
    for ts in _times(rng, start, minutes, 2 * level):
        ws = rng.choice(workstations)
        out.append(f.windows(ts, "DC01", 4625, {
            "TargetUserName": WINDOWS_USERS[ws], "TargetDomainName": DOMAIN, "LogonType": "3",
            "IpAddress": WINDOWS_HOSTS[ws].ip, "Status": "0xC000006D", "SubStatus": "0xC000006A"}))

    # everyday processes on workstations (Sysmon 1)
    apps = [
        (r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Windows\explorer.exe", '"chrome.exe" --profile-directory=Default'),
        (r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE", r"C:\Windows\explorer.exe", '"OUTLOOK.EXE"'),
        (r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE", r"C:\Windows\explorer.exe", '"EXCEL.EXE" "\\\\FS01\\finance\\Q4-budget.xlsx"'),
        (r"C:\Windows\System32\notepad.exe", r"C:\Windows\explorer.exe", 'notepad.exe C:\\Users\\Public\\notes.txt'),
        (r"C:\Users\{u}\AppData\Local\Microsoft\Teams\current\Teams.exe", r"C:\Windows\explorer.exe", "Teams.exe --system-initiated"),
    ]
    for ts in _times(rng, start, minutes, 60 * level):
        ws = rng.choice(workstations)
        user = WINDOWS_USERS[ws]
        image, parent, cmd = rng.choice(apps)
        out.append(f.windows(ts, ws, 1, {
            "Image": image.format(u=user), "ParentImage": parent, "CommandLine": cmd,
            "User": f"{DOMAIN}\\{user}", "ProcessId": str(rng.randint(1000, 20000)),
            "IntegrityLevel": "Medium"}, channel=f.SYSMON))

    for ts in _times(rng, start, minutes, 120 * level):
        ws = rng.choice(workstations)
        out.append(f.windows(ts, ws, 22, {
            "QueryName": rng.choice(BENIGN_DOMAINS), "QueryStatus": "0",
            "Image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "User": f"{DOMAIN}\\{WINDOWS_USERS[ws]}"}, channel=f.SYSMON))
    return out


def network_activity(rng: random.Random, start: datetime, minutes: int, level: float) -> List[f.RawLine]:
    out: List[f.RawLine] = []
    for ts in _times(rng, start, minutes, 80 * level):
        src = rng.choice(["10.0.2.21", "10.0.2.22", "10.0.2.23", "10.0.1.10"])
        dst = f"192.0.2.{rng.randint(2, 250)}"
        out.append(f.suricata(ts, "flow", src, ports(rng), dst, 443, app_proto="tls",
                              flow={"bytes_toserver": rng.randint(800, 60000),
                                    "bytes_toclient": rng.randint(2000, 3_000_000), "age": rng.randint(1, 120)}))
    # low severity policy alerts
    for ts in _times(rng, start, minutes, 3 * level):
        out.append(f.suricata(ts, "alert", rng.choice(["10.0.2.21", "10.0.2.22"]), ports(rng),
                              f"192.0.2.{rng.randint(2, 250)}", 80,
                              alert={"signature": "ET POLICY Outdated Flash Version M1", "signature_id": 2014726,
                                     "severity": 3, "category": "Potential Corporate Privacy Violation",
                                     "action": "allowed"}))
    return out


def generate_noise(rng: random.Random, start: datetime, minutes: int, level: float = 1.0) -> List[f.RawLine]:
    out: List[f.RawLine] = []
    for producer in (web_traffic, linux_activity, windows_activity, network_activity):
        out.extend(producer(rng, start, minutes, level))
    return out
