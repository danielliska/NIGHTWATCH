# Průvodce projektem Nightwatch (pro tebe, česky)

Tenhle dokument je tvoje "tahák" na pohovor. Projdi si ho, ke každé části si spusť kód a ideálně
něco sám změň - pak o tom budeš mluvit přirozeně.

---

## 1. Co to je jednou větou

> *"Postavil jsem si od nuly zjednodušený SIEM a SOAR - sbírá logy z Linuxu, webu, Windows a IDS,
> převádí je do jednotného formátu, vyhodnocuje je mými Sigma pravidly včetně korelací, seskupuje
> alerty do incidentů, obohacuje je o threat intel a automaticky reaguje playbooky. K tomu mám
> simulátor, který generuje realistické útoky, takže to celé jde předvést."*

## 2. Jak to spustit (tohle musíš umět z hlavy)

```bash
cd ~/CLAUDE/server/nightwatch
source .venv/bin/activate
nightwatch simulate --reset     # vygeneruje 4 hodiny provozu + 4 útoky
nightwatch serve                # otevři http://127.0.0.1:8000
pytest                          # 99 testů
```

Na pohovoru: otevři **Attack Simulator → Live replay** a nech ho běžet - na Overview uvidíš, jak
alerty přibývají živě. Pak otevři jeden **Case** a projdi s nimi timeline útoku.

## 3. Pojmy, které musíš umět vysvětlit

| Pojem | Vysvětlení vlastními slovy |
|---|---|
| **SIEM** | Systém, který sbírá logy z mnoha zdrojů, ukládá je a hledá v nich útoky podle pravidel (Splunk, Sentinel, QRadar, Elastic). |
| **SOAR** | Automatizace reakce - když přijde alert, playbook sám udělá kroky (obohacení, blokace IP, izolace stanice, notifikace). |
| **Normalizace** | Každý zdroj loguje jinak (`Failed password from X` vs. `IpAddress: X`). Převedu vše na stejná pole (`source.ip`), aby jedno pravidlo fungovalo všude. Používám styl Elastic Common Schema. |
| **Sigma** | Standardní formát detekčních pravidel nezávislý na SIEMu - jako "YARA pro logy". Já jsem si napsal vlastní kompilátor, který Sigma YAML převede na funkce v Pythonu. |
| **Korelace** | Jedna událost je šum, kombinace je útok. "10 neúspěšných loginů z jedné IP za 5 minut" = brute force. "Brute force a pak úspěšný login ze stejné IP" = kompromitace. |
| **Alert fatigue** | Analytik zahlcený tisíci alerty přehlédne ten důležitý. Proto agreguji opakované detekce (sqlmap = 1 alert ×184) a seskupuji alerty do incidentů (170 detekcí → 4 případy = 97 % redukce). |
| **IOC** | Indicator of Compromise - IP, doména, hash, URL spojené s útokem. |
| **Enrichment** | Doplnění kontextu k alertu: je IP známá jako škodlivá? Jak důležitý je napadený server? |
| **MITRE ATT&CK** | Katalog technik útočníků (T1110 Brute Force, T1059 Command Line...). Každé moje pravidlo je na něj namapované, heatmapa ukazuje, co umím detekovat a kde mám mezery. |
| **Kill chain** | Fáze útoku: průzkum → průnik → spuštění → persistence → eskalace → pohyb v síti → exfiltrace / dopad. |
| **False positive** | Alert, který vypadá jako útok, ale není (admin dělá `sudo bash`). Moje testy ověřují, že běžný provoz nevyvolá žádný alert. |
| **SLA / MTTD / MTTR** | Jak rychle musí SOC reagovat (critical = 1 h), čas do detekce, čas do vyřešení. |

## 4. Projdi si kód v tomhle pořadí

1. **`nightwatch/schema.py`** - jak vypadá normalizovaná událost.
2. **`nightwatch/parsers/syslog.py`** - regexy pro sshd, sudo, useradd. Zkus:
   ```bash
   python -c "from nightwatch.parsers import parse_line; print(parse_line('Dec  6 10:15:01 web01 sshd[1]: Failed password for root from 203.0.113.7 port 5000 ssh2'))"
   ```
3. **`rules/linux/ssh.yml`** a **`rules/correlation/correlations.yml`** - jak vypadá pravidlo a korelace.
4. **`nightwatch/detection/sigma.py`** - kompilátor. Klíčové funkce: `compile_value_matcher`
   (jak funguje `|contains`), `_ConditionParser` (jak se zpracuje `selection and not filter`).
5. **`nightwatch/detection/correlation.py`** - posuvné okno (`deque`), proč se po spuštění vymaže.
6. **`nightwatch/cases.py`** - jak se alerty spojují do incidentu (sdílené IP / host / uživatel).
7. **`playbooks/identity.yml`** + **`nightwatch/soar/__init__.py`** - playbook a guardraily.
8. **`nightwatch/generator/scenarios.py`** - příběhy útoků. Přečti si `night_owl` jako příběh.

## 5. Úkoly pro tebe (udělej je sám - pak je projekt opravdu tvůj)

1. **Napiš vlastní detekci** - např. "spuštění `nmap` na serveru" (`process.name: nmap`,
   technika T1046). Nejdřív ji vyzkoušej v UI v **Detections → Detection lab**, pak ji ulož do
   `rules/linux/` a spusť `pytest`.
2. **Přidej scénář** - zkopíruj `open_door` a udělej útok, který tvoje nové pravidlo spustí.
   Přidej ho do `SCENARIOS` s `expected_rules` - test ho automaticky ověří.
3. **Napiš playbook** - při `cryptominer` alertu poslat notifikaci do kanálu `#linux-team`.
4. **Napiš incident report** - vezmi automaticky vygenerovaný report (`nightwatch report 1`)
   a dopiš vlastními slovy shrnutí a doporučení. To je přesně dokument, který píše L1/L2 analytik.
5. **Zkus vlastní logy** - na libovolném Linuxu: `nightwatch ingest /var/log/auth.log`.

## 6. Otázky, které můžou přijít, a jak odpovědět

**"Proč SQLite a ne Elastic?"**
Projekt má jít spustit na notebooku bez infrastruktury. Pro stovky tisíc událostí SQLite stačí,
indexované sloupce + JSON. V produkci bych použil ClickHouse nebo OpenSearch - architektura
(parsery → engine → storage) by zůstala.

**"Jak řešíš false positives?"**
(1) Pravidla mají filtry (`not filter_legit`), (2) building-block pravidla samostatně
nealertují, alertuje až korelace, (3) testy pouštějí hodiny běžného provozu s pěti různými
seedy a vyžadují nula alertů, (4) analytik může pravidlo vypnout a Detection lab ukáže, jak
hlučné pravidlo bude, ještě před nasazením.

**"Co když playbook zablokuje něco důležitého?"**
Guardraily: interní a allow-listované adresy se nikdy neblokují, izolace kritického serveru
(DC, databáze) a vypnutí privilegovaného účtu čekají na schválení analytikem, každá akce jde
vrátit (revert) a je zalogovaná v case.

**"Jaké bezpečnostní problémy může mít samotný SIEM?"**
Logy kontroluje útočník - např. uživatelské jméno `<script>` v SSH logu. Proto report escapuje
data a UI nevykresluje HTML (jinak stored XSS v SIEMu). Hunting dotazy jdou přes parametrizované
SQL (testy obsahují SQL injection payloady). API klíče jen z proměnných prostředí.

**"Jak bys vyšetřoval case Night Owl?"**
Port scan z 203.0.113.45 → brute force na SSH (64 pokusů, 10 různých jmen = spraying) →
úspěšný login jako `deploy` (slabé heslo) → průzkum (`whoami`, `id`, `sudo -l`) →
`sudo bash` → čtení `/etc/shadow` → stažení `kworkerd` z C2 do `/tmp` → persistence (uživatel
`sysupdate` v sudo, SSH klíč, cron) → těžba kryptoměny → reverse shell na 198.51.100.23:4444 →
smazání historie. **Doporučení:** izolovat web01, reset hesel, odstranit persistence, zakázat
přihlášení heslem přes SSH, MFA, fail2ban, egress filtering.

**"Běží to i na skutečných datech, nebo jen na simulaci?"**
Na skutečných - viz sekce 8. Nightwatch běží na mém domácím serveru a zpracovává živé logy;
playbook `block_ip` tam dělá skutečný ban přes CrowdSec.

**"Co bys přidal dál?"**
Import pravidel ze SigmaHQ, UEBA (baseline chování uživatelů), autentizaci a role do UI,
integraci s MISP/OpenCTI, sloupcové úložiště (ClickHouse) místo SQLite.

## 7. Jak to dát do CV

> **Nightwatch - open-source SIEM + SOAR (Python, FastAPI, React, Sigma, MITRE ATT&CK)**
> Vlastní detekční engine kompatibilní se Sigma (57 pravidel, korelace event/value count a temporal),
> parsery pro Linux, Windows/Sysmon, web a Suricata, automatické seskupování alertů do incidentů
> (97% redukce šumu), obohacení o threat intel, SOAR playbooky s guardraily, phishing analyzátor
> a simulátor 4 vícefázových útoků. 122 automatických testů. Nasazeno na domácím serveru na živé
> logy (auth, UFW, auditd, Suricata) s vlastním log shipperem a responderem, který vynucuje
> blokace přes CrowdSec. github.com/<tvuj-ucet>/nightwatch

## 8. Živé nasazení na homeserveru (fáze 2/3)

Od 10. 12. 2026 Nightwatch neběží jen na simulovaných datech: na domácím serveru
sbírá skutečné logy a reaguje na ně.

```
 /var/log/auth.log ─┐
 /var/log/ufw.log  ─┤   nightwatch-shipper      POST /api/ingest     ┌────────────────────┐
 audit.log (EXECVE)─┼─▶ (systemd, DynamicUser, ─────────────────────▶│ Nightwatch (Docker) │
 suricata/eve.json ─┘    jen skupina adm)        Bearer token        │ 127.0.0.1:8000     │
                                                                     └─────────┬──────────┘
 CrowdSec bouncer ◀── cscli decisions add ◀── nightwatch-responder ◀───────────┘
 (INPUT + DOCKER-USER)                         (root, vlastní guardraily)   GET /api/containment
```

**Proč takhle (připrav si to na pohovor):**

| Rozhodnutí | Důvod |
|---|---|
| Nightwatch běží na serveru, ne na Macu | Server běží pořád a logy nemusí cestovat po síti. Mac se uspává a mění IP (DHCP). |
| Port jen na `127.0.0.1` | UI nemá přihlašování. Porty publikované Dockerem **obcházejí UFW**, takže `0.0.0.0` by UI vystavilo do LAN. Přístup jde přes Caddy, které poslouchá jen na Tailscale adrese. |
| Retence: síťové záznamy 24 h, ostatní 30 dní, strop 40 GB | Suricata dělá miliony záznamů denně a databáze by zaplnila SSD. Důkazy k alertům se nemažou. |
| Live režim (`NIGHTWATCH_LIVE=1`) | Na serveru se skutečnými daty je vypnutý simulátor i tlačítko „smazat všechna data“. |
| Kontrola `Origin` a `Host` | UI nemá heslo, takže by ho jinak mohla ovládat cizí stránka otevřená v tvém prohlížeči (CSRF, DNS rebinding). |
| Shipper je vlastní agent (místo Filebeat/Vector) | Jen standardní knihovna Pythonu, ~150 řádků, testovaný. Sleduje inode (rotace logů), offset ukládá až po potvrzení od API (at-least-once), noční restart neztratí data. Šum (Suricata `stats`) filtruje už na straně serveru. |
| Token v `/etc/nightwatch`, ne v gitu | `ingest.token` (root:adm 0640) a `nightwatch.env` (0600) vygeneruje `install.sh` přes `openssl rand`. |
| SOAR rozhoduje, responder vykonává | SIEM nikdy nedostane root. Responder na hostu znovu kontroluje guardraily: žádné interní adresy (LAN, Tailscale 100.64/10, Docker), allowlist a maximálně 50 aktivních blokací. Výsledek hlásí zpět do case (`enforced` / `refused` / `failed` / `removed`). |
| CrowdSec místo `ufw deny` | Bouncer blokuje i v řetězci DOCKER-USER (Minecraft port jde přes Docker, kam UFW nedosáhne) a ban sám vyprší. |
| auditd `execve` jen pro `auid>=1000` | Loguje příkazy z přihlášených relací (i přes sudo), ne démony a kontejnery - rozumný poměr signál/šum. |

**Ovládání:**

```bash
# UI: adresa z deploy/homeserver/local/ui-host (zapnutý Tailscale), odkaz je i na dashboardu
ssh homeserver 'systemctl status nightwatch-shipper nightwatch-responder'
ssh homeserver 'journalctl -u nightwatch-responder -f'
# nasazení nové verze kódu z Macu:
rsync -a --exclude /.venv --exclude /.git --exclude node_modules --exclude /data ./ homeserver:nightwatch/
ssh -t homeserver 'sudo bash ~/nightwatch/deploy/homeserver/install.sh'
```

**Ověřeno end-to-end (10. 12. 2026):**
11× `ssh ghost@homeserver` z Macu → 11 událostí `ssh_invalid_user` → korelace
**SSH Brute Force (high)** → case #1 → playbook `pb_bruteforce_containment` → krok `block_ip`
**odmítnut guardrailem** (LAN adresa Macu je interní). To je správně, jinak by sis zablokoval vlastní Mac.
Blokace veřejné adresy (testovací 198.51.100.77): responder → `cscli decisions add` → `enforced`,
po *Revert* v UI → `cscli decisions delete` → `removed`.

**Úkoly pro tebe:**
1. V UI otevři case #1 a přečti si timeline i poznámky playbooku. Všimni si, že poznámka
   playbooku píše „block requested“, i když ho guardrail odmítl. Uprav `playbooks/identity.yml`,
   aby to bylo poctivé (podmínka `condition` na `entities.source.ip` + `on_false: skip_next`).
2. Napiš detekci na auditd: `process.name: nmap` nebo `curl ... | sh` (data už tečou).
3. Podívej se na Suricata alerty (`log.source:suricata AND event.action:ids_alert`) a rozhodni,
   které jsou šum. Tohle je každodenní práce L1 analytika (tuning).

Fáze 3/3: purple team - útoky z jiného stroje (Kali / VPS), měření, co Nightwatch zachytí.
