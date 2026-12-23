# Nightwatch

**An open-source SIEM + SOAR platform built from scratch** - log normalization, a Sigma rule
compiler, stateful correlation, automatic case grouping, threat-intel enrichment, automated
response playbooks with guardrails, a phishing analyzer and an attack simulator that generates
complete, realistic intrusions to test it all against.

> Built as a portfolio project to demonstrate how a Security Operations Center works end to end:
> how logs become alerts, how alerts become incidents, and how an analyst investigates and responds.

![Overview](docs/screenshots/overview.jpg)

---

## What it does

| Area | Highlights |
|---|---|
| **Ingestion & normalization** | Parsers for Linux syslog / auth.log (sshd, sudo, useradd, cron, UFW), Apache/Nginx access logs, Windows Security / System / Sysmon / PowerShell events, Suricata EVE JSON and auditd. Format auto-detection. Everything is normalized to an ECS-style schema so one rule works across sources. |
| **Detection engine** | Own **Sigma compiler** (field maps, keyword lists, wildcards, `contains / startswith / endswith / all / re / cidr / gt / lt / base64offset / windash / exists` modifiers, `1 of / all of / not / ()` conditions, logsource and field-name mapping). **57 rules**, each mapped to MITRE ATT&CK. |
| **Correlation** | Streaming Sigma v2 correlations: `event_count`, `value_count`, `temporal`, `temporal_ordered` - with chaining (e.g. *SSH brute force* **followed by** *successful login from the same IP*). Building-block rules feed correlations without alerting on their own. |
| **Alert management** | Deduplication and aggregation windows against alert fatigue (sqlmap's hundreds of requests become one alert ×184). |
| **Enrichment & risk scoring** | IOC extraction (IPs, domains, URLs, hashes), local threat-intel feed plus optional **AbuseIPDB** / **VirusTotal** lookups, asset inventory context. Risk = rule severity + intel verdict + asset criticality. |
| **Case management** | Alerts sharing entities (attacker IPs, hosts resolved from internal IPs, accounts) are grouped into one case per intrusion - the whole kill chain in one place. Status workflow, assignee, SLA, notes, evidence, timeline. **~97% noise reduction** on the demo data (170 detections → 4 cases). |
| **SOAR** | YAML playbooks with conditions, templating and actions (`block_ip`, `isolate_host`, `disable_account`, `notify`, `assign`, `set_severity`, `add_note`). **Guardrails**: internal / allow-listed addresses are never blocked; critical assets and privileged accounts require analyst approval; everything is reversible. Slack/Teams-compatible webhook. |
| **Threat hunting** | Lucene/KQL-like query language compiled to parameterised SQL: `event.action:ssh_login event.outcome:success NOT source.ip:10.0.0.0/8` |
| **Detection lab** | Paste a draft Sigma rule and run it against all stored events to see how noisy it would be - before deploying it. |
| **ATT&CK coverage** | Heatmap of which techniques the rule set can see, and where alerts fired. |
| **Phishing analyzer** | Upload a `.eml`: Received chain, SPF/DKIM/DMARC, Return-Path / Reply-To mismatches, lookalike & punycode domains, link-text vs. real target, attachment hashes & dangerous types, social-engineering language (EN + CZ), threat intel. Transparent weighted verdict; one click turns it into a case. |
| **Incident reports** | Each case exports to a Markdown report: executive summary, timeline, ATT&CK mapping, affected assets, IOCs, actions taken and per-technique recommendations. |
| **Attack simulator** | A fictional company (web shop, DC, file server, workstations) generating realistic background noise plus four multi-stage intrusions - as **raw log text**, so the simulation exercises the real parsers. Batch mode or **live replay** with alerts streaming to the dashboard over WebSocket. |

## The four simulated intrusions

| Scenario | Story | Techniques |
|---|---|---|
| **Night Owl** | Port scan → SSH brute force & password spraying → weak password guessed → discovery → `sudo bash` → `/etc/shadow` → tool download to `/tmp` → backdoor user + sudo group + SSH key + cron → crypto-miner → reverse shell to C2 → history wiped | 16 |
| **Glass Door** | gobuster content discovery → `.env` / `.git` probing → sqlmap SQL injection → path traversal, XSS, command injection → admin panel brute force → web shell upload → database dump → 84 MB exfiltration | 8 |
| **Black Ledger** | Phishing macro → encoded PowerShell stager → certutil download → Cobalt Strike-like beacon + DNS tunneling → scheduled task → discovery → LSASS dump → lateral movement to the file server → rogue Domain Admin → shadow copies deleted → ransom notes → Security log cleared | 18 |
| **Open Door** | RDP exposed to the internet brute forced → account lockout → service account compromised → added to local Administrators | 5 |

The test suite asserts that **every scenario triggers exactly its expected detections** and that
**hours of background noise trigger none** (five different random seeds).

## Screenshots

| Case investigation | ATT&CK coverage |
|---|---|
| ![Case](docs/screenshots/case.jpg) | ![ATT&CK](docs/screenshots/attack.jpg) |
| **Automated response** | **Threat hunting** |
| ![SOAR](docs/screenshots/response.jpg) | ![Hunting](docs/screenshots/hunt.jpg) |

## Quick start

Requirements: Python 3.9+ (Node 18+ only if you want to rebuild the UI).

```bash
git clone <your-fork-url> nightwatch && cd nightwatch
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# build the web UI once (output goes into the Python package)
cd web && npm install && npm run build && cd ..

nightwatch simulate --reset        # 4 hours of activity with all four intrusions
nightwatch serve                   # http://127.0.0.1:8000  (API docs at /docs)
```

### CLI

```bash
nightwatch simulate --scenario night_owl --minutes 120 --reset
nightwatch ingest /var/log/auth.log /var/log/nginx/access.log   # your own logs
nightwatch hunt 'process.command_line:*/dev/tcp/* OR url.query:*union*select*'
nightwatch rules                                                # rules + ATT&CK coverage
nightwatch phish samples/phishing/02_m365_credential_harvest.eml
nightwatch report 1 -o case-1.md
nightwatch generate -o samples/logs                             # raw simulated logs to files
pytest                                                          # 89 tests
```

### Optional integrations (environment variables)

| Variable | Effect |
|---|---|
| `ABUSEIPDB_API_KEY` | IP reputation lookups via AbuseIPDB |
| `VT_API_KEY` | IP / domain / hash lookups via VirusTotal |
| `NIGHTWATCH_WEBHOOK_URL` | Playbook notifications to Slack / Teams / Discord |
| `NIGHTWATCH_DB` | SQLite path (default `data/nightwatch.db`) |

### Running it on a real host (environment variables)

| Variable | Effect |
|---|---|
| `NIGHTWATCH_LIVE=1` | Live mode: simulator, live replay and "delete all data" answer 403; refuses to start without an ingest token |
| `NIGHTWATCH_INGEST_TOKEN` | Bearer token the host agents must send to the machine endpoints |
| `NIGHTWATCH_ALLOWED_HOSTS` | Comma-separated `Host` names that are answered (stops DNS rebinding) |
| `NIGHTWATCH_RETENTION_NETWORK_HOURS` | How long flow / DNS / TLS records are kept |
| `NIGHTWATCH_RETENTION_DAYS` | How long all other events are kept (evidence of alerts is never purged) |
| `NIGHTWATCH_MAX_DB_GB` | Size cap: the oldest events go first when it is exceeded |

`nightwatch compact` rebuilds a database that grew before retention was switched on (stop the server first).

Without keys everything works offline using the bundled demo intel feed.

## Architecture

```mermaid
flowchart LR
    subgraph Sources
        A[auth.log / syslog] & B[access.log] & C[Windows / Sysmon JSON] & D[Suricata EVE] & E[auditd]
    end
    Sources --> P[Parsers + auto-detect] --> N[Normalized events<br/>ECS-style schema]
    N --> S[(SQLite<br/>events)]
    N --> DE[Sigma engine] --> CO[Correlator<br/>sliding windows]
    DE --> AL[Alert store<br/>dedup + aggregation]
    CO --> AL
    AL --> EN[Enrichment<br/>intel + assets + risk]
    EN --> CA[Case manager<br/>entity grouping]
    CA --> SO[SOAR playbooks<br/>guardrails]
    SO --> CT[(Containment<br/>log)]
    AL & CA --> API[FastAPI + WebSocket]
    S --> API
    API --> UI[React dashboard]
```

More detail in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). A Czech walkthrough of the project (concepts, code tour, interview Q&A) is in [docs/PRUVODCE.md](docs/PRUVODCE.md).

**Stack:** Python (FastAPI, SQLite, PyYAML, httpx) · React + TypeScript (Vite) · no external
database or message queue - the whole SIEM is one process and one file, so it runs on a laptop.

## Project layout

```
nightwatch/
  parsers/        log format parsers -> normalized events
  detection/      Sigma compiler, correlation engine, MITRE ATT&CK data
  enrichment/     threat intel providers, asset context, risk scoring
  soar/           playbook engine and containment actions
  phishing/       e-mail analyzer
  generator/      simulated company, background noise, attack scenarios
  api/            FastAPI app (+ built UI in api/static)
  pipeline.py     ties everything together
rules/            57 Sigma rules (linux, web, windows, network, correlation)
playbooks/        SOAR playbooks
samples/phishing/ example e-mails
web/              React + TypeScript dashboard
tests/            89 tests (parsers, Sigma, correlation, scenarios, SOAR, API ...)
```

## Security notes

- Hunting queries are compiled to **parameterised SQL**; field names are validated and JSON paths
  are bound as parameters (tests include injection payloads).
- Log content is attacker-controlled: incident reports escape it, and the UI renders Markdown
  without raw HTML or non-http links (defence in depth against stored XSS in the SIEM itself).
- Suspicious links in the phishing view are shown as text, never as clickable anchors.
- API keys are read from the environment only and never stored.
- The analyst UI has no login - keep it on loopback or a private network (the live deployment is
  reachable over Tailscale only). State-changing requests and the WebSocket are accepted only from
  the UI's own origin, unknown `Host` names are refused, and a strict CSP is sent, so a web page
  opened in the analyst's browser cannot drive the API.

## Limitations & ideas

- SQLite with a counter rollup and retention copes with ~10 million events; a production SIEM
  would use a columnar / search store (ClickHouse, OpenSearch).
- Correlation state lives in memory and is rebuilt from scratch on restart.
- Only `block_ip` is enforced for real (CrowdSec, through the host responder); host isolation and
  account disabling are simulated - adapters for EDR / IdP would plug into `nightwatch/soar`.
- Next steps: Sigma rule import from SigmaHQ with a pySigma-compatible pipeline, UEBA baselines,
  multi-user auth with RBAC, MISP / OpenCTI integration.

## License

MIT - see [LICENSE](LICENSE). All simulated data uses fictional names, `.example` domains and
RFC 5737 documentation IP ranges.
