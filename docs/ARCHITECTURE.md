# Architecture

## Processing pipeline

`nightwatch/pipeline.py` wires the components together. For every batch of raw lines:

1. **Parse** (`parsers/`) - each line is routed to a parser by auto-detection (or an explicit
   hint) and converted into a flat dictionary with ECS-style keys (`source.ip`, `user.name`,
   `process.command_line`, ...). Timestamps become sortable ISO-8601 UTC strings.
2. **Store** (`storage.py`) - events go to SQLite. Hot fields are real indexed columns; the full
   event is kept as JSON so any field stays searchable via `json_extract`.
3. **Detect** (`detection/engine.py`) - every enabled Sigma rule is evaluated against the event.
4. **Correlate** (`detection/correlation.py`) - matches of building-block rules are pushed into
   sliding windows keyed by `(correlation rule, group-by values)`.
5. **Alert** (`alerts.py`) - detections are persisted, deduplicated and aggregated.
6. **Enrich** (`enrichment/`) - IOCs are extracted, looked up and combined with asset context into
   a risk score.
7. **Case** (`cases.py`) - the alert is attached to an open case sharing entities, or opens one.
8. **Respond** (`soar/`) - matching playbooks run; containment actions are recorded.
9. **Publish** - listeners (the WebSocket hub) get `alert` / `ingest` notifications.

Ingestion is serialized with a lock, because correlation windows must see events in time order.

## Sigma compilation

`detection/sigma.py` turns YAML into a tree of Python closures once at load time:

```
detection:
  selection: {process.name: [wget, curl]}     -> any(match(name, v) for v in values)
  target:    {process.command_line|contains: " /tmp/"}
  condition: selection and target             -> recursive-descent parser -> lambda e: a(e) and b(e)
```

- **Values** are compiled to case-insensitive anchored regexes (Sigma wildcard semantics with
  `\*` escapes). Modifiers transform values (`base64offset`, `windash`) or change the comparison
  (`re`, `cidr`, `gt`...).
- **Field names** are resolved in order: exact normalized name → `winlog.event_data.<Name>` (the
  original Windows field) → a mapping table (`CommandLine` → `process.command_line`,
  `cs-uri-query` → `url.query`, ...). That is what lets community rules run unchanged.
- **Logsources** (`product: windows`, `category: process_creation`, ...) compile to predicates
  over `log.source`, `winlog.channel` and `event.action`. An unknown logsource never matches.
- Deprecated aggregation syntax (`| count() > 5`) is rejected with a pointer to correlation rules.

## Correlation semantics

| Type | Fires when | Window after firing |
|---|---|---|
| `event_count` | ≥ N matches per group within `timespan` | cleared |
| `value_count` | ≥ N distinct values of a field per group | cleared |
| `temporal` | all referenced rules matched (any order) | cleared |
| `temporal_ordered` | referenced rules matched in order (subsequence) | cleared |

Correlations can reference other correlations (`ssh_bruteforce_success` = `ssh_bruteforce` then
`ssh_successful_login`); the engine checks for unknown references and cycles at load time.
Base rules that only feed a correlation are *suppressed* unless the correlation sets
`generate: true`.

## Alert aggregation

`dedup_key = rule id + entity values`. If a rule declares `nightwatch: {throttle: 15m}` (default
10 minutes) and an open alert with the same key was seen within the window, the new detection is
merged: `count += 1`, `last_seen` advances, evidence event ids are appended (capped at 1000).

## Case grouping

Each alert is reduced to entity tokens:

- external IPs → `ips` (internal IPs are resolved to host names through the asset inventory)
- `host.name` → `hosts`
- `user.name`, `user.target.name` (minus generic accounts such as root / SYSTEM) → `users`

Candidate cases are open cases active within the last 6 hours. Score = 10 × shared IPs, plus
shared hosts and users if the case was active within the last 30 minutes. The best match wins;
otherwise a new case opens. Case severity = worst alert; risk = highest alert risk + 3 per
additional distinct rule (max +15).

## Risk score

```
score = level score (low 25 / medium 50 / high 75 / critical 95)
      + intel bonus  (malicious +15, suspicious +6, benign -5)
      + asset bonus  (critical +12, high +8, medium +3)
      clamped to 1..100
```

## SOAR

Playbooks (`playbooks/*.yml`) declare a trigger (rule ids, minimum level, tactics or techniques)
and ordered steps. `{{ path }}` placeholders resolve against a context containing the alert, its
entities, enrichment, the triggering event and the case (keys may contain dots, e.g.
`entities.source.ip`). Conditions support `in / not_in / eq / gt / gte / lt / lte / exists`,
`any_of` / `all_of`, and `on_false: stop | skip_next | continue`.

Containment actions are written to the `containment` table and are idempotent. Guardrails:

| Action | Guardrail |
|---|---|
| `block_ip` | refuses internal and allow-listed ranges (`data/assets.yaml`) |
| `isolate_host` | critical assets → `pending_approval` unless the step sets `allow_critical` |
| `disable_account` | privileged accounts (administrator, root, krbtgt ...) → `pending_approval` |

## Hunting language

`query.py` tokenizes and parses (recursive descent: OR < AND < NOT < atom) into a SQL `WHERE`
clause with bound parameters. Indexed fields map to columns, everything else to
`json_extract(data, ?)` with the JSON path itself bound as a parameter. CIDR terms call a
`cidr_match` function registered on the SQLite connection.

## Data model (SQLite)

| Table | Purpose |
|---|---|
| `events` | normalized events (indexed columns + JSON body + raw message) |
| `alerts` | detections after aggregation, with entities, techniques, enrichment, case link |
| `cases` | incidents: status, severity, risk, entities, techniques, SLA |
| `case_notes` | analyst notes and system / playbook activity |
| `iocs` | threat-intel cache (24 h TTL) |
| `playbook_runs` | step-by-step results of each run |
| `containment` | block / isolate / disable actions and their state |
| `notifications` | messages sent by playbooks |
| `rule_state` | rules disabled by the analyst |
| `event_counts` | events per source and 10 minutes, updated in the insert transaction |

The dashboard reads totals and the timeline from `event_counts`, never by scanning `events` (a full
count took over a minute at 11 million rows). Reads run on a small pool of read-only WAL connections,
so a slow hunt does not hold up ingestion; it is cut off after 20 s and match counts stop at 100,000.

## Retention

`maintenance.py` runs every 5 minutes: expires containments whose TTL passed, deletes network
telemetry (flow / DNS / TLS) after `NIGHTWATCH_RETENTION_NETWORK_HOURS` and other events after
`NIGHTWATCH_RETENTION_DAYS`, then enforces `NIGHTWATCH_MAX_DB_GB`. Events referenced by an alert are
never deleted. Deletes go in batches of 2,000 with the write lock released in between. SQLite
reuses the freed pages, so the file stops growing instead of shrinking; `nightwatch compact` rebuilds
an oversized file next to the original and checks it before swapping.

## Simulator

`generator/` produces raw log *text* in native formats, so simulated data takes the same path as
real logs. `noise.py` models a normal working day (shop visitors, admin SSH sessions with keys,
cron, Windows logons, DNS, low-severity IDS alerts, internet SSH / port-scan background noise that
deliberately stays below alert thresholds). `scenarios.py` scripts each intrusion with a jittered
clock. The live mode compresses timestamps (`speed`) and ingests batches as wall-clock time passes.

## Live deployment: agents

`nightwatch/agent/` holds two standard-library-only host agents (`python3 -m nightwatch.agent`):

- **shipper** - follows files by inode + offset, sends complete lines in batches of ≤1000 to
  `POST /api/ingest`, commits the offset to an atomic state file only after the API accepted the
  batch (at-least-once), detects rotation (new inode) and truncation (size < offset), starts new
  files at their end, filters with per-source `include` / `exclude` regexes.
- **responder** - polls `GET /api/containment?status=active`, re-applies its own guardrails
  (valid IP, not internal, not allow-listed, `max_active` cap), enforces `block_ip` through
  `cscli decisions add` for the remaining TTL, lifts reverted blocks, and reports each outcome to
  `POST /api/containment/{id}/enforcement` (stored in `containment.enforcement*`, noted in the case).

Machine endpoints (`/api/ingest`, `/enforcement`) require `Authorization: Bearer $NIGHTWATCH_INGEST_TOKEN`
when that variable is set; live mode will not start without it. The analyst UI itself has no
authentication, so the container publishes only on `127.0.0.1` (Docker-published ports bypass UFW) and
Caddy, bound to the Tailscale address, proxies the UI host name to it for tailnet clients only.
Deployment files: `deploy/homeserver/`; values of the actual host live in its git-ignored `local/` folder.
