#!/usr/bin/env bash
# Nightwatch on the homeserver (live SIEM).
# Run from the copied repo:  sudo bash ~/nightwatch/deploy/homeserver/install.sh
# Idempotent: safe to re-run after code changes (rebuilds the image, restarts agents).
# Values of this particular host stay out of git, in deploy/homeserver/local/:
#   ui-host      host name the UI is served under (one line)
#   assets.yaml  asset inventory (assets.yaml next to this script is an example)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
ETC=/etc/nightwatch
AGENT=/opt/nightwatch-agent
VOLUME=homeserver_nightwatch-data
ARCHIVE=/srv/data/nightwatch-archiv
COMPOSE=(docker compose -f "$HERE/docker-compose.yml")

[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
step() { echo; echo "== $*"; }

step "1/6 secrets in $ETC (never in git)"
install -d -m 755 "$ETC"
if [ ! -s "$ETC/ingest.token" ]; then
  (umask 077; openssl rand -hex 32 > "$ETC/ingest.token")
  echo "new agent token generated"
fi
chown root:adm "$ETC/ingest.token"; chmod 640 "$ETC/ingest.token"
[ ! -s "$HERE/local/ui-host" ] || install -m 644 "$HERE/local/ui-host" "$ETC/ui-host"
UI_HOST="$(cat "$ETC/ui-host" 2>/dev/null | tr -d '[:space:]' || true)"
(umask 077; printf 'NIGHTWATCH_INGEST_TOKEN=%s\nNIGHTWATCH_ALLOWED_HOSTS=%s\n' \
  "$(cat "$ETC/ingest.token")" "${UI_HOST:+$UI_HOST,}localhost,127.0.0.1" > "$ETC/nightwatch.env")
chmod 600 "$ETC/nightwatch.env"

step "2/6 configs"
if [ -f "$HERE/local/assets.yaml" ]; then
  install -m 644 "$HERE/local/assets.yaml" "$ETC/assets.yaml"
elif [ ! -f "$ETC/assets.yaml" ]; then
  install -m 644 "$HERE/assets.yaml" "$ETC/assets.yaml"
  echo "example asset inventory installed - put the real one in $HERE/local/assets.yaml"
fi
for f in shipper.json responder.json; do
  sed "s/__HOSTNAME__/$(hostname)/" "$HERE/$f" > "$ETC/$f"; chmod 644 "$ETC/$f"
done

step "3/6 auditd: execve telemetry for interactive users"
install -m 640 "$HERE/60-nightwatch-exec.rules" /etc/audit/rules.d/60-nightwatch-exec.rules
augenrules --load >/dev/null
auditctl -l | grep user_exec || { echo "audit rule not loaded"; exit 1; }

step "4/6 Nightwatch container (127.0.0.1:8000 only)"
"${COMPOSE[@]}" build
DATA="$(docker volume inspect -f '{{.Mountpoint}}' "$VOLUME" 2>/dev/null || true)"
if [ -n "$DATA" ] && [ -f "$DATA/nightwatch.db" ] && ! "${COMPOSE[@]}" run --rm --no-deps -T nightwatch python -c '
import sqlite3
c = sqlite3.connect("/data/nightwatch.db")
raise SystemExit(0 if c.execute("SELECT 1 FROM sqlite_master WHERE name=?", ("event_counts",)).fetchone() else 1)'; then
  # One-time: a database from before retention existed. The shipper keeps its
  # position while the API is down, so no log line is lost.
  echo "database without retention found ($(du -h "$DATA/nightwatch.db" | cut -f1)) - compacting, takes a few minutes"
  "${COMPOSE[@]}" stop
  "${COMPOSE[@]}" run --rm --no-deps -T -e SQLITE_TMPDIR=/data nightwatch nightwatch compact \
    || echo "COMPACTING FAILED - continuing with the original database"
fi
"${COMPOSE[@]}" up -d
for i in $(seq 1 30); do
  curl -fsS http://127.0.0.1:8000/api/health >/dev/null 2>&1 && break
  sleep 2
done
curl -fsS http://127.0.0.1:8000/api/health; echo
if [ -n "$DATA" ] && [ -f "$DATA/nightwatch.db.old" ]; then
  # Out of the volume (it is backed up every night), onto the big disk, in the background.
  install -d -m 700 "$ARCHIVE"
  systemd-run --collect --quiet --unit=nightwatch-archive \
    mv "$DATA/nightwatch.db.old" "$ARCHIVE/nightwatch-$(date +%F).db"
  echo "original database is being moved to $ARCHIVE"
fi
ss -ltnp | grep ':8000 ' || true

step "5/6 host agents (stdlib python, no venv)"
rm -rf "$AGENT"; install -d -m 755 "$AGENT/nightwatch/agent"
install -m 644 "$REPO/nightwatch/__init__.py" "$REPO/nightwatch/netutil.py" "$AGENT/nightwatch/"
install -m 644 "$REPO"/nightwatch/agent/*.py "$AGENT/nightwatch/agent/"
install -m 644 "$HERE/nightwatch-shipper.service" "$HERE/nightwatch-responder.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable nightwatch-shipper nightwatch-responder >/dev/null
systemctl restart nightwatch-shipper nightwatch-responder

step "6/6 status"
sleep 4
systemctl --no-pager -l status nightwatch-shipper nightwatch-responder | grep -E "Active:|INFO|WARN|ERROR" | head -20
echo
echo "UI (Tailscale only):  ${UI_HOST:+https://$UI_HOST}"
