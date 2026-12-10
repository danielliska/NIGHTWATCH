#!/usr/bin/env bash
# Nightwatch on the homeserver - phase 2/3 (live SIEM).
# Run from the copied repo:  sudo bash ~/nightwatch/deploy/homeserver/install.sh
# Idempotent: safe to re-run after code changes (rebuilds the image, restarts agents).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
ETC=/etc/nightwatch
AGENT=/opt/nightwatch-agent

[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
step() { echo; echo "== $*"; }

step "1/6 secrets in $ETC (never in git)"
install -d -m 755 "$ETC"
if [ ! -s "$ETC/ingest.token" ]; then
  (umask 077; openssl rand -hex 32 > "$ETC/ingest.token")
  echo "new agent token generated"
fi
chown root:adm "$ETC/ingest.token"; chmod 640 "$ETC/ingest.token"
(umask 077; printf 'NIGHTWATCH_INGEST_TOKEN=%s\n' "$(cat "$ETC/ingest.token")" > "$ETC/nightwatch.env")
chmod 600 "$ETC/nightwatch.env"

step "2/6 configs"
install -m 644 "$HERE/assets.yaml" "$ETC/assets.yaml"
install -m 644 "$HERE/shipper.json" "$ETC/shipper.json"
install -m 644 "$HERE/responder.json" "$ETC/responder.json"

step "3/6 auditd: execve telemetry for interactive users"
install -m 640 "$HERE/60-nightwatch-exec.rules" /etc/audit/rules.d/60-nightwatch-exec.rules
augenrules --load >/dev/null
auditctl -l | grep user_exec || { echo "audit rule not loaded"; exit 1; }

step "4/6 Nightwatch container (127.0.0.1:8000 only)"
docker compose -f "$HERE/docker-compose.yml" up -d --build
for i in $(seq 1 30); do
  curl -fsS http://127.0.0.1:8000/api/health >/dev/null 2>&1 && break
  sleep 2
done
curl -fsS http://127.0.0.1:8000/api/health; echo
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
echo "UI from the Mac:  ssh -N -L 8000:127.0.0.1:8000 homeserver   ->  http://localhost:8000"
