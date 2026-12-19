#!/usr/bin/env bash
# Full live workflow against a service you own on this machine.
#   scripts/lab-scan.sh <port> [workdir]
# Creates a one-hour scope for 127.0.0.1 and that port only, signs it with a fresh key,
# scans, analyses, reports and verifies. Used by CI against a disposable nginx container.
set -euo pipefail
PORT="${1:?usage: lab-scan.sh <port> [workdir]}"
WORK="${2:-$(mktemp -d)}"
PY="${PYTHON:-python3}"
mkdir -p "$WORK"
$PY -m pathwarden keygen "$WORK/lab.key"
$PY - "$WORK/scope.toml" "$PORT" <<'PYEOF'
import sys
from datetime import datetime, timedelta, timezone
now = datetime.now(timezone.utc)
open(sys.argv[1], "w").write(f"""[engagement]
id = "PW-LAB-LOCAL"
client = "Local lab (self-owned)"
tester = "CI"
authorised_by = "Owner of this machine"
start = "{(now - timedelta(minutes=5)).isoformat()}"
end = "{(now + timedelta(hours=1)).isoformat()}"

[targets]
include = ["127.0.0.1/32"]
ports = "{sys.argv[2]}"

[rules]
allowed_activities = ["discovery", "service-detection", "http-checks"]
max_rate = 10
max_concurrency = 4
""")
PYEOF
$PY -m pathwarden scope sign "$WORK/scope.toml" --key-file "$WORK/lab.key" --signer "lab owner"
$PY -m pathwarden init "$WORK/ws" --scope "$WORK/scope.toml" --key-file "$WORK/lab.key"
$PY -m pathwarden scan "$WORK/ws" 127.0.0.1 --ports "$PORT" --key-file "$WORK/lab.key"
# Anything outside the scope must be refused with exit code 2 and never touched.
if $PY -m pathwarden scan "$WORK/ws" 127.0.0.2 --ports "$PORT" --key-file "$WORK/lab.key"; then
  echo "scope guard failed to refuse 127.0.0.2" >&2; exit 1
fi
$PY -m pathwarden analyze "$WORK/ws" --key-file "$WORK/lab.key"
$PY -m pathwarden report "$WORK/ws" --key-file "$WORK/lab.key"
$PY -m pathwarden verify "$WORK/ws" --key-file "$WORK/lab.key"
echo "lab workspace: $WORK/ws"
