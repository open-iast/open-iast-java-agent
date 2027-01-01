#!/usr/bin/env bash
#
# t2-wire-probe.sh — what the agent actually puts on the wire while the console is up.
#
# Answers, with one real POST body captured and no source change:
#
#   1. every field of a finding frame as the console receives it, and whether the taint
#      deformation chain (KEEP -> TRIM -> CONCAT) is among them;
#   2. what the console's own stored row and propagation view carry — the hypothesis being
#      that the chain is reconstructed from the stack/columns, never replayed.
#
# The capture is a loopback proxy: the demo's findingUrl points at a free 127.0.0.1 port where
# a small python proxy forwards to the console (http.server also speaks this wire, which is
# only picked because it needs no dependency). Nothing but the wire shape is printed — the
# agent key never leaves the Authorization header this script does not print.
#
# usage: bash scripts/ci/t2-wire-probe.sh
#   CONSOLE_ROOT  console checkout (default ~/github/open-iast/open-iast-console)
#   KEEP_PG=1     keep the throwaway postgres afterwards
set -uo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD
CONSOLE_ROOT=${CONSOLE_ROOT:-$HOME/github/open-iast/open-iast-console}
CONSOLE_JAR="$CONSOLE_ROOT/backend/target/open-iast-console.jar"
OUT="target/console-wire-probe"
mkdir -p "$OUT"
rm -f "$OUT/readings.txt" "$OUT/agent-key" "$OUT/wire-body.json" "$OUT/wire-findings.jsonl"
: >"$OUT/readings.txt"

STAMP=$(date +%s)
PG_CONTAINER=${PG_CONTAINER:-"oia-wire-pg-$STAMP"}
PG_PORT=${PG_PORT:-0}
CONSOLE_PORT=${CONSOLE_PORT:-0}
DEMO_PORT=${DEMO_PORT:-0}
PROXY_PORT=${PROXY_PORT:-0}
CONSOLE_PID=""
DEMO_PID=""
PROXY_PID=""
failures=0

log() { printf '[wire-probe] %s\n' "$*" | tee -a "$OUT/readings.txt"; }
fail() { log "FAIL: $*"; failures=$((failures + 1)); }
record() { printf '  %s\n' "$*" >>"$OUT/readings.txt"; }

free_port() {
  python3 -c 'import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}
[ "$PG_PORT" = 0 ] && PG_PORT=$(free_port)
[ "$CONSOLE_PORT" = 0 ] && CONSOLE_PORT=$(free_port)
[ "$DEMO_PORT" = 0 ] && DEMO_PORT=$(free_port)
[ "$PROXY_PORT" = 0 ] && PROXY_PORT=$(free_port)
BASE="http://127.0.0.1:$CONSOLE_PORT"

demo_pids() { pgrep -f "open-iast-demo|com.example.openiast.demo.DemoApplication" 2>/dev/null || true; }

stop_demo() {
  local pids
  pids=$(demo_pids)
  [ -n "$pids" ] && kill $pids 2>/dev/null
  for _ in $(seq 1 40); do
    pids=$(demo_pids)
    [ -z "$pids" ] && return 0
    sleep 1
  done
  log "the demo did not stop within 40s"
  return 1
}

cleanup() {
  stop_demo
  [ -n "$PROXY_PID" ] && kill "$PROXY_PID" 2>/dev/null
  [ -n "$CONSOLE_PID" ] && kill "$CONSOLE_PID" 2>/dev/null
  if [ -z "${KEEP_PG:-}" ]; then
    docker rm -f "$PG_CONTAINER" >/dev/null 2>&1
  else
    log "postgres kept in container $PG_CONTAINER on 127.0.0.1:$PG_PORT"
  fi
}
trap cleanup EXIT

[ -f "$CONSOLE_JAR" ] || { log "no console jar at $CONSOLE_JAR (build the console checkout first)"; exit 1; }

# The base comes from its checkout when it has been built, exactly as console-e2e-offline.sh
# decides it: same agent, same plugin jars, so the wire is the real one.
export MVN_FLAGS="-q -o"
export WEAVER_GROUP_ID=io.github.cc11001100
export WEAVER_VERSION=1.2.0
WEAVER_ROOT_BASE=${WEAVER_ROOT:-$HOME/github/weaver-girl/weaver-girl}
if [ -f "$WEAVER_ROOT_BASE/weaver-girl-agent/target/weaver-girl-agent-1.2.0.jar" ] \
   && [ -d "$WEAVER_ROOT_BASE/weaver-girl-agent/target/plugins" ]; then
  export WEAVER_ROOT="$WEAVER_ROOT_BASE"
else
  unset WEAVER_ROOT
fi

# ---------------------------------------------------------------------------------------------
log "--- postgres, throwaway, on 127.0.0.1:$PG_PORT ---"
docker run -d --name "$PG_CONTAINER" --network host \
  -e POSTGRES_DB=open_iast_console -e POSTGRES_USER=openiast -e POSTGRES_PASSWORD=openiast \
  postgres:16-alpine -c port="$PG_PORT" >/dev/null || { log "could not start postgres"; exit 1; }
ready=0
for _ in $(seq 1 90); do
  docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -p "$PG_PORT" -U openiast -d open_iast_console >/dev/null 2>&1 \
    && { ready=1; break; }
  sleep 1
done
[ "$ready" = 1 ] || { log "postgres did not become ready"; exit 1; }

sql() { docker exec "$PG_CONTAINER" psql -h 127.0.0.1 -p "$PG_PORT" -U openiast -d open_iast_console -tAc "$1"; }

start_console() {  # start_console <logfile>
  local logfile=$1
  OPEN_IAST_DB_URL="jdbc:postgresql://127.0.0.1:${PG_PORT}/open_iast_console" \
  OPEN_IAST_DB_USER=openiast \
  OPEN_IAST_DB_PASSWORD=openiast \
  OPEN_IAST_EMAIL_ENABLED=false \
  OPEN_IAST_COOKIE_SECURE=false \
  OPEN_IAST_PUBLIC_URL="http://127.0.0.1:${CONSOLE_PORT}" \
  java -Xmx900m -jar "$CONSOLE_JAR" \
    --server.port="$CONSOLE_PORT" --server.address=127.0.0.1 \
    >"$logfile" 2>&1 &
  CONSOLE_PID=$!
  local ready=0
  for _ in $(seq 1 180); do
    curl -sS -m 2 -o /dev/null "http://127.0.0.1:$CONSOLE_PORT/api/v1/agent/ping" 2>/dev/null \
      && { ready=1; break; }
    kill -0 "$CONSOLE_PID" 2>/dev/null || { log "console exited early; tail:"; tail -40 "$logfile"; return 1; }
    sleep 1
  done
  [ "$ready" = 1 ] || { log "console did not answer within 180s"; tail -40 "$logfile"; return 1; }
  return 0
}

log "--- console on 127.0.0.1:$CONSOLE_PORT ---"
start_console "$OUT/console.log" || exit 1

BOOT_PW=$(grep -A4 "Created the bootstrap administrator" "$OUT/console.log" \
  | grep -oE "password:.*" | head -1 | sed 's/password: //' | tr -d '\r ')
[ -n "${BOOT_PW:-}" ] || { log "no bootstrap password in the first-boot log"; exit 1; }
record "bootstrap password read from log, length ${#BOOT_PW}"

TOKEN=$(python3 - "$BASE" "$BOOT_PW" <<'PY'
import json, sys, urllib.request
base, pw = sys.argv[1], sys.argv[2]
req = urllib.request.Request(base + "/api/v1/auth/login",
    data=json.dumps({"email": "bootstrap@open-iast.local", "password": pw}).encode(),
    headers={"Content-Type": "application/json"}, method="POST")
print(json.load(urllib.request.urlopen(req, timeout=30)).get("accessToken", ""))
PY
)
[ -n "$TOKEN" ] || { log "sign-in returned no token"; exit 1; }

PROJECT_ID=$(python3 - "$BASE" "$TOKEN" "$STAMP" <<'PY'
import json, sys, urllib.request
base, token, stamp = sys.argv[1:4]
req = urllib.request.Request(base + "/api/v1/projects",
    data=json.dumps({"key": "wire-" + stamp, "name": "wire probe " + stamp}).encode(),
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + token}, method="POST")
print(json.load(urllib.request.urlopen(req, timeout=30))["id"])
PY
)
[ -n "$PROJECT_ID" ] || { log "project creation returned no id"; exit 1; }

umask 077
python3 - "$BASE" "$TOKEN" "$PROJECT_ID" "$OUT/agent-key" <<'PY'
import json, sys, urllib.request
base, token, project, path = sys.argv[1:5]
req = urllib.request.Request(base + "/api/v1/agents",
    data=json.dumps({"name": "wire-agent", "projectId": int(project)}).encode(),
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + token}, method="POST")
open(path, "w").write(json.load(urllib.request.urlopen(req, timeout=30)).get("rawKey", ""))
PY
chmod 600 "$OUT/agent-key" 2>/dev/null
AGENT_KEY=$(cat "$OUT/agent-key" 2>/dev/null)
[ -n "$AGENT_KEY" ] || { log "no agent key issued"; exit 1; }
log "ok   agent key issued: len=${#AGENT_KEY} prefix=${AGENT_KEY:0:5}…"

# ---------------------------------------------------------------------------------------------
log "--- the wire witness on 127.0.0.1:$PROXY_PORT (forwards to the console) ---"
python3 - "$PROXY_PORT" "$BASE" "$OUT/wire-body.json" "$OUT/wire-capture.log" <<'PY' &
import sys, threading, json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError
port, upstream, body_path, log_path = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
log_w = open(log_path, "a", buffering=1)

class Proxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        try:
            open(body_path, "wb").write(data)          # last body wins; every body is one line
        except Exception:
            pass
        req = Request(upstream + self.path, data=data, method="POST",
                      headers={"Content-Type": self.headers.get("Content-Type", "application/json"),
                               "Authorization": self.headers.get("Authorization", "")})
        try:
            resp = urlopen(req, timeout=15)
            code, text = resp.status, resp.read()
        except HTTPError as e:
            code, text = e.code, e.read()
        log_w.write("POST %d bytes -> console %d\n" % (len(data), code))
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text)
    def log_message(self, *a):
        pass

ThreadingHTTPServer(("127.0.0.1", port), Proxy).serve_forever()
PY
PROXY_PID=$!
for _ in $(seq 1 30); do
  python3 -c 'import socket,sys; s=socket.socket(); sys.exit(s.connect_ex(("127.0.0.1", int(sys.argv[1]))))' "$PROXY_PORT" \
    && break
  sleep 1
done
record "proxy listening on 127.0.0.1:$PROXY_PORT, forwarding to $BASE"

# ---------------------------------------------------------------------------------------------
log "--- the demo, console sink through the witness, plus a local flow file ---"
ls agent/target/open-iast-agent-0.1.0.jar collector/target/open-iast-collector-0.1.0.jar \
   triage/target/open-iast-triage-0.1.0.jar >/dev/null 2>&1 \
  || mvn -o -q -Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.2.0 \
       -DskipTests package || { log "build failed"; exit 1; }

CONFIG="$OUT/iast-wire.yml"
sed "s#DEMO_ROOT#$ROOT#g" modules/src/main/resources/weaver-demo.yml >"$CONFIG"
python3 - "$CONFIG" "http://127.0.0.1:$PROXY_PORT/api/v1/agent/ingest" "$AGENT_KEY" \
  "$ROOT/$OUT/spool.txt" "$ROOT/$OUT/flows.jsonl" "$PROXY_PORT" <<'PY'
import sys
path, url, key, spool, flows, port = sys.argv[1:7]
out = []
for line in open(path).read().splitlines():
    s = line.strip()
    if s.startswith("consoleUrl:"):
        out.append('    consoleUrl: "%s"' % url)
    elif s.startswith("consoleAgentKey:"):
        out.append('    consoleAgentKey: "%s"' % key)
    elif s.startswith("hookSyncPeriodMs:"):
        out.append('    hookSyncPeriodMs: 5000')
    elif s.startswith("flowFile:"):
        out.append('      flowFile: "%s"' % flows)
    elif s.startswith("findingFile:"):
        # Same three-line swap console-e2e-offline.sh makes: the console URL, its token, and the
        # spool. The URL points at the witness so the POST body is visible on paper.
        out.append('    findingUrl: "http://127.0.0.1:%s/api/v1/agent/ingest"' % port)
        out.append('    findingToken: "%s"' % key)
        out.append('    spoolFile: "%s"' % spool)
    else:
        out.append(line)
open(path, "w").write("\n".join(out) + "\n")
PY
chmod 600 "$CONFIG"
record "demo config: findingUrl -> witness ($PROXY_PORT), flowFile -> $ROOT/$OUT/flows.jsonl"

PORT="$DEMO_PORT" IAST_CONFIG="$CONFIG" ./run-demo.sh >"$OUT/demo.log" 2>&1 &
DEMO_PID=$!
ready=0
for _ in $(seq 1 300); do
  curl -sS -m 2 -o /dev/null "http://127.0.0.1:$DEMO_PORT/" 2>/dev/null && { ready=1; break; }
  kill -0 "$DEMO_PID" 2>/dev/null || { log "demo exited early; tail:"; tail -40 "$OUT/demo.log"; exit 1; }
  sleep 1
done
[ "$ready" = 1 ] || { log "demo did not answer within 300s"; tail -40 "$OUT/demo.log"; exit 1; }

SEARCH='/search?q=1%27%20OR%20%271%27%3D%271'
for _ in 1 2 3; do curl -sS -m 15 -o /dev/null "http://127.0.0.1:$DEMO_PORT$SEARCH" || true; done
sleep 2

# The accounts the console sees are the ones the agent made — after each request, wait until the
# witness has forwarded the batch that carries it.
for i in 1 2 3; do
  curl -sS -m 15 -o /dev/null "http://127.0.0.1:$DEMO_PORT$SEARCH" || true
  for _ in $(seq 1 20); do
    [ -s "$OUT/wire-capture.log" ] && [ "$(wc -l <"$OUT/wire-capture.log")" -ge "$i" ] && break
    sleep 1
  done
done
sleep 2

N_WIRE=$(wc -l <"$OUT/wire-capture.log" 2>/dev/null | tr -d ' ')
record "witness forwarded $N_WIRE batch(es)"

# ---------------------------------------------------------------------------------------------
if [ ! -s "$OUT/wire-body.json" ]; then
  fail "the witness captured no POST body"
else
  cp "$OUT/wire-body.json" "$OUT/wire-body.raw"
  python3 - "$OUT/wire-body.raw" "$OUT/wire-findings.jsonl" "$OUT/wire-shape.txt" <<'PY'
import json, sys
raw, findings_path, shape_path = sys.argv[1:4]
body = json.load(open(raw, encoding="utf-8"))
findings = body.get("findings", [])
frames = []
for f in findings:
    if isinstance(f, str):
        frames.append(json.loads(f))
    else:
        frames.append(f)
with open(findings_path, "w", encoding="utf-8") as out:
    for f in frames:
        out.write(json.dumps(f, ensure_ascii=False) + "\n")
top_keys = sorted(body.keys())
union = sorted(set().union(*(set(f.keys()) for f in frames)) if frames else set())
# Until T3 the chain was absent and this asserted its absence. The collector now ships the chain
# the core recorded for the very hit, so the absence is the regression and the presence is the
# check; t3 finds the path itself and compares it with the local flow file below.
present = "propagationPath" in union
with open(shape_path, "w", encoding="utf-8") as out:
    out.write("envelope keys: %s\n" % ",".join(top_keys))
    out.write("finding frames: %d\n" % len(frames))
    out.write("frame field union (%d): %s\n" % (len(union), ",".join(union)))
    out.write("chain field on the wire: %s\n" % ("propagationPath" if present else "NONE"))
PY
  cat "$OUT/wire-shape.txt" | tee -a "$OUT/readings.txt"
  grep -q "chain field on the wire: propagationPath" "$OUT/wire-shape.txt" \
    || fail "no propagationPath on the wire — the chain did not reach the console's door"
fi

# ---------------------------------------------------------------------------------------------
stop_demo
# The file sink is not the reporting path here, but the flow file is unconditional: the chain was
# written locally even though every finding left through the proxy.
FLOWS="$OUT/flows.jsonl"
if [ -s "$FLOWS" ]; then
  N_FLOW=$(wc -l <"$FLOWS" | tr -d ' ')
  record "local flow file: $N_FLOW line(s); first line:"
  head -1 "$FLOWS" | sed 's/^/    /' >>"$OUT/readings.txt"
else
  fail "no local flow file — the chain half of the comparison has nothing to compare"
fi

# ---------------------------------------------------------------------------------------------
# The join the whole seam exists for: the chain on the wire must be the chain the flow file wrote
# for the same hit. (traceId, spanId, sink) is the key — both sides carry all three now.
if [ -s "$OUT/wire-findings.jsonl" ] && [ -s "$OUT/flows.jsonl" ]; then
  python3 - "$OUT/wire-findings.jsonl" "$OUT/flows.jsonl" "$OUT/chain-join.txt" <<'PY'
import json, sys
findings_path, flows_path, join_path = sys.argv[1:4]
findings = [json.loads(l) for l in open(findings_path, encoding="utf-8") if l.strip()]
flows = [json.loads(l) for l in open(flows_path, encoding="utf-8") if l.strip()]

on_wire = [f for f in findings if f.get("propagationPath") is not None]
matched = mismatched = unmatched = 0
lines = []
for f in on_wire:
    key = (f.get("traceId"), f.get("spanId"))
    hits = [fl for line in flows
            if (line.get("traceId"), line.get("spanId")) == key
            for fl in line.get("flows", [])
            if fl.get("sink") == f.get("sink")]
    if not hits:
        unmatched += 1
        lines.append("UNMATCHED sink=%s traceId=%s spanId=%s" % (f.get("sink"), key[0], key[1]))
        continue
    if any(h.get("path") == f["propagationPath"] for h in hits):
        matched += 1
        lines.append("MATCH sink=%s path=%r" % (f.get("sink"), f["propagationPath"]))
    else:
        mismatched += 1
        lines.append("MISMATCH sink=%s wire=%r flow=%r" % (
            f.get("sink"), f["propagationPath"], [h.get("path") for h in hits]))
lines.append("summary: findings=%d withChain=%d matched=%d mismatched=%d unmatched=%d"
             % (len(findings), len(on_wire), matched, mismatched, unmatched))
open(join_path, "w").write("\n".join(lines) + "\n")
PY
  cat "$OUT/chain-join.txt" | tee -a "$OUT/readings.txt"
  WIRE_PATHS=$(grep -c "MATCH " "$OUT/chain-join.txt" 2>/dev/null || true)
  BAD=$(grep -cE "MISMATCH|UNMATCHED" "$OUT/chain-join.txt" 2>/dev/null || true)
  [ "${WIRE_PATHS:-0}" -ge 1 ] || fail "no finding carried a chain that matches the flow file"
  [ "${BAD:-0}" -eq 0 ] || fail "the wire chain and the flow file disagree (see chain-join.txt)"
fi

# ---------------------------------------------------------------------------------------------
log "--- what the console stored for the same finding ---"
ROWS=$(sql "select count(*) from finding where project_id=$PROJECT_ID;")
record "console finding rows for this project: $ROWS"
FID=$(sql "select id from finding where project_id=$PROJECT_ID order by id limit 1;")
if [ -n "$FID" ]; then
  sql "select 'ruleId=' || rule_id || ' sink=' || sink || ' class=' || class_name
               || ' method=' || method_name || ' line=' || coalesce(line_number::text,'')
               || ' source=' || source || ' trace=' || coalesce(trace_id,'') || ' span=' || coalesce(span_id,'')
       from finding where id=$FID;" | sed 's/^/  DB /' >>"$OUT/readings.txt"
  sql "select left(payload, 400) from finding where id=$FID;" | sed 's/^/  PAYLOAD /' >>"$OUT/readings.txt"
  # Every column name in the row, so the absence of a chain column is a fact, not an omission.
  COLS=$(sql "select string_agg(column_name, ',') from information_schema.columns
              where table_name='finding';")
  record "finding columns: $COLS"
  CHAIN=$(python3 - "$COLS" <<'PY'
import sys
cols = sys.argv[1].split(",")
print(",".join(c for c in cols if "flow" in c or "path" in c or "chain" in c) or "NONE")
PY
)
  record "chain-named columns in finding: $CHAIN"
  # The console accepted the field (the witness saw 2xx) and then stored none of it: no chain
  # column exists, and the payload it keeps is the record it rebuilt from its own fields.
  PAYLOAD_CHAIN=$(sql "select count(*) from finding where id=$FID and payload like '%propagationPath%';")
  record "rows whose payload mentions propagationPath: ${PAYLOAD_CHAIN:-0}"
  [ "${PAYLOAD_CHAIN:-0}" = 0 ] || fail "the console payload kept the chain — eligibility changed, re-read T3"
  [ "$CHAIN" = "NONE" ] || fail "the console grew a chain column ($CHAIN) — the drop is no longer the behaviour"

  PROPDUMP=$(python3 - "$BASE" "$TOKEN" "$FID" <<'PY'
import json, sys, urllib.request
base, token, fid = sys.argv[1:4]
req = urllib.request.Request(base + "/api/v1/findings/%s/propagation" % fid,
    headers={"Authorization": "Bearer " + token})
print(urllib.request.urlopen(req, timeout=30).read().decode())
PY
)
  echo "$PROPDUMP" >"$OUT/propagation.json"
  python3 - "$OUT/propagation.json" "$OUT/propagation-summary.txt" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
origin = d.get("origin") or {}
stages = d.get("stages") or []
sink = d.get("sink") or {}
req = d.get("request") or {}
out = open(sys.argv[2], "w")
out.write("origin keys: %s\n" % ",".join(sorted(origin.keys())))
out.write("stages: %d -> %s\n" % (len(stages),
    " > ".join(s.get("symbol", "?") for s in stages)))
out.write("sink keys: %s\n" % ",".join(sorted(sink.keys())))
out.write("request keys: %s\n" % ",".join(sorted(req.keys())))
out.write("evidenceGrade: %s\n" % d.get("evidenceGrade"))
out.write("degradedReason: %s\n" % d.get("degradedReason"))
PY
  cat "$OUT/propagation-summary.txt" | tee -a "$OUT/readings.txt"
  grep -qi "stage" "$OUT/propagation.json" 2>/dev/null || fail "propagation view has no stages"
fi

if [ "$failures" -ne 0 ]; then
  log "FAIL: $failures check(s) failed"
  exit 1
fi
log "wire probe complete: readings in $OUT/readings.txt"
exit 0
