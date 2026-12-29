#!/usr/bin/env bash
# End-to-end: this machine's demo under the agent, reporting to a local open-iast-console over
# the real ingest API, judged by the equality of the two ends rather than by either alone.
#
#   ./scripts/ci/console-e2e.sh          # throwaway postgres + console, two demo runs
#   KEEP_PG=1 ./scripts/ci/console-e2e.sh   # leave the database up for inspection
#
# Why two demo runs: with findingUrl set the collector posts to the console and writes no
# findings file (the two sinks are exclusive), so the file cannot be read from the same run
# that fills the console. Run A is the file sink over a fixed request sequence; run B is the
# console sink over the identical sequence. Equality of the rule distribution and of the distinct
# fingerprint count is then a real assertion about the wire, not a comparison of a number with
# itself.
#
# The console binds 127.0.0.1 only: this host is shared and the run is not meant to be
# reachable off the box. The agent key is written to target/console-e2e/agent-key (mode 600)
# and never printed; only its length and prefix are.
#
# Everything the run asserts is also written to target/console-e2e/assertions.txt.
set -uo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD
CONSOLE_ROOT=${CONSOLE_ROOT:-$HOME/github/open-iast/open-iast-console}
CONSOLE_JAR="$CONSOLE_ROOT/backend/target/open-iast-console.jar"
OUT="target/console-e2e"
mkdir -p "$OUT"
rm -f "$OUT/agent-key" "$OUT/assertions.txt"
: >"$OUT/assertions.txt"

STAMP=$(date +%s)
PG_CONTAINER=${PG_CONTAINER:-"oia-e2e-pg-$STAMP"}
PG_PORT=${PG_PORT:-0}
CONSOLE_PORT=${CONSOLE_PORT:-0}
free_port() {
  python3 -c 'import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}
DEMO_PORT=${DEMO_PORT:-0}
CONSOLE_PID=""
failures=0

log() { printf '[console-e2e] %s\n' "$*" | tee -a "$OUT/assertions.txt"; }
fail() { log "FAIL: $*"; failures=$((failures + 1)); }
record() { printf '  %s\n' "$*" >>"$OUT/assertions.txt"; }

[ "$DEMO_PORT" = 0 ] && DEMO_PORT=$(free_port)
[ "$PG_PORT" = 0 ] && PG_PORT=$(free_port)
[ "$CONSOLE_PORT" = 0 ] && CONSOLE_PORT=$(free_port)

stop_demo() {
  local pids
  pids=$(ps -eo pid,args | grep -E "java .*-javaagent.*demo\.port=$DEMO_PORT" | grep -v grep | awk '{print $1}')
  [ -n "$pids" ] && kill $pids 2>/dev/null
  for _ in $(seq 1 20); do
    pids=$(ps -eo pid,args | grep -E "java .*-javaagent.*demo\.port=$DEMO_PORT" | grep -v grep | awk '{print $1}')
    [ -z "$pids" ] && break
    sleep 1
  done
}

cleanup() {
  stop_demo
  [ -n "$CONSOLE_PID" ] && kill "$CONSOLE_PID" 2>/dev/null
  if [ -z "${KEEP_PG:-}" ]; then
    docker rm -f "$PG_CONTAINER" >/dev/null 2>&1
  else
    log "postgres kept in container $PG_CONTAINER on 127.0.0.1:$PG_PORT"
  fi
}
trap cleanup EXIT

[ -f "$CONSOLE_JAR" ] || { log "no console jar at $CONSOLE_JAR (build the console checkout first)"; exit 1; }

# ---------------------------------------------------------------------------------------------
log "--- postgres, throwaway, on 127.0.0.1:$PG_PORT ---"
# Host networking with `-c port=`: this host's default docker bridge has gone missing (the
# containers that predate it still run, new ones on bridge do not), and a loopback port on the
# host is all the run needs anyway. PostgreSQL then listens only where the console looks.
docker run -d --name "$PG_CONTAINER" --network host \
  -e POSTGRES_DB=open_iast_console -e POSTGRES_USER=openiast -e POSTGRES_PASSWORD=openiast \
  postgres:16-alpine -c port="$PG_PORT" >/dev/null || { log "could not start postgres"; exit 1; }
ready=0
for _ in $(seq 1 90); do
  docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -p "$PG_PORT" -U openiast -d open_iast_console >/dev/null 2>&1 && { ready=1; break; }
  sleep 1
done
[ "$ready" = 1 ] || { log "postgres did not become ready"; exit 1; }

# Host networking means the server listens on the chosen port, not on the image's default 5432;
# a socket-only psql would miss it.
sql() { docker exec "$PG_CONTAINER" psql -h 127.0.0.1 -p "$PG_PORT" -U openiast -d open_iast_console -tAc "$1"; }

# ---------------------------------------------------------------------------------------------
log "--- console on 127.0.0.1:$CONSOLE_PORT ---"
OPEN_IAST_DB_URL="jdbc:postgresql://127.0.0.1:${PG_PORT}/open_iast_console" \
OPEN_IAST_DB_USER=openiast \
OPEN_IAST_DB_PASSWORD=openiast \
OPEN_IAST_EMAIL_ENABLED=false \
OPEN_IAST_COOKIE_SECURE=false \
OPEN_IAST_PUBLIC_URL="http://127.0.0.1:${CONSOLE_PORT}" \
java -Xmx900m -jar "$CONSOLE_JAR" \
  --server.port="$CONSOLE_PORT" --server.address=127.0.0.1 \
  >"$OUT/console.log" 2>&1 &
CONSOLE_PID=$!
ready=0
for _ in $(seq 1 180); do
  curl -sS -m 2 -o /dev/null "http://127.0.0.1:$CONSOLE_PORT/api/v1/agent/ping" 2>/dev/null && { ready=1; break; }
  kill -0 "$CONSOLE_PID" 2>/dev/null || { log "console exited early; tail:"; tail -40 "$OUT/console.log"; exit 1; }
  sleep 1
done
[ "$ready" = 1 ] || { log "console did not answer within 180s"; tail -40 "$OUT/console.log"; exit 1; }

# Criterion: nothing but the loopback interface carries the console. A bound 0.0.0.0 shows
# here as the wide-address form.
# The JVM reports a loopback bind as the IPv4-mapped form, so the test is on the address
# rather than on a spelling of it: anything that is not loopback (0.0.0.0, *, a LAN address) is
# a failure.
BOUND=$(ss -ltn 2>/dev/null | awk -v p=":$CONSOLE_PORT" '$4 ~ p {print $4}' | sort -u)
record "console listeners: $(echo $BOUND)"
if [ -z "$BOUND" ]; then
  fail "nothing is listening on $CONSOLE_PORT"
elif echo "$BOUND" | grep -qvE '127\.0\.0\.1|::1|::ffff:127\.0\.0\.1'; then
  fail "console is not loopback-only: $(echo $BOUND)"
else
  log "ok   console listens on loopback only: $(echo $BOUND)"
fi

BASE="http://127.0.0.1:$CONSOLE_PORT"

# The bootstrap password is printed once, to the log, on a fresh database. Read it from
# there; it is never echoed here.
BOOT_PW=$(grep -A4 "Created the bootstrap administrator" "$OUT/console.log" \
  | grep -oE "password:.*" | head -1 | sed 's/password: //' | tr -d '\r ')
if [ -z "${BOOT_PW:-}" ]; then
  log "no bootstrap password in the first-boot log"; exit 1
fi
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
record "signed in as bootstrap administrator"

PROJECT_ID=$(python3 - "$BASE" "$TOKEN" "$STAMP" <<'PY'
import json, sys, urllib.request
base, token, stamp = sys.argv[1], sys.argv[2], sys.argv[3]
req = urllib.request.Request(base + "/api/v1/projects",
    data=json.dumps({"key": "e2e-" + stamp, "name": "console e2e " + stamp}).encode(),
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + token}, method="POST")
print(json.load(urllib.request.urlopen(req, timeout=30)).get("id", ""))
PY
)
[ -n "$PROJECT_ID" ] || { log "project creation returned no id"; exit 1; }
record "project id=$PROJECT_ID key=e2e-$STAMP"

umask 077
python3 - "$BASE" "$TOKEN" "$PROJECT_ID" "$OUT/agent-key" <<'PY'
import json, sys, urllib.request
base, token, project, path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
req = urllib.request.Request(base + "/api/v1/agents",
    data=json.dumps({"name": "e2e-agent", "projectId": int(project)}).encode(),
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + token}, method="POST")
open(path, "w").write(json.load(urllib.request.urlopen(req, timeout=30)).get("rawKey", ""))
PY
chmod 600 "$OUT/agent-key" 2>/dev/null
AGENT_KEY=$(cat "$OUT/agent-key" 2>/dev/null)
[ -n "$AGENT_KEY" ] || { log "no agent key issued"; exit 1; }
log "ok   agent key issued: len=${#AGENT_KEY} prefix=${AGENT_KEY:0:5}…"

AGENT_ID=$(sql "select id from agent where project_id=$PROJECT_ID order by id desc limit 1;")
record "agent id=$AGENT_ID"

# ---------------------------------------------------------------------------------------------
# Build the product once; both runs reuse the staged plugins/ and the resolved base.
log "--- staging plugins (run-demo.sh builds) ---"
ls agent/target/open-iast-agent-0.1.0.jar collector/target/open-iast-collector-0.1.0.jar \
   triage/target/open-iast-triage-0.1.0.jar >/dev/null 2>&1 \
  || mvn -o -q -Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.2.0 \
       -DskipTests package || { log "build failed"; exit 1; }

mk_config() {  # mk_config <path> <collector block lines...>
  local path=$1; shift
  sed "s#DEMO_ROOT#$ROOT#g" modules/src/main/resources/weaver-demo.yml >"$path"
  local block; block=$(printf '%s\n' "$@")
  python3 - "$path" "$block" <<'PY'
import sys
path, block = sys.argv[1], sys.argv[2]
lines = []
for line in open(path).read().splitlines():
    # The template's collector section ends with findingFile; the caller's lines replace it,
    # so a remote run carries findingUrl/findingToken/spoolFile instead of a file sink.
    lines.extend(block.splitlines() if line.startswith("    findingFile:") else [line])
open(path, "w").write("\n".join(lines) + "\n")
PY
}

ROUTES=(
  "/search?q=1%27%20OR%20%271%27%3D%271"
  "/greet?name=%3Cscript%3Ealert(1)%3C/script%3E"
  "/exec?cmd=id"
  "/search-by-name?name=x%27%20OR%20%271%27%3D%271"
  "/order?id=42"
  "/file?name=../../../etc/passwd"
  "/ssrf?url=http://169.254.169.254/"
  "/redirect?to=http://evil.example"
  "/split?name=x%27%20OR%20%271%27%3D%271"
  "/svc-a?name=x%27%20OR%20%271%27%3D%271"
  "/format?name=x%27%20OR%20%271%27%3D%271"
  "/safe-greet?name=%3Cscript%3Ealert(1)%3C/script%3E"
  "/order-checked?id=42"
  "/redirect?to=/local/path"
)

start_demo() {  # start_demo <config> <log>
  local config=$1 logfile=$2
  PORT="$DEMO_PORT" IAST_CONFIG="$config" ./run-demo.sh >"$logfile" 2>&1 &
  DEMO_PID=$!
  ready=0
  for _ in $(seq 1 300); do
    curl -sS -m 2 -o /dev/null "http://127.0.0.1:$DEMO_PORT/" 2>/dev/null && { ready=1; break; }
    kill -0 "$DEMO_PID" 2>/dev/null || { log "demo exited early; tail:"; tail -40 "$logfile"; return 1; }
    sleep 1
  done
  [ "$ready" = 1 ] || { log "demo did not answer within 300s"; tail -40 "$logfile"; return 1; }
  # Warm-up: the weaving agent's late sweep and JIT make the first requests slow and the
  # first findings late, which would otherwise be charged to the asserted routes below.
  for _ in 1 2 3; do
    curl -sS -m 15 -o /dev/null "http://127.0.0.1:$DEMO_PORT/search?q=1%27%20OR%20%271%27%3D%271" || true
    curl -sS -m 15 -o /dev/null "http://127.0.0.1:$DEMO_PORT/greet?name=%3Cscript%3E" || true
  done
  sleep 2
}

drive_routes() {  # drive_routes — the same sequence in both runs, one request at a time
  local r
  for r in "${ROUTES[@]}"; do
    curl -sS -m 10 -o /dev/null "http://127.0.0.1:$DEMO_PORT$r" || true
    sleep 1
  done
}

# ---------------------------------------------------------------------------------------------
log "--- run A: file sink ---"
FILE_FINDINGS="$OUT/findings-file-mode.jsonl"
rm -f "$FILE_FINDINGS"
mk_config "$OUT/iast-file.yml" \
  "    findingFile: $FILE_FINDINGS"
start_demo "$OUT/iast-file.yml" "$OUT/run-a.log" || { stop_demo; exit 1; }
drive_routes
stop_demo
# The file drainer is off the request path; wait for the tail to land, then read it.
for _ in $(seq 1 30); do
  a=$(wc -l <"$FILE_FINDINGS" 2>/dev/null | tr -d ' '); b=$(sleep 1; wc -l <"$FILE_FINDINGS" 2>/dev/null | tr -d ' ')
  [ -n "$a" ] && [ "$a" = "$b" ] && break
done
[ -f "$FILE_FINDINGS" ] || { log "run A wrote no findings file"; exit 1; }
N_A=$(wc -l <"$FILE_FINDINGS" | tr -d ' ')
record "run A: $N_A finding line(s), $OUT/findings-file-mode.jsonl"
jq -r '.ruleId' "$FILE_FINDINGS" | sort | uniq -c | sed 's/^/  A /' >>"$OUT/assertions.txt"
# The console keys findings by sha256(ruleId|sink|className|methodName|line|source), so the
# comparable agent-side number is the distinct tuple, not the line count.
jq -r '[.ruleId,.sink,.className,.methodName,(.line|tostring),.source]|join("|")' "$FILE_FINDINGS" \
  | sort -u >"$OUT/file-tuples.txt"
N_A_DISTINCT=$(wc -l <"$OUT/file-tuples.txt" | tr -d ' ')
record "run A: $N_A_DISTINCT distinct fingerprint tuple(s)"

# ---------------------------------------------------------------------------------------------
log "--- run B: console sink ---"
mk_config "$OUT/iast-remote.yml" \
  "    findingUrl: $BASE/api/v1/agent/ingest" \
  "    findingToken: $AGENT_KEY" \
  "    spoolFile: $ROOT/$OUT/spool.txt"
chmod 600 "$OUT/iast-remote.yml"
LAST_SEEN_BEFORE=$(sql "select coalesce(last_seen_at::text,'') from agent where id=$AGENT_ID;")
record "agent last_seen_at before run B: ${LAST_SEEN_BEFORE:-<null>}"

start_demo "$OUT/iast-remote.yml" "$OUT/run-b.log" || { stop_demo; exit 1; }
drive_routes
# The collector flushes once a second and the console's pipeline is asynchronous; wait until
# the console's own counters stop moving.
prev=""
for _ in $(seq 1 60); do
  cur=$(sql "select coalesce(sum(seen_count),0) from finding where project_id=$PROJECT_ID;")
  [ -n "$prev" ] && [ "$cur" = "$prev" ] && break
  prev=$cur; sleep 2
done
# The heartbeat runs every 20s; give it one full period so last_seen is a heartbeat, not the
# ingest that already touched the agent.
for _ in $(seq 1 30); do
  seen=$(sql "select coalesce(last_seen_at::text,'') from agent where id=$AGENT_ID;")
  [ -n "$seen" ] && [ "$seen" != "$LAST_SEEN_BEFORE" ] && break
  sleep 2
done
stop_demo

# ---------------------------------------------------------------------------------------------
log "--- assertions ---"
SEEN_SUM=$(sql "select coalesce(sum(seen_count),0) from finding where project_id=$PROJECT_ID;")
DISTINCT_DB=$(sql "select count(*) from finding where project_id=$PROJECT_ID;")
INGESTED=$(sql "select ingested_total from agent where id=$AGENT_ID;")
DROPPED=$(sql "select dropped_total from agent where id=$AGENT_ID;")
LAST_SEEN_AFTER=$(sql "select coalesce(last_seen_at::text,'') from agent where id=$AGENT_ID;")
ROUTES_DB=$(sql "select count(*) from api;")

record "console: distinct findings=$DISTINCT_DB, seen_count sum=$SEEN_SUM, agent.ingested_total=$INGESTED"
record "console: agent.dropped_total=$DROPPED, last_seen_at=$LAST_SEEN_AFTER"
record "console: api (route) rows=$ROUTES_DB"

# #2 The two ends agree on what the run produced.
if [ "$N_A_DISTINCT" = "$DISTINCT_DB" ]; then
  log "ok   distinct findings: agent file $N_A_DISTINCT = console $DISTINCT_DB"
else
  fail "distinct findings differ: agent file $N_A_DISTINCT, console $DISTINCT_DB"
fi
jq -r '.ruleId' "$FILE_FINDINGS" | sort -u >"$OUT/ruleids-file.txt"
sql "select distinct rule_id from finding where project_id=$PROJECT_ID order by 1;" \
  | tr -d '\r' | sort -u >"$OUT/ruleids-console.txt"
if diff -q "$OUT/ruleids-file.txt" "$OUT/ruleids-console.txt" >/dev/null; then
  log "ok   rule ids match: $(tr '\n' ' ' <"$OUT/ruleids-file.txt")"
else
  fail "rule id sets differ: file [$(tr '\n' ' ' <"$OUT/ruleids-file.txt")] console [$(tr '\n' ' ' <"$OUT/ruleids-console.txt")]"
fi
# The per-rule counts must line up too: same ids with a different multiplicity is not agreement.
# The unit is the fingerprint tuple, not the file line: the warm-up repeats the same tuple on
# purpose, and the console folds duplicates within a batch, so counting lines would compare a
# number with a different number. Distinct tuples per rule is what both ends actually store.
jq -r '[.ruleId,.sink,.className,.methodName,(.line|tostring),.source]|join("|")' "$FILE_FINDINGS" \
  | sort -u | awk -F'|' '{print $1}' | sort | uniq -c | awk '{print $2" "$1}' | sort >"$OUT/counts-file.txt"
sql "select rule_id || ' ' || count(*) from finding where project_id=$PROJECT_ID group by rule_id order by 1;" \
  | tr -d '\r' | sort >"$OUT/counts-console.txt"
if diff -q "$OUT/counts-file.txt" "$OUT/counts-console.txt" >/dev/null; then
  log "ok   per-rule counts match ($(tr '\n' ',' <"$OUT/counts-console.txt"))"
else
  fail "per-rule counts differ; file vs console in $OUT/counts-*.txt"
fi

# #1 The agent was configured to report here, and the console is reachable only on loopback.
if grep -q "exporting findings to console $BASE/api/v1/agent/ingest" "$OUT/run-b.log" 2>/dev/null \
   || grep -q "exporting findings to console" "$OUT/run-b.log" 2>/dev/null; then
  log "ok   agent exports to $BASE/api/v1/agent/ingest (run-b log)"
else
  fail "agent's run-b log does not show a remote export"
fi
if grep -qiE "console answered HTTP|failed to post|Connection refused" "$OUT/run-b.log"; then
  fail "the agent logged a failed POST: $(grep -iE 'console answered HTTP|failed to post|Connection refused' "$OUT/run-b.log" | head -2 | tr '\n' ' ')"
else
  log "ok   no failed POST in the agent log"
fi

# #3 The heartbeat moved the agent row, and nothing had to be dropped.
if [ -n "${LAST_SEEN_AFTER:-}" ] && [ "$LAST_SEEN_AFTER" != "${LAST_SEEN_BEFORE:-}" ]; then
  log "ok   agent last_seen_at moved: ${LAST_SEEN_BEFORE:-<null>} -> $LAST_SEEN_AFTER"
else
  fail "agent last_seen_at did not move (${LAST_SEEN_BEFORE:-<null>} -> ${LAST_SEEN_AFTER:-<null>})"
fi
if [ "${DROPPED:-x}" = "0" ]; then
  log "ok   agent.dropped_total=0"
else
  fail "agent.dropped_total=$DROPPED (the agent lost findings)"
fi
if [ "${INGESTED:-0}" -gt 0 ] 2>/dev/null; then
  log "ok   agent.ingested_total=$INGESTED"
else
  fail "agent.ingested_total is not positive ($INGESTED)"
fi
if [ -s "$OUT/spool.txt" ]; then
  fail "the spool file is non-empty: the agent had to spill, so a POST did not land"
else
  log "ok   spool file empty (no spill)"
fi
if [ "${ROUTES_DB:-0}" -gt 0 ] 2>/dev/null; then
  log "ok   route reports landed: $ROUTES_DB api row(s)"
else
  fail "no api rows: the route reporter did not reach the console"
fi

# What a human should be able to see, captured before the throwaway database goes away.
sql "select rule_id, severity, sink, seen_count, status from finding where project_id=$PROJECT_ID order by rule_id;" \
  >>"$OUT/assertions.txt" 2>/dev/null

log "--- summary ---"
if [ "$failures" -ne 0 ]; then
  log "FAILED with $failures assertion(s); artifacts in $OUT/"
  exit 1
fi
log "all assertions passed"
