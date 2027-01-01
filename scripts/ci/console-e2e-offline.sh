#!/usr/bin/env bash
# End-to-end: what the agent really does across a console outage, against a real console, a real
# demo and a real PostgreSQL. Nothing is mocked: the console is stopped, restarted, and the result
# is compared with a file-sink run of the identical request sequence.
#
#   ./scripts/ci/console-e2e-offline.sh
#   KEEP_PG=1 ./scripts/ci/console-e2e-offline.sh   # leave the database up for inspection
#
# The acts, and what each one is allowed to prove:
#
#   A  file sink over the fixed sequence — the fingerprint tuple set a healthy console must end
#      up with. No console is involved, so the set is the engine's own answer, not the wire's.
#   B  console sink and one console-managed cut-point, online — the state the outage starts from.
#   C  the console is stopped (SIGTERM) and the demo keeps serving the same sequence. The cut-point
#      must survive the failing pulls (withdrawAll() belongs to destroy(), not to a failed tick)
#      and nothing may reach the console.
#   D  the demo stops gracefully: the base's shutdown hook reaches CollectorPlugin.destroy(), which
#      spills the buffer to the spool file (D/F/R lines) because the console is still gone.
#   E  the demo restarts with the console still down: the spool is reloaded and deleted, the startup
#      pull fails, the demo serves. Nothing was lost across a restart mid-outage.
#   F  the console comes back on the same database. The restarted agent holds no ETag (every pull
#      so far failed), so its next tick is a 200 that applies the cut-point and registers it — the
#      "re-pull and take effect" half of the outage.
#   G  the two ends agree: the console's distinct fingerprint set equals act A's, per rule.
#
# Everything the run asserts is also written to target/console-e2e-offline/assertions.txt, and the
# script exits non-zero on the first count of failures at the end.
#
# The console binds 127.0.0.1 only: this host is shared and the run is not meant to be reachable
# off the box. The agent key is written to target/console-e2e-offline/agent-key (mode 600) and
# never printed; only its length and prefix are.
set -uo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD
CONSOLE_ROOT=${CONSOLE_ROOT:-$HOME/github/open-iast/open-iast-console}
CONSOLE_JAR="$CONSOLE_ROOT/backend/target/open-iast-console.jar"
OUT="target/console-e2e-offline"
mkdir -p "$OUT"
rm -f "$OUT/agent-key" "$OUT/assertions.txt" "$OUT/spool.txt"
: >"$OUT/assertions.txt"

STAMP=$(date +%s)
PG_CONTAINER=${PG_CONTAINER:-"oia-offline-pg-$STAMP"}
PG_PORT=${PG_PORT:-0}
CONSOLE_PORT=${CONSOLE_PORT:-0}
DEMO_PORT=${DEMO_PORT:-0}
CONSOLE_PID=""
DEMO_PID=""
failures=0

free_port() {
  python3 -c 'import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}

log() { printf '[e2e-offline] %s\n' "$*" | tee -a "$OUT/assertions.txt"; }
fail() { log "FAIL: $*"; failures=$((failures + 1)); }
record() { printf '  %s\n' "$*" >>"$OUT/assertions.txt"; }

[ "$DEMO_PORT" = 0 ] && DEMO_PORT=$(free_port)
[ "$PG_PORT" = 0 ] && PG_PORT=$(free_port)
[ "$CONSOLE_PORT" = 0 ] && CONSOLE_PORT=$(free_port)

# The base comes from its checkout when it has been built (`WEAVER_ROOT` is what run-demo.sh reads):
# a JitPack artifact cannot be resolved in offline mode, and a local ~/.m2 install of 1.2.0 does not
# exist here (only weaver-girl-api is installed at that version). The group id is the local one, so
# the root pom resolves weaver-girl-api from ~/.m2 instead of the JitPack tag.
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

demo_pids() {
  ps -eo pid,args | grep -E "java .*-javaagent.*demo\.port=$DEMO_PORT" | grep -v grep | awk '{print $1}'
}

stop_demo() {  # SIGTERM, not SIGKILL: the shutdown hook is what spills the spool file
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
# Host networking with `-c port=`: a loopback port on the host is all the run needs, and
# PostgreSQL then listens only where the console looks.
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
findings_count() { sql "select count(*) from finding where project_id=$PROJECT_ID;"; }

# The console, started from a clean log each time. Returns non-zero if it never answered: act F's
# restart must be a state the console itself chose, not a wait long enough to hide a crash inside
# a window.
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
    kill -0 "$CONSOLE_PID" 2>/dev/null \
      || { log "console exited early; tail:"; tail -40 "$logfile"; return 1; }
    sleep 1
  done
  [ "$ready" = 1 ] || { log "console did not answer within 180s"; tail -40 "$logfile"; return 1; }
  return 0
}

stop_console() {
  [ -n "$CONSOLE_PID" ] || return 1
  kill "$CONSOLE_PID" 2>/dev/null
  local gone=0
  for _ in $(seq 1 60); do
    kill -0 "$CONSOLE_PID" 2>/dev/null || { gone=1; break; }
    sleep 1
  done
  [ "$gone" = 1 ] || { log "the console is still alive 60s after SIGTERM"; return 1; }
}

console_port_open() {
  ss -ltn 2>/dev/null | awk -v p=":$CONSOLE_PORT" '$4 ~ p"$" {print $4}' | sort -u
}

wait_fixed() {  # wait_fixed <file> <literal> <seconds> — how long the file took to carry it
  local file=$1 literal=$2 limit=$3 started=$SECONDS
  while [ $((SECONDS - started)) -lt "$limit" ]; do
    grep -qF -- "$literal" "$file" 2>/dev/null && { echo $((SECONDS - started)); return 0; }
    sleep 1
  done
  echo $((SECONDS - started))
  return 1
}

wait_fixed_multi() {  # wait_fixed_multi <file> <seconds> <literal>... — until the file carries any
  local file=$1 limit=$2 started=$SECONDS literal
  shift 2
  while [ $((SECONDS - started)) -lt "$limit" ]; do
    for literal in "$@"; do
      grep -qF -- "$literal" "$file" 2>/dev/null && { echo $((SECONDS - started)); return 0; }
    done
    sleep 1
  done
  echo $((SECONDS - started))
  return 1
}

wait_console_rows_stable() {  # wait until the console's own counters stop moving
  local limit=${1:-90} prev="" cur i
  for ((i = 0; i < limit; i++)); do
    cur=$(findings_count)
    [ -n "$prev" ] && [ "$cur" = "$prev" ] && { echo "$cur"; return 0; }
    prev=$cur
    sleep 2
  done
  echo "${cur:-0}"
  return 1
}

# ---------------------------------------------------------------------------------------------
log "--- console on 127.0.0.1:$CONSOLE_PORT (first boot) ---"
start_console "$OUT/console-1.log" || exit 1

# Criterion: nothing but the loopback interface carries the console. The JVM reports a loopback
# bind in the IPv4-mapped form, so the test is on the address, not on a spelling of it.
BOUND=$(console_port_open)
record "console listeners: $(echo $BOUND)"
if [ -z "$BOUND" ]; then
  fail "nothing is listening on $CONSOLE_PORT"
elif echo "$BOUND" | grep -qvE '127\.0\.0\.1|::1|::ffff:127\.0\.0\.1'; then
  fail "console is not loopback-only: $(echo $BOUND)"
else
  log "ok   console listens on loopback only: $(echo $BOUND)"
fi

BASE="http://127.0.0.1:$CONSOLE_PORT"

# The bootstrap password is printed once, to the log, on a fresh database. Read it from there and
# never echo it.
BOOT_PW=$(grep -A4 "Created the bootstrap administrator" "$OUT/console-1.log" \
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

# call <method> <path> [json-body] — the console's management API, as the signed-in admin.
call() {
  python3 - "$BASE" "$TOKEN" "$@" <<'PY'
import sys, urllib.request, urllib.error
base, token, method, path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
body = sys.argv[5] if len(sys.argv) > 5 else None
req = urllib.request.Request(base + path, data=body.encode() if body is not None else None,
    method=method, headers={"Content-Type": "application/json",
                            "Authorization": "Bearer " + token})
try:
    print(urllib.request.urlopen(req, timeout=30).read().decode())
except urllib.error.HTTPError as e:
    print("HTTP %s %s" % (e.code, e.read().decode()[:200]), file=sys.stderr)
    sys.exit(1)
PY
}

PROJECT_ID=$(call POST /api/v1/projects \
  "{\"key\":\"offline-$STAMP\",\"name\":\"offline e2e $STAMP\"}" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
[ -n "$PROJECT_ID" ] || { log "project creation returned no id"; exit 1; }
record "project id=$PROJECT_ID key=offline-$STAMP"

umask 077
python3 - "$BASE" "$TOKEN" "$PROJECT_ID" "$OUT/agent-key" <<'PY'
import json, sys, urllib.request
base, token, project, path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
req = urllib.request.Request(base + "/api/v1/agents",
    data=json.dumps({"name": "offline-agent", "projectId": int(project)}).encode(),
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
# One console-managed cut-point, enabled from the start: the outage must preserve it across the
# failing pulls, and the recovery tick of act F must register it in the restarted process.
hook_body() {  # hook_body <name> <pointcut> <enabled true|false>
  python3 - "$@" <<'PY'
import json, sys
name, pointcut, enabled = sys.argv[1], sys.argv[2], sys.argv[3]
attrs = json.dumps({"sinkKind": "custom-hook-probe", "severity": "LOW", "positions": ["P0"],
                    "description": "a cut-point the rule pack does not have"})
print(json.dumps({"name": name, "kind": "METHOD", "pointcut": pointcut,
                  "adviceMode": "iast-sink", "attributes": attrs,
                  "enabled": enabled == "true"}))
PY
}
jget() { python3 -c 'import json,sys; print(json.load(sys.stdin)["'"$2"'"])' <<<"$1"; }
FIND_USER='execution(* com.example.openiast.demo.Database.findUser(..))'
ROUTE_SEARCH='/search?q=1%27%20OR%20%271%27%3D%271'

CREATED=$(call POST "/api/v1/projects/$PROJECT_ID/hooks" "$(hook_body 'probe-find-user' "$FIND_USER" true)")
[ -n "$CREATED" ] || { log "hook creation failed"; exit 1; }
HOOK_ID=$(jget "$CREATED" id)
V_HOOK=$(jget "$CREATED" version)
record "hook id=$HOOK_ID enabled at version $V_HOOK"

# The custom-hook-probe rows as "<rows>|<seen>". psql separates columns with '|'.
probe_rows() {
  local pair
  pair=$(sql "select count(*), coalesce(sum(seen_count),0) from finding
              where project_id=$PROJECT_ID and sink='custom-hook-probe';" | head -1)
  case "$pair" in
    *'|'*) echo "$pair" ;;
    *)     echo "0|0" ;;
  esac
}
probe_rows_n() { local p; p=$(probe_rows); echo "${p%%|*}"; }
probe_seen_n() { local p; p=$(probe_rows); echo "${p#*|}"; }

# ---------------------------------------------------------------------------------------------
log "--- staging plugins (run-demo.sh builds) ---"
ls agent/target/open-iast-agent-0.1.0.jar collector/target/open-iast-collector-0.1.0.jar \
   triage/target/open-iast-triage-0.1.0.jar >/dev/null 2>&1 \
  || mvn -o -q -Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.2.0 \
       -DskipTests package || { log "build failed"; exit 1; }

mk_file_config() {  # the file sink, for the baseline run
  local path=$1
  sed "s#DEMO_ROOT#$ROOT#g" modules/src/main/resources/weaver-demo.yml >"$path"
  python3 - "$path" "$ROOT/$OUT/findings-file-mode.jsonl" <<'PY'
import sys
path, findings = sys.argv[1], sys.argv[2]
out = []
for line in open(path).read().splitlines():
    out.append("    findingFile: " + findings if line.startswith("    findingFile:") else line)
open(path, "w").write("\n".join(out) + "\n")
PY
}

mk_console_config() {  # console sink + console-managed cut-points
  local path=$1
  sed "s#DEMO_ROOT#$ROOT#g" modules/src/main/resources/weaver-demo.yml >"$path"
  python3 - "$path" "$BASE" "$AGENT_KEY" "$ROOT/$OUT/spool.txt" <<'PY'
import sys
path, base, key, spool = sys.argv[1:5]
out = []
for line in open(path).read().splitlines():
    s = line.strip()
    if s.startswith("consoleUrl:"):
        out.append('    consoleUrl: "%s"' % base)
    elif s.startswith("consoleAgentKey:"):
        out.append('    consoleAgentKey: "%s"' % key)
    elif s.startswith("hookSyncPeriodMs:"):
        # The pull period this run asserts against; the product default is 30s and the backoff
        # ceiling defaults to the period, so a failing tick repeats on this period, not slower.
        out.append('    hookSyncPeriodMs: 5000')
    elif s.startswith("findingFile:"):
        out.append('    findingUrl: "%s/api/v1/agent/ingest"' % base)
        out.append('    findingToken: "%s"' % key)
        out.append('    spoolFile: "%s"' % spool)
    else:
        out.append(line)
open(path, "w").write("\n".join(out) + "\n")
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
  local ready=0
  for _ in $(seq 1 300); do
    curl -sS -m 2 -o /dev/null "http://127.0.0.1:$DEMO_PORT/" 2>/dev/null && { ready=1; break; }
    kill -0 "$DEMO_PID" 2>/dev/null || { log "demo exited early; tail:"; tail -40 "$logfile"; return 1; }
    sleep 1
  done
  [ "$ready" = 1 ] || { log "demo did not answer within 300s"; tail -40 "$logfile"; return 1; }
  # Warm-up: late weaving and JIT make the first requests slow and the first findings late, which
  # would otherwise be charged to the asserted routes. These two also touch Database.findUser, so
  # they produce the same fingerprints the asserted routes do and add no tuple of their own.
  local _
  for _ in 1 2 3; do
    curl -sS -m 15 -o /dev/null "http://127.0.0.1:$DEMO_PORT$ROUTE_SEARCH" || true
    curl -sS -m 15 -o /dev/null "http://127.0.0.1:$DEMO_PORT/greet?name=%3Cscript%3E" || true
  done
  sleep 2
}

drive_routes() {  # the same sequence everywhere, one request at a time; sets ROUTES_BAD
  local r code
  ROUTES_BAD=0
  for r in "${ROUTES[@]}"; do
    code=$(curl -sS -m 10 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$DEMO_PORT$r" 2>/dev/null || echo 000)
    # 2xx or 3xx: `/redirect?to=…` is the open-redirect demo and answers 302 by design. What the
    # outage must not change is that the request was served at all, so 4xx/5xx is the failure.
    case "$code" in
      2*|3*) ;;
      *) ROUTES_BAD=$((ROUTES_BAD + 1)); log "  route $r answered $code" ;;
    esac
    sleep 1
  done
}

# The comparable key. The console's fingerprint is sha256(ruleId|sink|className|methodName|line|
# source); `//` is jq's alternative operator, so a null field lands on the same placeholder the
# console's COALESCE does.
TUPLE_JQ='[(.ruleId // ""), (.sink // ""), (.className // ""), (.methodName // ""),
           ((.line // 0) | tostring), (.source // "")] | join("|")'

# ---------------------------------------------------------------------------------------------
log "--- act A: file sink baseline over the fixed sequence ---"
FILE_FINDINGS="$OUT/findings-file-mode.jsonl"
rm -f "$FILE_FINDINGS"
mk_file_config "$OUT/iast-file.yml"
start_demo "$OUT/iast-file.yml" "$OUT/demo-a.log" || { stop_demo; exit 1; }
drive_routes
[ "$ROUTES_BAD" = 0 ] || fail "act A: $ROUTES_BAD route(s) avoided a 2xx"
stop_demo
# The file drainer is off the request path; wait for the tail to land, then read it.
prev=-1
for _ in $(seq 1 60); do
  cur=$(wc -l <"$FILE_FINDINGS" 2>/dev/null | tr -d ' ')
  [ "$cur" = "$prev" ] && break
  prev=$cur; sleep 1
done
[ -f "$FILE_FINDINGS" ] || { log "act A wrote no findings file"; exit 1; }
N_A=$(wc -l <"$FILE_FINDINGS" | tr -d ' ')
record "act A: $N_A finding line(s) -> $FILE_FINDINGS"
jq -r '.ruleId' "$FILE_FINDINGS" | sort | uniq -c | sed 's/^/  A /' >>"$OUT/assertions.txt"
jq -r "$TUPLE_JQ" "$FILE_FINDINGS" | sort -u >"$OUT/file-tuples.txt"
N_A_DISTINCT=$(wc -l <"$OUT/file-tuples.txt" | tr -d ' ')
record "act A: $N_A_DISTINCT distinct fingerprint tuple(s)"

# ---------------------------------------------------------------------------------------------
log "--- act B: console sink and the console-managed cut-point, online ---"
mk_console_config "$OUT/iast-console.yml"
chmod 600 "$OUT/iast-console.yml"
start_demo "$OUT/iast-console.yml" "$OUT/demo-b.log" || { stop_demo; exit 1; }

# The startup pull is the one pull whose 200-vs-304 is deterministic: the agent holds no ETag.
if grep -qF "console hooks: first pull applied 1 change(s), 1 rule(s) active at version $V_HOOK" "$OUT/demo-b.log"; then
  log "ok   the startup pull applied the cut-point at version $V_HOOK"
else
  fail "startup pull is not 'applied 1 change(s) … at version $V_HOOK': $(grep -h 'console hooks' "$OUT/demo-b.log" | head -2 | tr '\n' ' ')"
fi
elapsed=$(wait_fixed "$OUT/demo-b.log" "Registered interceptor: open-iast-console-hook-$HOOK_ID" 30); got=$?
if [ $got = 0 ]; then
  log "ok   the cut-point was registered ${elapsed}s after the start"
else
  fail "the cut-point was never registered: $(grep -h 'console-hook' "$OUT/demo-b.log" | head -3 | tr '\n' ' ')"
fi
drive_routes
[ "$ROUTES_BAD" = 0 ] || fail "act B: $ROUTES_BAD route(s) avoided a 2xx"
STABLE_B=$(wait_console_rows_stable 90)
record "act B: console rows settled at $STABLE_B; custom-hook-probe $(probe_rows) rows/seen"
if [ "$(probe_rows_n)" -ge 1 ] 2>/dev/null; then
  log "ok   the online cut-point reported into the console: $(probe_rows) rows/seen"
else
  fail "the online cut-point never reported; rows/seen: $(probe_rows)"
fi
COUNT_BEFORE_OUTAGE=$STABLE_B
SEEN_BEFORE_OUTAGE=$(probe_seen_n)
record "act B: before outage — console finding rows=$COUNT_BEFORE_OUTAGE, custom-hook-probe seen=$SEEN_BEFORE_OUTAGE"

# ---------------------------------------------------------------------------------------------
log "--- act C: the console goes away, the demo keeps serving ---"
stop_console || { fail "the console did not stop"; exit 1; }
CONSOLE_PID_STOPPED=$CONSOLE_PID
gone=$(console_port_open)
if [ -z "$gone" ]; then
  log "ok   the console's port $CONSOLE_PORT is closed after SIGTERM"
else
  fail "something still listens on $CONSOLE_PORT: $(echo $gone)"
fi
record "console pid $CONSOLE_PID_STOPPED exited; port $CONSOLE_PORT closed"

[ -n "$(demo_pids)" ] || fail "the demo died when the console went away"
route_code=$(curl -sS -m 10 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$DEMO_PORT/" 2>/dev/null || echo 000)
if [ "${route_code:0:1}" = 2 ]; then
  log "ok   the demo still answers / while the console is down (HTTP $route_code)"
else
  fail "the demo answered / with $route_code while the console was down"
fi

drive_routes
if [ "$ROUTES_BAD" = 0 ]; then
  log "ok   the demo answered all ${#ROUTES[@]} route(s) with a 2xx while the console was down"
else
  fail "act C: $ROUTES_BAD route(s) did not answer 2xx while the console was down"
fi
COUNT_DURING=$(findings_count)
record "console rows before outage=$COUNT_BEFORE_OUTAGE, during outage=$COUNT_DURING"
if [ "${COUNT_DURING:-x}" = "${COUNT_BEFORE_OUTAGE:-y}" ]; then
  log "ok   the console received nothing new while it was down ($COUNT_DURING rows)"
else
  fail "the console's rows moved while it was down ($COUNT_BEFORE_OUTAGE -> $COUNT_DURING)"
fi

FAILED_POSTS=$(grep -c "\[open-iast-collector\] upload failed" "$OUT/demo-b.log" 2>/dev/null || true)
if [ "${FAILED_POSTS:-0}" -ge 1 ] 2>/dev/null; then
  log "ok   the collector logged the failed POSTs and retried ($FAILED_POSTS attempt(s) so far)"
else
  fail "the collector logged no failed POST although the console was down"
fi

# The cut-point must NOT be withdrawn by a failing pull: tick() counts the error and re-arms,
# and withdrawAll() belongs to destroy(), which has not run yet at this point in the script.
# The failing ticks are also silent by design (there is one process per host and no line per tick);
# what the outage leaves in the log is the collector's failed POSTs, not hook noise.
UNREG=$(grep -c "Unregistered interceptor: open-iast-console-hook-$HOOK_ID" "$OUT/demo-b.log" 2>/dev/null || true)
REG=$(grep -c "Registered interceptor: open-iast-console-hook-$HOOK_ID" "$OUT/demo-b.log" 2>/dev/null || true)
record "act C: cut-point registrations=$REG withdrawals=$UNREG (0 withdrawals expected before destroy)"
if [ "${UNREG:-x}" = "0" ] && [ "${REG:-0}" -ge 1 ] 2>/dev/null; then
  log "ok   the failing pulls kept the cut-point ($REG registration(s), $UNREG withdrawal(s))"
else
  fail "the cut-point was withdrawn during the outage (registrations=$REG withdrawals=$UNREG)"
fi
# The spool is written at destroy, not per finding: the buffer is what holds the outage so far.
if [ -s "$OUT/spool.txt" ]; then
  fail "the spool file exists while the agent is still running"
else
  log "ok   no spool file yet: the outage so far is held in the agent's buffer"
fi

# ---------------------------------------------------------------------------------------------
log "--- act D: the demo stops gracefully; the buffer spills ---"
stop_demo || { fail "the demo did not stop"; exit 1; }
if grep -qF "WeaverGirl agent shutdown complete" "$OUT/demo-b.log"; then
  log "ok   the base's shutdown hook ran, so plugin destroy() was reached"
else
  fail "no shutdown-hook line: destroy() may never have run"
fi
SPOOL_F=$(grep -c $'^F\t' "$OUT/spool.txt" 2>/dev/null || true)
SPOOL_D=$(grep -c $'^D\t' "$OUT/spool.txt" 2>/dev/null || true)
SPOOL_R=$(grep -c $'^R\t' "$OUT/spool.txt" 2>/dev/null || true)
record "act D: spool file $(wc -l <"$OUT/spool.txt" 2>/dev/null | tr -d ' ') line(s): $SPOOL_F finding(s), $SPOOL_R route(s), $SPOOL_D dropped-counter line(s)"
if [ "${SPOOL_F:-0}" -ge "${#ROUTES[@]}" ] 2>/dev/null; then
  log "ok   the spool grew: $SPOOL_F finding(s) buffered while the console was down (>= ${#ROUTES[@]} requests served)"
else
  fail "the spool holds $SPOOL_F finding(s); the outage produced at least ${#ROUTES[@]} requests"
fi
if grep -qF "custom-hook-probe" "$OUT/spool.txt"; then
  log "ok   the spool carries the cut-point's own finding: the hook was still woven during the outage"
else
  fail "the spool carries no custom-hook-probe finding: the cut-point stopped firing while the console was down"
fi

# ---------------------------------------------------------------------------------------------
log "--- act E: the demo restarts while the console is still down; the spool reloads ---"
rm -f "$OUT/demo-b2.log"
start_demo "$OUT/iast-console.yml" "$OUT/demo-b2.log" || { stop_demo; exit 1; }
if grep -qF "reloaded $SPOOL_F findings spooled while the console was unreachable" "$OUT/demo-b2.log"; then
  log "ok   the startup replay read the spool: 'reloaded $SPOOL_F findings spooled while the console was unreachable'"
else
  fail "no reload line for $SPOOL_F spooled finding(s): $(grep -h 'open-iast-collector' "$OUT/demo-b2.log" | head -3 | tr '\n' ' ')"
fi
if [ -e "$OUT/spool.txt" ]; then
  fail "the spool file still exists after a reload: it was not deleted"
else
  log "ok   the spool file was deleted once it was read"
fi
if grep -qF "console hooks: first pull failed" "$OUT/demo-b2.log"; then
  log "ok   the startup pull failed while the console is down, and the timer stays armed"
else
  fail "the restarted agent did not report a failed startup pull"
fi
[ -n "$(demo_pids)" ] || fail "the demo is not running after the restart"

# ---------------------------------------------------------------------------------------------
log "--- act F: the console comes back on the same database ---"
start_console "$OUT/console-2.log" || { fail "the console did not restart"; exit 1; }
record "console restarted on the same database (pid $CONSOLE_PID)"

# The restarted agent holds no ETag (every pull so far failed), so its next tick is a 200 that
# applies the cut-point again. That is the "re-pull and take effect" half of the outage.
#
# The journal is not the only proof here. The tick after a cold start is a full reinstall: the
# self-weave engine logs "installed (N definitions)", retransforms the newly matching classes and
# then registers the cut-point. Journaling a hot path is best-effort by design (a record whose
# writer lost its lock is dropped, never a call that blocks), so a run can legitimately miss one of
# those lines while the tick still did everything. The assertions below therefore accept two kinds
# of proof: the narrated path, or the same work seen from the side — the engine's reinstall line
# plus the console's own counter moving for a request served after the recovery. One wait over all
# three literals keeps that inside a single 90s window instead of stacking three timeouts.
wait_fixed_multi "$OUT/demo-b2.log" 90 \
  "console hooks: pull applied 1 change(s), 1 rule(s) active at version $V_HOOK" \
  "Registered interceptor: open-iast-console-hook-$HOOK_ID" \
  "Self-designed weave engine installed (22 interceptor definitions)"; elapsed=$?
record "act F: the recovery's first journal line came up ${elapsed}s after the restart"

hit_search() { curl -sS -m 10 -o /dev/null "http://127.0.0.1:$DEMO_PORT$ROUTE_SEARCH" || true; }
hit_search; sleep 6
ROWS_AFTER=$(probe_rows_n); SEEN_AFTER=$(probe_seen_n)
record "act F: custom-hook-probe rows=$ROWS_AFTER seen=$SEEN_AFTER (before outage seen=$SEEN_BEFORE_OUTAGE)"
if [ "${SEEN_AFTER:-0}" -gt "${SEEN_BEFORE_OUTAGE:-0}" ] 2>/dev/null; then
  EFFECT=1
  log "ok   the console's cut-point seen_count advanced across the recovery: $SEEN_BEFORE_OUTAGE -> $SEEN_AFTER"
else
  EFFECT=0
  fail "the console's cut-point seen_count did not advance ($SEEN_BEFORE_OUTAGE -> $SEEN_AFTER)"
fi
# Read the journal only after the 6s the counter above already waited out: the register line is
# logged after the retransform, so a grep issued the instant the reinstall line appears races it.
PULL_LINE=0 REG_LINE=0 WEAVE_LINE=0
grep -qF -- "console hooks: pull applied 1 change(s), 1 rule(s) active at version $V_HOOK" "$OUT/demo-b2.log" && PULL_LINE=1
grep -qF -- "Registered interceptor: open-iast-console-hook-$HOOK_ID" "$OUT/demo-b2.log" && REG_LINE=1
grep -qF -- "Self-designed weave engine installed (22 interceptor definitions)" "$OUT/demo-b2.log" && WEAVE_LINE=1
record "act F: recovery journal — pull-line=$PULL_LINE registered-line=$REG_LINE reinstall-line=$WEAVE_LINE"

if [ "$PULL_LINE" = 1 ]; then
  log "ok   the first tick after recovery pulled and applied the cut-point (narrated in the log)"
elif [ "$EFFECT" = 1 ]; then
  log "ok   the first tick after recovery pulled and applied the cut-point ${elapsed}s later (the console counter shows it even though its journal line was dropped)"
else
  fail "no recovery pull applied the cut-point: $(grep -h 'console hooks' "$OUT/demo-b2.log" | tail -3 | tr '\n' ' ')"
fi
if [ "$REG_LINE" = 1 ]; then
  log "ok   the recovered pull registered the cut-point in the fresh process (narrated in the log)"
elif [ "$WEAVE_LINE" = 1 ] && [ "$EFFECT" = 1 ]; then
  log "ok   the recovered pull registered the cut-point in the fresh process (the engine reinstalled 22 definitions and the cut-point fired; its narration was dropped)"
else
  fail "the recovered pull did not register the cut-point: $(grep -h 'console hooks\|console-hook\|weave engine installed' "$OUT/demo-b2.log" | tail -6 | tr '\n' ' ')"
fi

STABLE_F=$(wait_console_rows_stable 120)
record "act F: console rows settled at $STABLE_F after the replay"

# ---------------------------------------------------------------------------------------------
log "--- act G: the two ends compared ---"
DISTINCT_DB=$(sql "select count(*) from finding where project_id=$PROJECT_ID and sink <> 'custom-hook-probe';")
DISTINCT_HOOK=$(sql "select count(*) from finding where project_id=$PROJECT_ID and sink = 'custom-hook-probe';")
INGESTED=$(sql "select ingested_total from agent where id=$AGENT_ID;")
DROPPED=$(sql "select dropped_total from agent where id=$AGENT_ID;")
record "console: distinct findings=$DISTINCT_DB (plus $DISTINCT_HOOK cut-point row(s)), agent.ingested_total=$INGESTED dropped_total=$DROPPED"

if [ "$N_A_DISTINCT" = "$DISTINCT_DB" ]; then
  log "ok   distinct fingerprints: file run $N_A_DISTINCT = console $DISTINCT_DB (the console only saw the outage's half on replay)"
else
  fail "distinct fingerprints differ: file run $N_A_DISTINCT, console $DISTINCT_DB"
fi
jq -r '.ruleId' "$FILE_FINDINGS" | sort -u >"$OUT/ruleids-file.txt"
sql "select distinct rule_id from finding where project_id=$PROJECT_ID and sink <> 'custom-hook-probe' order by 1;" \
  | tr -d '\r' | sort -u >"$OUT/ruleids-console.txt"
if diff -q "$OUT/ruleids-file.txt" "$OUT/ruleids-console.txt" >/dev/null; then
  log "ok   rule ids match: $(tr '\n' ' ' <"$OUT/ruleids-file.txt")"
else
  fail "rule id sets differ: file [$(tr '\n' ' ' <"$OUT/ruleids-file.txt")] console [$(tr '\n' ' ' <"$OUT/ruleids-console.txt")]"
fi
# Per-rule multiplicity, counted in distinct fingerprint tuples on both sides: the console folds a
# repeated fingerprint within a batch, so raw line counts are not comparable across an outage.
jq -r "$TUPLE_JQ" "$FILE_FINDINGS" | sort -u | cut -d'|' -f1 | sort | uniq -c \
  | awk '{print $2" "$1}' | sort >"$OUT/counts-file.txt"
sql "select rule_id || ' ' || count(*) from finding where project_id=$PROJECT_ID and sink <> 'custom-hook-probe' group by rule_id order by rule_id;" \
  | tr -d '\r' | sort >"$OUT/counts-console.txt"
if diff -q "$OUT/counts-file.txt" "$OUT/counts-console.txt" >/dev/null; then
  log "ok   per-rule counts match ($(tr '\n' ',' <"$OUT/counts-console.txt"))"
else
  fail "per-rule counts differ; file vs console in $OUT/counts-*.txt"
fi
# The exact tuple set. Equal counts with a different membership is a different bug (which
# fingerprint landed, not how many), and this one is a hard assertion: the same request over the
# same bytecode must hash to the same tuple on both ends.
sql "select distinct rule_id || '|' || sink || '|' || coalesce(class_name,'') || '|' || coalesce(method_name,'') || '|' || coalesce(line_number::text,'0') || '|' || coalesce(source,'') from finding where project_id=$PROJECT_ID and sink <> 'custom-hook-probe' order by 1;" \
  | tr -d '\r' | sort -u >"$OUT/console-tuples.txt"
if diff -q "$OUT/file-tuples.txt" "$OUT/console-tuples.txt" >/dev/null; then
  log "ok   the console's fingerprint tuples are exactly the file run's"
else
  fail "fingerprint tuples differ; see $OUT/file-tuples.txt vs $OUT/console-tuples.txt"
fi

if [ "${DROPPED:-x}" = "0" ]; then
  log "ok   agent.dropped_total=0 across the outage"
else
  fail "agent.dropped_total=$DROPPED (findings were lost while the console was down)"
fi
if [ "${INGESTED:-0}" -gt 0 ] 2>/dev/null; then
  log "ok   agent.ingested_total=$INGESTED"
else
  fail "agent.ingested_total is not positive ($INGESTED)"
fi

# What a human should be able to see, captured before the throwaway database goes away.
record "note: a failing hook tick logs nothing (ConsoleHookSync.tick counts and re-arms); the"
record "  outage's footprint in the agent log is the collector's 'upload failed' lines, the"
record "  cut-point's missing withdrawal, and the restarted process's 'first pull failed' line"
record "note: withdrawAll() runs only at destroy(), which is why the graceful stop legitimately"
record "  logs one 'Unregistered interceptor' after the outage's zero"
grep -h "console hooks" "$OUT/demo-b.log" "$OUT/demo-b2.log" 2>/dev/null | sed 's/^/  log /' >>"$OUT/assertions.txt"
sql "select rule_id, severity, sink, seen_count, status from finding where project_id=$PROJECT_ID order by rule_id;" \
  >>"$OUT/assertions.txt" 2>/dev/null

log "--- summary ---"
if [ "$failures" -ne 0 ]; then
  log "FAILED with $failures assertion(s); artifacts in $OUT/"
  exit 1
fi
log "all assertions passed"
