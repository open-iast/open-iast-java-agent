#!/usr/bin/env bash
# End-to-end: console-managed cut-points, the hot reload, and the 304 short-circuit.
#
#   bash scripts/ci/console-e2e-hooks.sh            # throwaway postgres + console + one demo run
#   KEEP_PG=1 bash scripts/ci/console-e2e-hooks.sh  # leave the database up for inspection
#
# One demo run under the agent, reported straight to a real console. That is all this needs:
# the hook sync and the collector's console sink are independent (both point at the same
# console), so the settled `finding` table is the judgement of the whole loop — cut-point pulled
# from the console, woven by the base, sink judged by the product, finding posted back.
#
# What it asserts, in order:
#
#   1. the startup pull over the wire: the console holds one disabled rule, so the agent applies
#      0 rules at its version and the route it would cover produces no finding of that kind;
#   2. enabling the rule makes the agent register the cut-point on the next timer tick, and a
#      finding of a kind no rule pack can produce appears in the console, with the console's own
#      counters moved and nothing dropped or spooled;
#   3. a pull presenting the version it already holds gets 304 and no body, and the agent applies
#      nothing more (exactly one registration across all ticks);
#   4. disabling the rule again withdraws the cut-point, and the finding stops being produced;
#   5. deleting the rule (a tombstone the console simply stops sending) leaves it withdrawn.
#
# The finding kind used here, `custom-hook-probe`, belongs to no rule pack and no base sink, so a
# row carrying it can only have been produced by the console-managed cut-point. Two wire quirks
# this script also records (they are the contract, not this run's assertions):
#
#   * a rule's `attributes` are the product's half (sink kind, positions, description). The rule id
#     and severity a finding is reported under come from the collector's sink-kind table, not from
#     `attributes.ruleId` / `attributes.severity`, which a rule author may expect to win;
#   * the console's project version is the maximum per-rule version, not a project counter, so two
#     rules edited into the same version number share one ETag. If the maximum does not move, the
#     edit is never delivered (a later edit that does move it delivers both).
set -uo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD
CONSOLE_ROOT=${CONSOLE_ROOT:-$HOME/github/open-iast/open-iast-console}
CONSOLE_JAR="$CONSOLE_ROOT/backend/target/open-iast-console.jar"
OUT="target/console-e2e-hooks"
mkdir -p "$OUT"
rm -f "$OUT/agent-key" "$OUT/assertions.txt" "$OUT/spool.txt"
: >"$OUT/assertions.txt"

STAMP=$(date +%s)
PG_CONTAINER=${PG_CONTAINER:-"oia-hooks-pg-$STAMP"}
PG_PORT=${PG_PORT:-0}
CONSOLE_PORT=${CONSOLE_PORT:-0}
DEMO_PORT=${DEMO_PORT:-0}
CONSOLE_PID=""
failures=0

free_port() {
  python3 -c 'import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}

log() { printf '[hooks-e2e] %s\n' "$*" | tee -a "$OUT/assertions.txt"; }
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
# Host networking with `-c port=`: this host's default docker bridge has gone missing (containers
# that predate it still run, new ones on bridge do not), and a loopback port is all the run needs.
docker run -d --name "$PG_CONTAINER" --network host \
  -e POSTGRES_DB=open_iast_console -e POSTGRES_USER=openiast -e POSTGRES_PASSWORD=openiast \
  postgres:16-alpine -c port="$PG_PORT" >/dev/null || { log "could not start postgres"; exit 1; }
ready=0
for _ in $(seq 1 90); do
  docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -p "$PG_PORT" -U openiast -d open_iast_console >/dev/null 2>&1 && { ready=1; break; }
  sleep 1
done
[ "$ready" = 1 ] || { log "postgres did not become ready"; exit 1; }
# Host networking means the server listens on the chosen port, not on the image's default 5432.
sql() { docker exec "$PG_CONTAINER" psql -h 127.0.0.1 -p "$PG_PORT" -U openiast -d open_iast_console -tAc "$1" | tr -d '\r'; }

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

# No interface but loopback may carry the console. The JVM reports a loopback bind in the
# IPv4-mapped form, so the test is on the bound address, not on a spelling of it.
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

# The bootstrap password is printed once, to the log, on a fresh database; it is never echoed.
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

# call <method> <path> [json-body] — the console's management API, as the signed-in admin.
call() {
  python3 - "$BASE" "$TOKEN" "$@" <<'PY'
import sys, urllib.request, urllib.error
base, token, method, path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
body = sys.argv[5] if len(sys.argv) > 5 else None
data = body.encode() if body is not None else None
req = urllib.request.Request(base + path, data=data, method=method,
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
try:
    print(urllib.request.urlopen(req, timeout=30).read().decode())
except urllib.error.HTTPError as e:
    print("HTTP %s %s" % (e.code, e.read().decode()), file=sys.stderr)
    sys.exit(1)
PY
}

PROJECT_ID=$(call POST /api/v1/projects \
  "{\"key\":\"hooks-$STAMP\",\"name\":\"hooks e2e $STAMP\"}" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
[ -n "$PROJECT_ID" ] || { log "project creation returned no id"; exit 1; }
record "project id=$PROJECT_ID key=hooks-$STAMP"

umask 077
python3 - "$BASE" "$TOKEN" "$PROJECT_ID" "$OUT/agent-key" <<'PY'
import json, sys, urllib.request
base, token, project, path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
req = urllib.request.Request(base + "/api/v1/agents",
    data=json.dumps({"name": "hooks-agent", "projectId": int(project)}).encode(),
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + token}, method="POST")
open(path, "w").write(json.load(urllib.request.urlopen(req, timeout=30)).get("rawKey", ""))
PY
chmod 600 "$OUT/agent-key" 2>/dev/null
AGENT_KEY=$(cat "$OUT/agent-key" 2>/dev/null)
[ -n "$AGENT_KEY" ] || { log "no agent key issued"; exit 1; }
log "ok   agent key issued: len=${#AGENT_KEY} prefix=${AGENT_KEY:0:5}…"

AGENT_ID=$(sql "select id from agent where project_id=$PROJECT_ID order by id desc limit 1;")
record "agent id=$AGENT_ID"

# The pull endpoint as the agent sees it, with the ETag the agent would send. Prints
# "<status> <bytes>" so a 200 can be read and a 304 can be told from it.
pull() {  # pull <if-none-match or empty>
  python3 - "$BASE" "$OUT/agent-key" "$1" <<'PY'
import sys, urllib.request, urllib.error
base, keyfile, tag = sys.argv[1], sys.argv[2], sys.argv[3]
headers = {"Authorization": "Bearer " + open(keyfile).read().strip()}
if tag:
    headers["If-None-Match"] = tag
req = urllib.request.Request(base + "/api/v1/agent/hooks", headers=headers)
try:
    r = urllib.request.urlopen(req, timeout=15)
    print(r.status, len(r.read()))
except urllib.error.HTTPError as e:
    print(e.code, len(e.read()))
PY
}

# ---------------------------------------------------------------------------------------------
# One rule, edited in place. `kind` is the base's join-point kind; `pointcut` is the base's
# expression (there); `attributes` are the product's grading half (what); `adviceMode` picks the
# product interceptor. `enabled=false` is the console's draft: a rule saved but not deployed.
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

# The demo's unsanitised query method: the sink a console cut-point can reach without reusing any
# pointcut the rule pack already owns.
FIND_USER='execution(* com.example.openiast.demo.Database.findUser(..))'
ROUTE_SEARCH='/search?q=1%27%20OR%20%271%27%3D%271'

log "--- the cut-point, created disabled: a draft the console must not deliver ---"
CREATED=$(call POST "/api/v1/projects/$PROJECT_ID/hooks" "$(hook_body 'probe-find-user' "$FIND_USER" false)")
[ -n "$CREATED" ] || { log "hook creation failed"; exit 1; }
HOOK_ID=$(jget "$CREATED" id)
V_DRAFT=$(jget "$CREATED" version)
record "hook id=$HOOK_ID at version $V_DRAFT, enabled=false"
record "pull without If-None-Match: $(pull "")"

# ---------------------------------------------------------------------------------------------
log "--- staging plugins (run-demo.sh builds) ---"
ls agent/target/open-iast-agent-0.1.0.jar collector/target/open-iast-collector-0.1.0.jar \
   triage/target/open-iast-triage-0.1.0.jar >/dev/null 2>&1 \
  || mvn -o -q -Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.2.0 \
       -DskipTests package || { log "build failed"; exit 1; }

# The demo config: console-managed cut-points plus the console sink, so one run exercises the
# pull→weave→judge→post loop end to end. The key lands in this file (mode 600) and nowhere in an
# echoed command line; the run only ever reports its length.
mk_config() {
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
        # The pull period this run asserts against; the product default is 30s.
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
mk_config "$OUT/iast-hooks.yml"
chmod 600 "$OUT/iast-hooks.yml"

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
  # Warm-up: the weaving agent's late sweep and JIT make the first requests slow and the first
  # findings late, which would otherwise be charged to the asserted steps below.
  for _ in 1 2 3; do
    curl -sS -m 15 -o /dev/null "http://127.0.0.1:$DEMO_PORT$ROUTE_SEARCH" || true
    curl -sS -m 15 -o /dev/null "http://127.0.0.1:$DEMO_PORT/greet?name=%3Cscript%3E" || true
  done
  sleep 2
}

hit() { curl -sS -m 10 -o /dev/null "http://127.0.0.1:$DEMO_PORT$1" || true; }
# /search reaches Database.findUser, which is the method both pointcuts select.
hit_search() { hit "$ROUTE_SEARCH"; }

# probe_rows: the console's rows for this project and this run's own finding kind, as
# "0" (no row yet) or "<rows>|<seen>". psql separates a select's columns with '|', so the two
# counts are read back by splitting on it — never by splitting on whitespace, which leaves the
# pair glued together and makes every comparison below silently false.
probe_rows() {
  local pair
  pair=$(sql "select count(*), coalesce(sum(seen_count),0) from finding
              where project_id=$PROJECT_ID and sink='custom-hook-probe';" | head -1)
  case "$pair" in
    *'|'*) echo "$pair" ;;
    *)     echo "0" ;;   # a select with no rows prints nothing at all
  esac
}

wait_rows() {  # wait_rows <min-rows> <seconds> — how long the console took to hold them
  local want=$1 limit=$2 started=$SECONDS rows
  while [ $((SECONDS - started)) -lt "$limit" ]; do
    rows=$(probe_rows); rows=${rows%%|*}
    [ "$rows" -ge "$want" ] 2>/dev/null && { echo $((SECONDS - started)); return 0; }
    sleep 1
  done
  echo $((SECONDS - started)); return 1
}

wait_log() {  # wait_log <pattern> <seconds> — how long the agent log took to carry it
  local pattern=$1 limit=$2 started=$SECONDS
  while [ $((SECONDS - started)) -lt "$limit" ]; do
    grep -qE "$pattern" "$OUT/demo.log" 2>/dev/null && { echo $((SECONDS - started)); return 0; }
    sleep 1
  done
  echo $((SECONDS - started)); return 1
}

log "--- the demo under the agent: console-managed cut-points, console sink ---"
start_demo "$OUT/iast-hooks.yml" "$OUT/demo.log" || { stop_demo; exit 1; }

# The startup pull is the one pull whose 304-vs-200 is deterministic — the agent holds no ETag
# yet — and it registers nothing, because the only rule the console holds is a draft.
if grep -q "console hooks: first pull applied 0 change(s), 0 rule(s) active at version $V_DRAFT" "$OUT/demo.log"; then
  log "ok   startup pull applied 0 rule(s) at version $V_DRAFT (the draft was not delivered)"
else
  fail "startup pull is not the expected 'applied 0 change(s) … at version $V_DRAFT': $(grep -h 'console hooks' "$OUT/demo.log" | head -2 | tr '\n' ' ')"
fi
if grep -q "console hooks: first pull failed" "$OUT/demo.log"; then
  fail "the first pull failed: $(grep -h 'console hooks' "$OUT/demo.log" | head -2 | tr '\n' ' ')"
fi

hit_search; hit_search; sleep 3
ROWS_DRAFT=$(probe_rows); ROWS_DRAFT=${ROWS_DRAFT%%|*}
if [ "${ROWS_DRAFT:-x}" = "0" ]; then
  log "ok   the draft cut-point is not in the woven app: $(probe_rows) rows/seen for custom-hook-probe"
else
  fail "the draft cut-point already produced findings: $(probe_rows)"
fi
record "rule-pack sql findings in the console meanwhile: $(sql "select count(*) from finding where project_id=$PROJECT_ID and rule_id='sql-injection';")"

# ---------------------------------------------------------------------------------------------
log "--- enable the rule: the agent registers it on the next pull ---"
ENABLED=$(call PUT "/api/v1/projects/$PROJECT_ID/hooks/$HOOK_ID" "$(hook_body 'probe-find-user' "$FIND_USER" true)")
V_ENABLED=$(jget "$ENABLED" version)
record "rule enabled at version $V_ENABLED"
elapsed=$(wait_log "Registered interceptor: open-iast-console-hook-$HOOK_ID" 60); got=$?
if [ $got = 0 ]; then
  log "ok   the agent registered open-iast-console-hook-$HOOK_ID ${elapsed}s after the edit (period 5s)"
else
  fail "the agent never registered open-iast-console-hook-$HOOK_ID: $(grep -h 'console-hook' "$OUT/demo.log" | head -3 | tr '\n' ' ')"
fi
if grep -q "console hooks: pull applied 1 change(s), 1 rule(s) active at version $V_ENABLED" "$OUT/demo.log"; then
  log "ok   the pull after the edit logged 'pull applied 1 change(s), 1 rule(s) active at version $V_ENABLED'"
else
  fail "no pull line for version $V_ENABLED: $(grep -h 'console hooks' "$OUT/demo.log" | tail -2 | tr '\n' ' ')"
fi

hit_search
elapsed=$(wait_rows 1 60); got=$?
if [ $got = 0 ]; then
  log "ok   the new cut-point reported into the console ${elapsed}s later: $(probe_rows) rows/seen"
else
  fail "the new cut-point never reached the console; rows/seen: $(probe_rows)"
fi
record "console row: $(sql "select rule_id||' | '||severity||' | '||sink||' | '||coalesce(uri,'-')||' | '||coalesce(class_name,'-')||' | '||coalesce(line_number::text,'-') from finding where project_id=$PROJECT_ID and sink='custom-hook-probe' order by id limit 1;")"
SEEN_BEFORE=$(probe_rows); SEEN_BEFORE=${SEEN_BEFORE#*|}
hit_search; sleep 3
SEEN_AFTER=$(probe_rows); SEEN_AFTER=${SEEN_AFTER#*|}
if [ -n "${SEEN_AFTER:-}" ] && [ "${SEEN_AFTER:-0}" -gt "${SEEN_BEFORE:-0}" ] 2>/dev/null; then
  log "ok   the reporting path is the normal one: seen_count advanced $SEEN_BEFORE -> $SEEN_AFTER on a repeat request"
else
  fail "the console's seen_count did not advance ($SEEN_BEFORE -> $SEEN_AFTER): the repeat request did not report"
fi

# ---------------------------------------------------------------------------------------------
log "--- the pull contract: the version the agent holds answers 304 ---"
read -r ST_CURRENT BYTES_CURRENT <<<"$(pull "hooks-v$V_ENABLED")"
read -r ST_STALE BYTES_STALE <<<"$(pull "hooks-v1")"
record "pull If-None-Match hooks-v$V_ENABLED -> HTTP $ST_CURRENT ($BYTES_CURRENT bytes); hooks-v1 -> HTTP $ST_STALE ($BYTES_STALE bytes)"
if [ "$ST_CURRENT" = "304" ] && [ "$BYTES_CURRENT" = "0" ]; then
  log "ok   a pull presenting the current version gets 304 and no body"
else
  fail "the current-version pull answered HTTP $ST_CURRENT with $BYTES_CURRENT bytes (expected 304/0)"
fi
if [ "$ST_STALE" = "200" ] && [ "$BYTES_STALE" -gt 0 ]; then
  log "ok   a stale tag still gets the full list (HTTP $ST_STALE, $BYTES_STALE bytes)"
else
  fail "the stale-tag pull answered HTTP $ST_STALE with $BYTES_STALE bytes (expected 200/>0)"
fi
# Many ticks have elapsed by now, all 304s. One registration is the proof that the 304 path
# really skips the apply; a re-apply on every tick would register again (and log it).
REGISTRATIONS=$(grep -c "Registered interceptor: open-iast-console-hook-$HOOK_ID" "$OUT/demo.log")
if [ "${REGISTRATIONS:-0}" = "1" ]; then
  log "ok   exactly one registration across all ticks so far (304 ticks re-applied nothing)"
else
  fail "the rule was registered ${REGISTRATIONS:-0} times; the 304 short-circuit did not hold"
fi

# ---------------------------------------------------------------------------------------------
log "--- disable the rule: the cut-point is withdrawn, the finding stops ---"
DISABLED=$(call PUT "/api/v1/projects/$PROJECT_ID/hooks/$HOOK_ID" "$(hook_body 'probe-find-user' "$FIND_USER" false)")
V_OFF=$(jget "$DISABLED" version)
record "rule switched to enabled=false at version $V_OFF"
elapsed=$(wait_log "Unregistered interceptor: open-iast-console-hook-$HOOK_ID" 60); got=$?
if [ $got = 0 ]; then
  log "ok   the agent withdrew the cut-point ${elapsed}s after the disable"
else
  fail "the cut-point was never withdrawn: $(grep -h 'console-hook' "$OUT/demo.log" | tail -2 | tr '\n' ' ')"
fi
if grep -q "console hooks: pull applied 1 change(s), 0 rule(s) active at version $V_OFF" "$OUT/demo.log"; then
  log "ok   the pull after the disable logged 0 rules active at version $V_OFF"
else
  fail "no pull line for the disable at version $V_OFF: $(grep -h 'console hooks' "$OUT/demo.log" | tail -2 | tr '\n' ' ')"
fi
SILENT_BEFORE=$(probe_rows)
hit_search; hit_search; sleep 3
SILENT_AFTER=$(probe_rows)
if [ "$SILENT_BEFORE" = "$SILENT_AFTER" ]; then
  log "ok   the withdrawn cut-point is silent: rows/seen stayed '$SILENT_AFTER'"
else
  fail "the withdrawn cut-point still reports: rows/seen '$SILENT_BEFORE' -> '$SILENT_AFTER'"
fi

# ---------------------------------------------------------------------------------------------
log "--- delete the rule: a tombstone, and it stays gone ---"
call DELETE "/api/v1/projects/$PROJECT_ID/hooks/$HOOK_ID" >/dev/null
V_DELETED=$(sql "select version from hook_rule where id=$HOOK_ID;")
ENABLED_ROW=$(sql "select enabled from hook_rule where id=$HOOK_ID;")
record "rule deleted: version $V_DELETED, enabled=$ENABLED_ROW (the console's tombstone)"
hit_search; sleep 4
STILL_WITHDRAWN=$(grep -c "Registered interceptor: open-iast-console-hook-$HOOK_ID" "$OUT/demo.log")
if [ "${STILL_WITHDRAWN:-0}" = "1" ]; then
  log "ok   no later tick re-registered it (registrations still 1 after the delete)"
else
  fail "the deleted rule was registered ${STILL_WITHDRAWN:-0} times: it came back"
fi
read -r ST_DELETED BYTES_DELETED <<<"$(pull "hooks-v$V_DELETED")"
if [ "$ST_DELETED" = "304" ]; then
  log "ok   after the delete the current tag answers 304 and the rule list is not even sent"
else
  fail "after the delete the current tag answered HTTP $ST_DELETED ($BYTES_DELETED bytes)"
fi

# ---------------------------------------------------------------------------------------------
log "--- the console's pipeline counters, which the findings above moved ---"
INGESTED=$(sql "select ingested_total from agent where id=$AGENT_ID;")
DROPPED=$(sql "select dropped_total from agent where id=$AGENT_ID;")
LAST_SEEN=$(sql "select coalesce(last_seen_at::text,'') from agent where id=$AGENT_ID;")
record "agent: ingested_total=$INGESTED dropped_total=$DROPPED last_seen_at=${LAST_SEEN:-<null>}"
if [ "${INGESTED:-0}" -gt 0 ] 2>/dev/null; then
  log "ok   agent.ingested_total=$INGESTED (the posted findings were counted)"
else
  fail "agent.ingested_total is not positive ($INGESTED)"
fi
if [ "${DROPPED:-x}" = "0" ]; then
  log "ok   agent.dropped_total=0"
else
  fail "agent.dropped_total=$DROPPED (the console rejected part of the batch)"
fi
if [ -s "$OUT/spool.txt" ]; then
  fail "the spool file is non-empty: a POST failed and the finding had to be spilled"
else
  log "ok   spool file empty (no spill)"
fi
if grep -qiE "console answered HTTP|failed to post|Connection refused" "$OUT/demo.log"; then
  fail "the agent logged a failed POST: $(grep -iE 'console answered HTTP|failed to post|Connection refused' "$OUT/demo.log" | head -2 | tr '\n' ' ')"
else
  log "ok   no failed POST in the agent log"
fi
if grep -q "console hooks: first pull failed" "$OUT/demo.log"; then
  fail "a pull failed during the run"
else
  log "ok   no failed pull during the run ($(grep -c 'console hooks: pull applied' "$OUT/demo.log") applying pull(s) of $(grep -c 'console hooks: first pull' "$OUT/demo.log") start(s))"
fi

# The wire quirks this run learned, recorded for the report (not assertions).
record "--- recorded for the report ---"
record "attributes.ruleId is not a grading input: the row above carries rule_id='custom-hook-probe' and severity=MEDIUM from the collector's sink-kind table, while attributes said severity=LOW"
record "the client sends no If-None-Match on its first pull (etag is null), so every agent start pays one 200"
record "the console's version is max(per-rule version): two edits into the same number share an ETag, and the maximum must move for either to be delivered"

# What a human should be able to see, captured before the throwaway database goes away.
sql "select id, rule_id, severity, sink, coalesce(uri,'-'), seen_count, status from finding where project_id=$PROJECT_ID order by id;" \
  >>"$OUT/assertions.txt" 2>/dev/null
grep -h "console hooks" "$OUT/demo.log" | sed 's/^/  log /' >>"$OUT/assertions.txt" 2>/dev/null

log "--- summary ---"
if [ "$failures" -ne 0 ]; then
  log "FAILED with $failures assertion(s); artifacts in $OUT/"
  exit 1
fi
log "all assertions passed"
