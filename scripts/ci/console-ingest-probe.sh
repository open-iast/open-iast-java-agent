#!/usr/bin/env bash
#
# console-ingest-probe.sh — how far one console instance actually gets on the ingest path.
#
# The sibling script `hooks-load-probe.sh` measures the pull and the heartbeat. This one measures
# the third endpoint a fleet pounds — `POST /api/v1/agent/ingest` — because that is the one that
# also writes. Its shape is the agent's: one POST per second per agent, up to 500 findings in a
# batch, no client-side throttle, a console that drops what its queue cannot hold.
#
# It answers two questions a capacity table needs and cannot get by reading code:
#
#   1. How much request rate one instance sustains on the acceptance path, and where the tail is.
#   2. How much database work that costs. The accept path is documented as write-free, so
#      whatever shows up per request there is the design's real floor (auth lookup, liveness
#      bookkeeping), not the findings themselves — findings are the sink's write, counted apart.
#
# It starts nothing new: the throwaway postgres and the console jar are exactly what
# `console-e2e.sh` starts, on loopback ports picked by the kernel. Nothing but 127.0.0.1 is
# bound, nothing outlives the run; the bootstrap password is read from the console's own log and
# never printed, and no agent key is ever echoed (only its length).
#
# usage: bash scripts/ci/console-ingest-probe.sh
#   CONSOLE_JAR   path to the built console jar (default: the console checkout's target/)
#   THREADS       concurrent posting threads (default 8) — one per concurrent agent
#   SECONDS_RUN   wall clock of the load (default 15)
#   FINDINGS      findings per batch (default 20; the agent's ceiling is 500)
#   PROBE_UNIQUE  1 (default) = every POST carries fresh fingerprints, so the sink inserts each
#                finding — what a real fleet mostly sends. 0 = every POST repeats one fingerprint,
#                so the sink takes the dedupe path and only bumps seen_count: the cheap extreme.
#   KEEP_PG=1     keep the throwaway postgres afterwards
#
# Prints: request count, QPS, p50/p95/p99/max, errors, findings delivered, DB commits per request
# (all of them, sink included) and commits per finding.
set -uo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD
CONSOLE_ROOT=${CONSOLE_ROOT:-$HOME/github/open-iast/open-iast-console}
CONSOLE_JAR=${CONSOLE_JAR:-$CONSOLE_ROOT/backend/target/open-iast-console.jar}
OUT="target/console-ingest-probe"
mkdir -p "$OUT"
rm -f "$OUT/readings.txt" "$OUT/latencies.txt" "$OUT/agent-key"
THREADS=${THREADS:-8}
SECONDS_RUN=${SECONDS_RUN:-15}
FINDINGS=${FINDINGS:-20}
PROBE_UNIQUE=${PROBE_UNIQUE:-1}

STAMP=$(date +%s)
PG_CONTAINER=${PG_CONTAINER:-"oia-ingest-pg-$STAMP"}
PG_PORT=${PG_PORT:-0}
CONSOLE_PORT=${CONSOLE_PORT:-0}
CONSOLE_PID=""

free_port() {
  python3 -c 'import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}
[ "$PG_PORT" = 0 ] && PG_PORT=$(free_port)
[ "$CONSOLE_PORT" = 0 ] && CONSOLE_PORT=$(free_port)
BASE="http://127.0.0.1:$CONSOLE_PORT"

log() { printf '[ingest-probe] %s\n' "$*" | tee -a "$OUT/probe.txt"; }
record() { printf '%s\n' "$*" >>"$OUT/probe.txt"; }

cleanup() {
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
# Host networking with `-c port=`, same reason as console-e2e.sh: the host's default bridge is
# gone here, and a loopback port is all this run needs anyway.
docker run -d --name "$PG_CONTAINER" --network host \
  -e POSTGRES_DB=open_iast_console -e POSTGRES_USER=openiast -e POSTGRES_PASSWORD=openiast \
  postgres:16-alpine -c port="$PG_PORT" >/dev/null || { log "could not start postgres"; exit 1; }
ready=0
for _ in $(seq 1 90); do
  docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -p "$PG_PORT" -U openiast -d open_iast_console >/dev/null 2>&1 && { ready=1; break; }
  sleep 1
done
[ "$ready" = 1 ] || { log "postgres did not become ready"; exit 1; }

sql() { docker exec "$PG_CONTAINER" psql -h 127.0.0.1 -p "$PG_PORT" -U openiast -d open_iast_console -tAc "$1"; }

# ---------------------------------------------------------------------------------------------
log "--- console on 127.0.0.1:$CONSOLE_PORT ---"
OPEN_IAST_DB_URL="jdbc:postgresql://127.0.0.1:${PG_PORT}/open_iast_console" \
OPEN_IAST_DB_USER=openiast \
OPEN_IAST_DB_PASSWORD=openiast \
OPEN_IAST_EMAIL_ENABLED=false \
OPEN_IAST_COOKIE_SECURE=false \
OPEN_IAST_PUBLIC_URL="$BASE" \
java -Xmx900m -jar "$CONSOLE_JAR" \
  --server.port="$CONSOLE_PORT" --server.address=127.0.0.1 \
  >"$OUT/console.log" 2>&1 &
CONSOLE_PID=$!
ready=0
for _ in $(seq 1 180); do
  curl -sS -m 2 -o /dev/null "$BASE/api/v1/agent/ping" 2>/dev/null && { ready=1; break; }
  kill -0 "$CONSOLE_PID" 2>/dev/null || { log "console exited early; tail:"; tail -40 "$OUT/console.log"; exit 1; }
  sleep 1
done
[ "$ready" = 1 ] || { log "console did not answer within 180s"; tail -40 "$OUT/console.log"; exit 1; }

# The same criterion the e2e run asserts: nothing but loopback carries this console. A JVM
# reports a loopback bind in the IPv4-mapped form, so the test is on the address, not its spelling.
BOUND=$(ss -ltn 2>/dev/null | awk -v p=":$CONSOLE_PORT" '$4 ~ p {print $4}' | sort -u)
record "console listeners: $(echo $BOUND)"
if [ -z "$BOUND" ]; then
  log "nothing is listening on $CONSOLE_PORT"; exit 1
elif echo "$BOUND" | grep -qvE '127\.0\.0\.1|::1|::ffff:127\.0\.0\.1'; then
  log "console is not loopback-only: $(echo $BOUND)"; exit 1
else
  log "ok   console listens on loopback only: $(echo $BOUND)"
fi

# Printed once, to the log, on a fresh database. Read it there; it is never echoed here.
BOOT_PW=$(grep -A4 "Created the bootstrap administrator" "$OUT/console.log" \
  | grep -oE "password:.*" | head -1 | sed 's/password: //' | tr -d '\r ')
[ -n "${BOOT_PW:-}" ] || { log "no bootstrap password in the first-boot log"; exit 1; }
record "bootstrap password read from log, length ${#BOOT_PW}"

# One project and $THREADS agents, one key each: the fleet this probe stands in for has distinct
# keys, so none of the measurement is a shared warm auth cache.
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

if [ "$THREADS" -gt 10 ]; then
  # A fresh tenant is capped at 10 agents and the console has no API to raise it; this is a
  # throwaway database, so the row is edited directly and the probe says it did.
  sql "update tenant set max_agents=$THREADS;" >/dev/null || { log "could not raise the agent cap"; exit 1; }
  log "ok   agent cap raised to $THREADS for this throwaway tenant"
fi

umask 077
python3 - "$BASE" "$TOKEN" "$STAMP" "$OUT/agent-key" "$THREADS" <<'PY' >"$OUT/setup.txt" 2>&1 || { cat "$OUT/setup.txt"; exit 1; }
import json, sys, urllib.request
base, token, stamp, keyfile, count = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])

def post(path, body):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + token}, method="POST")
    return json.load(urllib.request.urlopen(req, timeout=30))

project = post("/api/v1/projects", {"key": "ingest-probe-" + stamp, "name": "ingest probe " + stamp})
keys = []
for i in range(count):
    keys.append(post("/api/v1/agents", {"name": "ingest-probe-%d" % i, "projectId": project["id"]})["rawKey"])
open(keyfile, "w").write("\n".join(keys) + "\n")
print("project id=%s, %d agent keys issued" % (project["id"], len(keys)))
PY
chmod 600 "$OUT/agent-key" 2>/dev/null
KEY_COUNT=$(grep -c . "$OUT/agent-key")
[ "$KEY_COUNT" -ge 1 ] || { log "no agent key issued"; cat "$OUT/setup.txt"; exit 1; }
log "ok   $(cat "$OUT/setup.txt")"
PROJECT_ID=$(sed -n 's/.*project id=\([0-9]*\).*/\1/p' "$OUT/setup.txt")

# A finding is priced by what the writer stores per accepted report, not by its size here; the
# body stays small on purpose so the measurement is requests and transactions, not bandwidth.
BODY_FILE=target/console-ingest-probe/body.json
python3 - "$FINDINGS" "$PROBE_UNIQUE" "$BODY_FILE" <<'PY'
import json, sys
n, unique = int(sys.argv[1]), sys.argv[2] == "1"
finding = {
    "fingerprint": "probe-fingerprint", "ruleId": "sql-injection", "severity": "HIGH",
    "sink": "java.sql.Statement#executeQuery", "source": "param:q",
    "argument": "' OR '1'='1", "start": 0, "end": 11,
    "className": "probe.Probe", "methodName": "search", "line": 42,
    "traceId": "probe-trace", "spanId": "probe-span",
    "timestamp": 1767225600000, "truncated": False,
    "entryRoute": "GET /search", "serviceName": "probe",
}
# A template, not the body: fresh fingerprints per POST would make every body 8 KB, so the
# driver fills the placeholder with its own counter instead of re-sending the same bytes.
if unique:
    finding["fingerprint"] = "__FP__"
open(sys.argv[3], "w").write(json.dumps({"batchId": "probe-batch", "findings": [finding] * n}))
PY
BODY_BYTES=$(wc -c <"$BODY_FILE")
BODY=$(cat "$BODY_FILE")
BODY_TEMPLATE=0
[[ "$BODY" == *"__FP__"* ]] && BODY_TEMPLATE=1

Q_BEFORE=$(sql "select sum(xact_commit) from pg_stat_database where datname='open_iast_console';")
SECONDS_START=$(date +%s.%N)

# Each thread keeps one keep-alive connection, like an agent, and waits for its 200 before the
# next POST: a batch's outcome is what the agent waits for, so the loop measures that, not fire-
# and-forget throughput.
python3 -I - "$BASE" "$OUT/agent-key" "$BODY_FILE" "$BODY_TEMPLATE" "$THREADS" "$SECONDS_RUN" "$OUT/latencies.txt" <<'PY' >"$OUT/readings.txt" 2>&1 || { cat "$OUT/readings.txt"; exit 1; }
import http.client, sys, threading, time, urllib.parse
base, keyfile, bodyfile, template, threads, seconds, outfile = sys.argv[1:8]
body = open(bodyfile).read()
template, threads, seconds = template == "1", int(threads), float(seconds)
host = urllib.parse.urlparse(base)
keys = [line for line in open(keyfile).read().splitlines() if line.strip()]
latencies, errors = [], []
lock = threading.Lock()
counter = [0]
deadline = time.time() + seconds

def next_body():
    # One counter under the lock: every POST in the run gets its own fingerprints, so nothing the
    # sink sees is a repeat of an earlier batch except the argument itself.
    if not template:
        return body
    with lock:
        counter[0] += 1
        return body.replace("__FP__", "probe-fp-%d" % counter[0])

def worker(idx):
    key = keys[idx % len(keys)]
    conn = http.client.HTTPConnection(host.hostname, host.port, timeout=15)
    local = []
    while time.time() < deadline:
        t0 = time.perf_counter()
        try:
            conn.request("POST", "/api/v1/agent/ingest", body=next_body(),
                headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
            resp = conn.getresponse()
            payload = resp.read()
            if resp.status != 200:
                raise RuntimeError("HTTP " + str(resp.status))
            local.append((time.perf_counter() - t0) * 1000.0)
        except Exception as e:  # noqa: BLE001
            try: conn.close()
            except Exception: pass
            conn = http.client.HTTPConnection(host.hostname, host.port, timeout=15)
            # The repr can quote the Authorization header and the body; only the type is safe.
            with lock: errors.append(type(e).__name__)
    with lock:
        latencies.extend(local)
    conn.close()

ts = [threading.Thread(target=worker, args=(i,)) for i in range(threads)]
for t in ts: t.start()
for t in ts: t.join()
latencies.sort()
def pct(p):
    return latencies[min(len(latencies) - 1, int(len(latencies) * p))] if latencies else 0.0
avg = sum(latencies) / max(1, len(latencies))
print("REQ=%d AVG=%.1f P50=%.1f P95=%.1f P99=%.1f MAX=%.1f ERR=%d" % (
    len(latencies), avg, pct(0.50), pct(0.95), pct(0.99),
    latencies[-1] if latencies else 0.0, len(errors)))
if errors:
    print("FIRST_ERROR=%s" % errors[0])
open(outfile, "w").write("REQ=%s ERR=%s\n" % (len(latencies), len(errors)))
PY
READINGS=$(head -1 "$OUT/readings.txt")
REQS=$(sed -n 's/.*REQ=\([0-9]*\).*/\1/p' <<<"$READINGS")
[ -n "$REQS" ] || { log "the load driver produced no readings"; cat "$OUT/readings.txt"; exit 1; }
SECONDS_END=$(date +%s.%N)
ELAPSED=$(python3 -c "print('%.2f' % ($SECONDS_END - $SECONDS_START))")

Q_AFTER=$(sql "select sum(xact_commit) from pg_stat_database where datname='open_iast_console';")
DB_DELTA=$((Q_AFTER - Q_BEFORE))
QPS=$(python3 -c "print('%.1f' % ($REQS / $ELAPSED))")
FINDINGS_SENT=$((REQS * FINDINGS))
DB_PER_REQ=$(python3 -c "print('%.3f' % ($DB_DELTA / max(1, $REQS)))")
DB_PER_FINDING=$(python3 -c "print('%.4f' % ($DB_DELTA / max(1, $FINDINGS_SENT)))")
STORED=$(sql "select count(*) from finding where project_id=${PROJECT_ID:-0};" 2>/dev/null || echo '?')

log "--- readings: POST /api/v1/agent/ingest, $THREADS threads, $FINDINGS findings per batch ---"
log "body bytes per POST: $BODY_BYTES"
log "$READINGS"
log "elapsed ${ELAPSED}s -> $QPS requests/s"
log "findings delivered: $FINDINGS_SENT (accepted requests ${REQS} x $FINDINGS)"
log "db commits delta: $DB_DELTA -> $DB_PER_REQ per request, $DB_PER_FINDING per finding"
log "rows in finding for this project (sink's own writes): ${STORED}"
log "distinct agent keys presented: $KEY_COUNT (a shared cache would be 1)"

# The pull's only sibling in the agent is the auth lookup, so a per-request cost well above one
# commit is the sink working through the queue — true in a steady state like this one — while a
# cost below one commit per request is the design's own share. Both numbers are reported so the
# document can say which is which rather than guess.
exit 0
