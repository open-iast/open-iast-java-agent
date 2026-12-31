#!/usr/bin/env bash
# How much a single console instance can take on the agent pull path, measured, not estimated.
#
#   bash scripts/ci/hooks-load-probe.sh              # default: 4 threads, 15s, 304 path
#   THREADS=16 SECONDS=20 bash scripts/ci/hooks-load-probe.sh
#
# Why it exists: the capacity document (docs/ops/2027-01-01-agent-scale-api-capacity.md) claims
# per-request costs for /api/v1/agent/hooks. Those are claims about the console's code (one key
# lookup, one project check, one enabled-rules select, one version select) and the arithmetic that
# follows is only as good as that claim, so this measures the claim on the same throwaway stack
# the e2e uses: 127.0.0.1 only, nothing exposed.
#
# What it does:
#   * one throwaway postgres (docker, host network, loopback port) + the console jar;
#   * a project, an agent, and one disabled hook rule, so the pull answers 304 at a fixed version
#     (the steady state of a fleet that changed nothing — the load that matters);
#   * THREADS keep-alive connections pulling in a loop for SECONDS, timing every request;
#   * postgres' query counter before/after, which is what the document's DB-per-request number
#     comes from; the agent liveness write is a background batch, so it shows up there too.
#
# Prints: request count, QPS, p50/p99/max, DB queries per request, and the console's heap ceiling.
set -uo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD
CONSOLE_ROOT=${CONSOLE_ROOT:-$HOME/github/open-iast/open-iast-console}
CONSOLE_JAR="$CONSOLE_ROOT/backend/target/open-iast-console.jar"
OUT="target/hooks-load-probe"
mkdir -p "$OUT"
rm -f "$OUT/probe.txt" "$OUT/agent-key"
THREADS=${THREADS:-4}
SECONDS_RUN=${SECONDS_RUN:-15}
# Which agent endpoint to hammer: the pull (/api/v1/agent/hooks) or the heartbeat (/ping).
PROBE_PATH=${PROBE_PATH:-/api/v1/agent/hooks}
# How many distinct agent keys the load presents. One key means one warm auth cache entry (the
# cheapest possible number); a fleet's keys are all distinct, so this is the knob that shows how
# much of the measurement is the key lookup and the liveness write rather than the pull itself.
PROBE_AGENTS=${PROBE_AGENTS:-1}

STAMP=$(date +%s)
PG_CONTAINER=${PG_CONTAINER:-"oia-load-pg-$STAMP"}
PG_PORT=${PG_PORT:-0}
CONSOLE_PORT=${CONSOLE_PORT:-0}
CONSOLE_PID=""

free_port() {
  python3 -c 'import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}

log() { printf '[load-probe] %s\n' "$*" | tee -a "$OUT/probe.txt"; }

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
[ "$PG_PORT" = 0 ] && PG_PORT=$(free_port)
[ "$CONSOLE_PORT" = 0 ] && CONSOLE_PORT=$(free_port)

log "--- postgres + console, loopback only ---"
docker run -d --name "$PG_CONTAINER" --network host \
  -e POSTGRES_DB=open_iast_console -e POSTGRES_USER=openiast -e POSTGRES_PASSWORD=openiast \
  postgres:16-alpine -c port="$PG_PORT" >/dev/null || { log "could not start postgres"; exit 1; }
ready=0
for _ in $(seq 1 90); do
  docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -p "$PG_PORT" -U openiast -d open_iast_console >/dev/null 2>&1 && { ready=1; break; }
  sleep 1
done
[ "$ready" = 1 ] || { log "postgres did not become ready"; exit 1; }
sql() { docker exec "$PG_CONTAINER" psql -h 127.0.0.1 -p "$PG_PORT" -U openiast -d open_iast_console -tAc "$1" | tr -d '\r'; }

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
BASE="http://127.0.0.1:$CONSOLE_PORT"
BOUND=$(ss -ltn 2>/dev/null | awk -v p=":$CONSOLE_PORT" '$4 ~ p {print $4}' | sort -u)
echo "$BOUND" | grep -qvE '127\.0\.0\.1|::1|::ffff:127\.0\.0\.1' \
  && { log "console is not loopback-only: $BOUND"; exit 1; }
log "ok   console on 127.0.0.1:$CONSOLE_PORT (listeners: $BOUND)"

BOOT_PW=$(grep -A4 "Created the bootstrap administrator" "$OUT/console.log" \
  | grep -oE "password:.*" | head -1 | sed 's/password: //' | tr -d '\r ')
[ -n "${BOOT_PW:-}" ] || { log "no bootstrap password in the first-boot log"; exit 1; }

# The console caps agents per tenant (10 on the bootstrap tenant). Raising the cap is how a probe
# gets a fleet-sized set of distinct keys; it is this throwaway database's own row, nothing else.
if [ "$PROBE_AGENTS" -gt 10 ]; then
  sql "update tenant set max_agents=$PROBE_AGENTS;" >/dev/null || { log "could not raise the agent cap"; exit 1; }
  log "ok   agent cap raised to $PROBE_AGENTS for this throwaway tenant"
fi

python3 - "$BASE" "$BOOT_PW" "$OUT/agent-key" "$PROBE_AGENTS" <<'PY' >"$OUT/setup.txt" 2>&1 || { cat "$OUT/setup.txt"; exit 1; }
import json, sys, urllib.request
base, pw, keyfile = sys.argv[1:4]
def call(method, path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    return json.load(urllib.request.urlopen(req, timeout=30))
tok = call("POST", "/api/v1/auth/login",
           {"email": "bootstrap@open-iast.local", "password": pw}).get("accessToken", "")
project = call("POST", "/api/v1/projects", {"key": "load-%s" % __import__("time").time().__int__(),
                                            "name": "load probe"}, tok)
# Every probe agent points at the same project, so the pull they all hammer resolves one enabled
# list and one version — the state a real deployment's agents share. Each agent's own row is what
# the key lookup reads, so they are created separately (one key per real installation, the same as
# the console issues).
PROBE_AGENTS = int(sys.argv[4]) if len(sys.argv) > 4 else 1


def new_agent(name):
    created = call("POST", "/api/v1/agents", {"name": name, "projectId": project["id"]}, tok)
    return created.get("rawKey", "")


keys = [new_agent("load-agent-%d" % i) for i in range(PROBE_AGENTS)]
open(keyfile, "w").write("\n".join(keys))
agent_id = 0
print("project=%d agents=%d" % (project["id"], len(keys)))
PY
chmod 600 "$OUT/agent-key" 2>/dev/null
AGENT_KEY=$(cat "$OUT/agent-key" 2>/dev/null)
[ -n "$AGENT_KEY" ] || { log "no agent key issued"; cat "$OUT/setup.txt"; exit 1; }
log "ok   $(cat "$OUT/setup.txt"), agent key length ${#AGENT_KEY}"

# The version tag the agent would hold; a 304 needs it, and taking it here also proves the
# endpoint answers 200 once before the steady state.
TAG=""
if [ "$PROBE_PATH" = "/api/v1/agent/hooks" ]; then
TAG=$(python3 - "$BASE" "$OUT/agent-key" <<'PY'
import sys, urllib.request
base, keyfile = sys.argv[1:3]
# The first line only: the file holds one key per probe agent, and a header takes one key.
first = open(keyfile).read().splitlines()[0]
req = urllib.request.Request(base + "/api/v1/agent/hooks",
                             headers={"Authorization": "Bearer " + first})
print(urllib.request.urlopen(req, timeout=15).headers.get("ETag", ""))
PY
)
log "ok   first pull answered etag $TAG"
fi

Q_BEFORE=$(sql "select sum(xact_commit) from pg_stat_database where datname='open_iast_console';")
SECONDS_START=$(date +%s.%N)

# One keep-alive connection per thread (http.client reuses the socket, which is what a real agent
# does); each records its own batch of latencies so the percentiles are request-level.
python3 - "$BASE" "$OUT/agent-key" "$TAG" "$THREADS" "$SECONDS_RUN" "$OUT/latencies.txt" "$PROBE_PATH" "$PROBE_AGENTS" <<'PY' >"$OUT/readings.txt" 2>&1 || { cat "$OUT/readings.txt"; exit 1; }
import http.client, sys, threading, time, urllib.parse
base, keyfile, tag, threads, seconds, outfile, path, agents = sys.argv[1:9]
threads, seconds, agents = int(threads), float(seconds), int(agents)
host = urllib.parse.urlparse(base)
all_keys = [line for line in open(keyfile).read().splitlines() if line.strip()]
counts, latencies, errors = [], [], []
lock = threading.Lock()
deadline = time.time() + seconds

def worker(idx):
    # A real installation is one key, and every key's first call misses the 5s auth cache: pinning
    # each thread to its own key is what makes the measured lookup the cold one the fleet pays.
    key = all_keys[idx % len(all_keys)]
    conn = http.client.HTTPConnection(host.hostname, host.port, timeout=10)
    local = []
    n = 0
    while time.time() < deadline:
        t0 = time.perf_counter()
        try:
            headers = {"Authorization": "Bearer " + key}
            if tag:
                headers["If-None-Match"] = tag
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            resp.read()
            local.append((time.perf_counter() - t0) * 1000.0)
            n += 1
        except Exception as e:  # noqa: BLE001
            # A dropped keep-alive socket (server idle timeout, LB) is one failed request; a real
            # agent reconnects, so the loop does too rather than stopping the measurement.
            try: conn.close()
            except Exception: pass
            conn = http.client.HTTPConnection(host.hostname, host.port, timeout=10)
            # The repr can quote the Authorization header; only the type is safe to print.
            with lock: errors.append(type(e).__name__)
    with lock:
        counts.append(n); latencies.extend(local)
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
open(outfile, "w").write(" ".join("%s=%s" % (k, v) for k, v in
    [("REQ", len(latencies)), ("THREADS", threads), ("AVG", "%.1f" % avg),
     ("P50", "%.1f" % pct(0.50)), ("P95", "%.1f" % pct(0.95)), ("P99", "%.1f" % pct(0.99)),
     ("MAX", "%.1f" % (latencies[-1] if latencies else 0.0)), ("ERR", len(errors))]) + "\n")
PY
READINGS=$(head -1 "$OUT/readings.txt")
REQS=$(sed -n 's/.*REQ=\([0-9]*\).*/\1/p' <<<"$READINGS")
AVG_MS=$(sed -n 's/.*AVG=\([0-9.]*\).*/\1/p' <<<"$READINGS")
ERRS=$(sed -n 's/.*ERR=\([0-9]*\).*/\1/p' <<<"$READINGS")
[ -n "$REQS" ] || { log "the load driver produced no readings"; cat "$OUT/readings.txt"; exit 1; }
SECONDS_END=$(date +%s.%N)
ELAPSED=$(python3 -c "print('%.2f' % ($SECONDS_END - $SECONDS_START))")

Q_AFTER=$(sql "select sum(xact_commit) from pg_stat_database where datname='open_iast_console';")
DB_DELTA=$((Q_AFTER - Q_BEFORE))
QPS=$(python3 -c "print('%.1f' % ($REQS / $ELAPSED))")
DB_PER_REQ=$(python3 -c "print('%.3f' % ($DB_DELTA / max(1, $REQS)))")

log "--- readings: $PROBE_PATH ---"
log "$READINGS"
log "elapsed=${ELAPSED}s qps=$QPS db_commits_delta=$DB_DELTA db_commits_per_request=$DB_PER_REQ"
grep -q '^FIRST_ERROR=' "$OUT/readings.txt" && log "$(grep '^FIRST_ERROR=' "$OUT/readings.txt")"
log "distinct agent keys presented: $PROBE_AGENTS (warm cache would be 1)"
log "console heap ceiling: 900m (fixed here); the shipped default is the jar's own -Xmx"
