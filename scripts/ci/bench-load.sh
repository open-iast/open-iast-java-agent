#!/usr/bin/env bash
# Production-usability measurement: ONE Spring fixture binary, three launch modes
# (off / base / on), driven by `ab`. Everything is measured, nothing is estimated.
#
#   ./scripts/ci/bench-load.sh                 # N=20000 requests per route, C=32, 3 paired reps
#   N=5000 C=16 REP=1 ./scripts/ci/bench-load.sh   # a shorter run
#
# What is compared (same class path, same JVM flags, same routes, same driver):
#   off  — `java -cp … SpringDemoApplication` (no -javaagent)
#   base — the same, plus `-javaagent:<base agent>=plugins=<base capabilities only>,taint=true`:
#          the base's weaving + taint engine, with NONE of this product's plugins. The middleware
#          cost a user pays for the platform; it is not this repository's doing.
#   on   — the same as `base`, plus open-iast-agent/collector/triage in the plugin dir: the
#          difference base→on is what THIS product layer costs on top of the platform.
#
# All three processes are ALIVE AT THE SAME TIME and each repetition drives them back to back
# (order rotated every rep), so load drift from the dozens of other agent sessions on this host
# hits every mode alike. A serial design is not honest here: on one real run `off/search` came
# out *faster* than `off/ping` purely from drift. Paired, interleaved reps with a median; `loadavg`
# is recorded so the noise level is visible rather than hidden.
#
# Routes, chosen so the delta can be attributed rather than guessed:
#   /orders/ping            no request data at all: the agent's presence cost (scope open/close),
#                           no taint capture, no sink
#   /orders/safe?id=42      request data bound, taint captured, whitelisted at the sink: the
#                           propagation cost without a finding being written
#   /orders/search?id=…     the attack: finding is written to JSONL on every request, so this
#                           route's delta includes the export path
#
# The long-run half (criterion 3) uses a SMALL HEAP on purpose: -Xmx512m and 20k attack requests
# would OOM a leaking engine, and `jcmd GC.heap_info` (after an explicit GC.run, so "used" is
# retained rather than garbage) before/after quantifies what stayed.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

N=${N:-20000}
C=${C:-32}
REP=${REP:-3}
OUT=${OUT:-target/bench}
MVN_FLAGS=${MVN_FLAGS:--q -o}
WEAVER_GROUP_ID=${WEAVER_GROUP_ID:-io.github.cc11001100}
LONG_N=${LONG_N:-20000}
LONG_XMX=${LONG_XMX:-512m}

mkdir -p "$OUT"
rm -f "$OUT"/*.txt "$OUT"/summary.md "$OUT"/table-rows.md

free_port() {
  python3 -c 'import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}
AGENT_PORT=$(free_port)
OFFLINE_PORT=$(free_port)
BASE_PORT=$(free_port)
# Declared up front so `cleanup` can name it even when the run exits before the long-run half.
LONG_PORT=""

log() { printf '[bench] %s\n' "$*"; }
JDK_BIN=/usr/lib/jvm/java-17-openjdk-amd64/bin
JCMD="$JDK_BIN/jcmd"
pids=()
DISK_SAMPLER=""
trap cleanup EXIT


# The JVM we launched, matched on the exact `-Ddemo.port=<port>` argument token rather than on the
# pattern: dozens of agent sessions run their own java on this machine, and `pgrep -f demo.port=…`
# would happily hand back one of theirs (the summary of a stuck run once measured the wrong process).
pid_for_port() {
  local port=$1 p
  for p in $(pgrep -f -- "-Ddemo.port=$port" 2>/dev/null); do
    if tr '\0' '\n' <"/proc/$p/cmdline" 2>/dev/null | grep -qx -- "-Ddemo.port=$port"; then
      echo "$p"; return 0
    fi
  done
  return 1
}

cleanup() {
  [ -n "${DISK_SAMPLER:-}" ] && kill "$DISK_SAMPLER" 2>/dev/null
  for p in "${pids[@]}"; do
    [ -n "$p" ] && kill "$p" 2>/dev/null
  done
  for port in "$AGENT_PORT" "$OFFLINE_PORT" "$BASE_PORT" "$LONG_PORT"; do
    [ -n "${port:-}" ] && kill "$(pid_for_port "$port")" 2>/dev/null
  done
  return 0
}

# A full volume drops findings while `ab` still reports every request Complete — that is exactly
# how a 25k-line "result" got published once. Refuse to start without room for the JSONL, and
# sample the free space every 2s during the run so the summary can show it never got close.
need_kb=$(( (N * REP + LONG_N) * 2 + 200000 ))
avail_kb=$(df -Pk "$OUT" 2>/dev/null | awk 'NR==2 {print $4}')
if [ "${avail_kb:-0}" -lt "$need_kb" ]; then
  log "ERROR: ${avail_kb:-0} KB free on $OUT, need about ${need_kb} KB for $((N * REP + LONG_N)) finding lines"
  log "Free space first: a full disk silently drops findings and the table below would be a lie."
  exit 1
fi
log "disk preflight: ${avail_kb} KB free, ${need_kb} KB expected"
( while :; do printf '%s %s\n' "$(date +%s)" "$(df -Pk "$OUT" 2>/dev/null | awk 'NR==2 {print $4}')"; sleep 2; done ) \
  >"$OUT/disk-free.txt" 2>/dev/null &
DISK_SAMPLER=$!

wait_ready() {
  local port=$1 budget=$2 i=0
  while [ "$i" -lt "$budget" ]; do
    if curl -sS -m 2 -o /dev/null "http://127.0.0.1:$port/orders/ping" 2>/dev/null; then return 0; fi
    sleep 1; i=$((i + 1))
  done
  return 1
}

# Retained heap: a forced full GC first, so `used` is what the engine actually still holds.
heap_snapshot() {
  local pid=$1 label=$2
  "$JCMD" "$pid" GC.run >/dev/null 2>&1
  sleep 1
  "$JCMD" "$pid" GC.heap_info 2>&1 | tee "$OUT/$label.txt" | tail -3
}

# --- build + stage once (run-spring-demo.sh does it, then execs the agent launch) ---------------
log "building and staging (same artifacts feed both modes)"
PORT="$AGENT_PORT" WEAVER_GROUP_ID="$WEAVER_GROUP_ID" MVN_FLAGS="$MVN_FLAGS" \
  ./run-spring-demo.sh >"$OUT/agent-run.log" 2>&1 &
pids+=($!)
if ! wait_ready "$AGENT_PORT" 300; then
  log "agent mode did not start; log follows:"; tail -40 "$OUT/agent-run.log"; exit 1
fi
CP="spring-demo/target/classes:spring-demo/target/dependency/*"

# --- base-only mode: the same agent and config, product jars removed from the plugin dir --------
# The product layer's cost is base→on, so `base` must be the identical agent build with the
# identical config; only the three open-iast jars are absent from the staged plugins.
# No default source checkout: WEAVER_ROOT is opt-in, and the jar run-spring-demo.sh staged into
# target/weaver-girl is the fallback. The old hard-coded 1.1.0 file name would have kept picking
# a stale jar after the base moved to v1.2.0.
NV=${NV:-1.2.0}
AGENT_JAR="${WEAVER_ROOT:+$WEAVER_ROOT/weaver-girl-agent/target/weaver-girl-agent-$NV.jar}"
[ -f "$AGENT_JAR" ] || AGENT_JAR=$(ls target/weaver-girl/weaver-girl-agent-*.jar 2>/dev/null | head -1)
if [ -z "${AGENT_JAR:-}" ] || [ ! -f "$AGENT_JAR" ]; then
  log "ERROR: could not locate the base agent jar used by run-spring-demo.sh"; exit 1
fi
BASE_PLUGIN_DIR=target/iast-base-plugins
rm -rf "$BASE_PLUGIN_DIR"; mkdir -p "$BASE_PLUGIN_DIR"
for j in target/iast-spring-plugins/weaver-girl-*.jar; do cp "$j" "$BASE_PLUGIN_DIR"/; done
CONFIG=spring-demo/target/iast-spring.yml
log "=== base mode (port $BASE_PORT): agent ON, product plugins absent ==="
java -javaagent:"$AGENT_JAR"=plugins="$BASE_PLUGIN_DIR",config="$CONFIG",taint=true \
  -Ddemo.port="$BASE_PORT" ${EXTRA_JAVA_OPTS:-} -cp "$CP" \
  com.example.openiast.springdemo.SpringDemoApplication >"$OUT/base-run.log" 2>&1 &
BASE_PID=$!
pids+=("$BASE_PID")
if ! wait_ready "$BASE_PORT" 180; then
  log "base mode did not start; log follows:"; tail -40 "$OUT/base-run.log"; exit 1
fi

# --- agent OFF, launched now and kept alive so every rep can drive both modes -------------------
log "=== agent OFF (port $OFFLINE_PORT), kept alive for the paired reps ==="
java -Ddemo.port="$OFFLINE_PORT" ${EXTRA_JAVA_OPTS:-} -cp "$CP" \
  com.example.openiast.springdemo.SpringDemoApplication >"$OUT/off-run.log" 2>&1 &
OFF_PID=$!
pids+=("$OFF_PID")
if ! wait_ready "$OFFLINE_PORT" 120; then
  log "agent-off mode did not start; log follows:"; tail -40 "$OUT/off-run.log"; exit 1
fi

ROUTES=(
  "ping|/orders/ping"
  "safe|/orders/safe?id=42"
  "search|/orders/search?id=1%27%20OR%20%271%27%3D%271"
)

# `ab` for one route; writes its raw output and echoes the numbers it needs downstream.
# bench <mode> <route-name> <port> <path> <rep>
bench() {
  local mode=$1 route=$2 port=$3 path=$4 rep=$5
  local MODE="$mode" ROUTE="$route" REP=$rep
  local file="$OUT/$mode-$route-$rep.txt"
  ab -k -q -n "$N" -c "$C" "http://127.0.0.1:$port$path" >"$file" 2>&1
  # ab's own words: "Requests per second:    1234.56 [#/sec] (mean)", a "Time per request"
  # line for the MEAN ("(mean)" second occurrence is the concurrent one, so the first is taken),
  # and a percentile table whose 95% column is the total time for 95% of requests.
  awk -v mode="$MODE" -v route="$ROUTE" -v rep="$REP" '
    /Complete requests:/ {complete=$3}
    /Failed requests:/ {failed=$3}
    /Requests per second:/ {rps=$4}
    /Time per request:/ {if (!mean) mean=$4}
    /  50%/{p50=$2} /  95%/{p95=$2} /  99%/{p99=$2}
    END {printf "| %s | %s | %s | %s | %s | %s | %s | %s | %s/%s |\n",
         route, mode, rep, rps, mean, p50, p95, p99, failed, complete}
  ' "$file" | tee -a "$OUT/table-rows.md"
}

log "=== paired reps (N=$N C=$C REP=$REP): each rep drives the three modes back to back ==="
loadavg_start=$(cat /proc/loadavg)
for r in $(seq 1 "$REP"); do
  for spec in "${ROUTES[@]}"; do
    route=${spec%%|*}; path=${spec#*|}
    # Rotate the three modes through the six possible orders r mod 6 so JIT/thermal/load drift
    # lands on each mode equally often instead of always favouring the same one.
    case $((r % 6)) in
      1) bench off  "$route" "$OFFLINE_PORT" "$path" "$r"
         bench base "$route" "$BASE_PORT"    "$path" "$r"
         bench on   "$route" "$AGENT_PORT"   "$path" "$r" ;;
      2) bench on   "$route" "$AGENT_PORT"   "$path" "$r"
         bench off  "$route" "$OFFLINE_PORT" "$path" "$r"
         bench base "$route" "$BASE_PORT"    "$path" "$r" ;;
      3) bench base "$route" "$BASE_PORT"    "$path" "$r"
         bench on   "$route" "$AGENT_PORT"   "$path" "$r"
         bench off  "$route" "$OFFLINE_PORT" "$path" "$r" ;;
      4) bench on   "$route" "$AGENT_PORT"   "$path" "$r"
         bench base "$route" "$BASE_PORT"    "$path" "$r"
         bench off  "$route" "$OFFLINE_PORT" "$path" "$r" ;;
      5) bench off  "$route" "$OFFLINE_PORT" "$path" "$r"
         bench on   "$route" "$AGENT_PORT"   "$path" "$r"
         bench base "$route" "$BASE_PORT"    "$path" "$r" ;;
      0) bench base "$route" "$BASE_PORT"    "$path" "$r"
         bench off  "$route" "$OFFLINE_PORT" "$path" "$r"
         bench on   "$route" "$AGENT_PORT"   "$path" "$r" ;;
    esac
  done
done
loadavg_end=$(cat /proc/loadavg)

# Median of a per-rep reading: `median_of <route> <mode> <field-number>` over the raw table.
median_of() {
  local route=$1 mode=$2 field=$3
  awk -F'|' -v r="$route" -v m="$mode" -v f="$field" '
    {
      route=$2; mode=$3; val=$f
      gsub(/^[ \t]+|[ \t]+$/, "", route); gsub(/^[ \t]+|[ \t]+$/, "", mode)
      gsub(/ /, "", val)
      if (route == r && mode == m && val != "") print val
    }' "$OUT/table-rows.md" | sort -n | awk '
    { v[NR]=$1 }
    END { if (NR==0) {print "-"; exit}
          if (NR%2) printf "%.2f", v[(NR+1)/2]
          else printf "%.2f", (v[NR/2]+v[NR/2+1])/2 }'
}

# Throughput drop of `on` against its own baseline, positive = the agent costs that much.
pct() { awk -v off="$1" -v on="$2" 'BEGIN{ if (off+0 == 0) {print "-"} else printf "%.1f%%", (off-on)/off*100 }'; }

AGENT_PID=$(pid_for_port "$AGENT_PORT")
log "=== agent ON heap after the paired reps (pid $AGENT_PID, post-GC) ==="
heap_snapshot "$AGENT_PID" on-heap
log "=== base-only heap after the paired reps (pid $BASE_PID, post-GC) ==="
heap_snapshot "$BASE_PID" base-heap
log "=== agent OFF heap after the paired reps (pid $OFF_PID, post-GC) ==="
heap_snapshot "$OFF_PID" off-heap
kill "$AGENT_PID" 2>/dev/null
kill "$BASE_PID" 2>/dev/null
kill "$OFF_PID" 2>/dev/null
sleep 3

# --- long run under a SMALL heap: 20k attack requests ------------------------------------------
log "=== long run: $LONG_N attack requests, -Xmx$LONG_XMX, agent ON ==="
LONG_PORT=$(free_port)
FINDINGS=target/spring-findings.jsonl
rm -f "$FINDINGS"
PORT="$LONG_PORT" EXTRA_JAVA_OPTS="-Xmx$LONG_XMX" WEAVER_GROUP_ID="$WEAVER_GROUP_ID" \
  MVN_FLAGS="$MVN_FLAGS" ./run-spring-demo.sh >"$OUT/long-run.log" 2>&1 &
LONG_LAUNCHER=$!
pids+=("$LONG_LAUNCHER")
if ! wait_ready "$LONG_PORT" 300; then
  log "long run did not start; log follows:"; tail -40 "$OUT/long-run.log"; exit 1
fi
LONG_PID=$(pid_for_port "$LONG_PORT")
heap_snapshot "$LONG_PID" long-heap-before
ATTACK="/orders/search?id=1%27%20OR%20%271%27%3D%271"
start_s=$(date +%s)
ab -k -q -n "$LONG_N" -c "$C" "http://127.0.0.1:$LONG_PORT$ATTACK" >"$OUT/long-ab.txt" 2>&1
end_s=$(date +%s)
# The export path runs on the request thread, so by the time ab returned every finding has been
# appended; give the writer a moment only if a line is still short.
sleep 3
LONG_FINDING_LINES=$(wc -l <"$FINDINGS" 2>/dev/null | tr -d ' \n')
heap_snapshot "$LONG_PID" long-heap-after
LONG_RSS=$(ps -o rss= -p "$LONG_PID" 2>/dev/null | tr -d ' \n')
LONG_ALIVE=no; kill -0 "$LONG_PID" 2>/dev/null && LONG_ALIVE=yes
LONG_AB_LINE=$(awk '/Requests per second:/ {rps=$4} /Failed requests:/ {failed=$3} /Complete requests:/ {complete=$3} END {print "rps=" rps " failed=" failed "/" complete}' "$OUT/long-ab.txt")
LONG_FAILED=$(awk '/Failed requests:/ {print $3}' "$OUT/long-ab.txt")
LONG_COMPLETE=$(awk '/Complete requests:/ {print $3}' "$OUT/long-ab.txt")
LONG_ERRORS=$(grep -cE "^[[:space:]]*(Exception|java\.lang\.OutOfMemoryError)|\bERROR\b" "$OUT/long-run.log" 2>/dev/null || true)
# The collector swallows a failed write to stderr by design (the request must not fail because the
# export file did); from the outside that looks exactly like a lost finding, so it is counted here
# and turns the long run into a failed measurement rather than a quietly short table.
LONG_WRITE_FAILURES=$(grep -c '[open-iast-collector] write failed' "$OUT/long-run.log" 2>/dev/null || true)
elapsed=$((end_s - start_s))
kill "$LONG_PID" 2>/dev/null
sleep 2

fail_measurement() {
  log "MEASUREMENT FAILED — not writing summary.md: $*"
  exit 1
}

# Every attack request must produce exactly one finding line. A short count with `ab` all-green
# means the write path dropped lines (full volume, swallowed IOException), not a detection gap —
# either way the numbers below would be a lie, so no table is published.
[ "${LONG_FAILED:-x}" = "0" ] || fail_measurement "long run: ${LONG_FAILED} failed requests in ab"
[ "${LONG_COMPLETE:-0}" = "$LONG_N" ] || fail_measurement "long run: ${LONG_COMPLETE:-0} complete requests, expected $LONG_N"
[ "${LONG_FINDING_LINES:-0}" = "$LONG_N" ] || fail_measurement "long run: $LONG_FINDING_LINES finding line(s), expected $LONG_N (one per attack request)"
[ "${LONG_WRITE_FAILURES:-0}" = "0" ] || fail_measurement "long run: $LONG_WRITE_FAILURES '[open-iast-collector] write failed' line(s) — findings were dropped on disk"
[ "${LONG_ALIVE:-}" = "yes" ] || fail_measurement "long run: process did not survive the run"
[ "${LONG_ERRORS:-0}" = "0" ] || fail_measurement "long run: $LONG_ERRORS exception/ERROR line(s) in the log"
log "long-run gate passed: $LONG_FINDING_LINES findings / $LONG_N attacks, 0 write failures, alive"

# And the paired reps are a measurement only if every one of them completed cleanly too.
bad_rows=$(awk -F'|' 'NF>=10 {gsub(/ /,"",$10); split($10,f,"/"); if (f[1] != "0") print}' "$OUT/table-rows.md")
[ -z "$bad_rows" ] || fail_measurement "paired reps with non-zero 'Failed requests': $(printf '%s; ' $bad_rows | cut -c1-400)"
rep_count=$(grep -c '|' "$OUT/table-rows.md")
[ "$rep_count" = "$((3 * ${#ROUTES[@]} * REP))" ] || fail_measurement "table has $rep_count reading row(s), expected $((3 * ${#ROUTES[@]} * REP))"
DISK_MIN_KB=$(awk 'NR==1 {m=$2} $2<m {m=$2} END {print m}' "$OUT/disk-free.txt" 2>/dev/null)
log "gate passed: $rep_count paired readings with 0 failed requests; disk low-water mark ${DISK_MIN_KB:-?} KB"

# --- summary ------------------------------------------------------------------------------------
{
  echo "# Production-usability measurement ($(date +%F))"
  echo
  echo "Driver: \`ab -k -q -n $N -c $C\` per route. Same binary (\`spring-demo/target/classes\` plus"
  echo "\`target/dependency/*\`), same JVM flags. Three modes:"
  echo ""
  echo "- \`off\` — no \`-javaagent\` at all"
  echo "- \`base\` — \`-javaagent:<base agent>=plugins=…,taint=true\` with the base's capabilities only,"
  echo "  none of this product's plugins staged: the platform's own cost"
  echo "- \`on\` — the same agent and config, plus this product's plugins: base→on is THIS product's cost"
  echo ""
  echo "All three processes are alive together and each rep drives them back to back, rotated through"
  echo "the six orders so drift lands on every mode alike; $REP reps per route, median taken."
  echo
  echo '| setting | value |'
  echo '| --- | --- |'
  echo "| requests per measurement | $N |"
  echo "| concurrency (\`ab -c\`) | $C |"
  echo "| repetitions per route/mode | $REP |"
  echo "| host | $(nproc) cores, loadavg before ${loadavg_start//$'\n'/} / after ${loadavg_end//$'\n'/} |"
  echo "| disk low-water mark during the run | ${DISK_MIN_KB:-?} KB free on \`$OUT\` (sampled every 2s) |"
  echo
  echo "## Raw per-rep readings"
  echo
  echo '| route | mode | rep | req/s | mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | failed/complete |'
  echo '| --- | --- | --- | --- | --- | --- | --- | --- | --- |'
  cat "$OUT/table-rows.md"
  echo
  echo "## Paired medians (three modes)"
  echo
  echo '| route | req/s off | req/s base | req/s on | mean off | mean base | mean on | p95 off→base→on | p99 off→base→on |'
  echo '| --- | --- | --- | --- | --- | --- | --- | --- | --- |'
  for spec in "${ROUTES[@]}"; do
    route=${spec%%|*}
    rps_off=$(median_of "$route" off 5); rps_base=$(median_of "$route" base 5); rps_on=$(median_of "$route" on 5)
    mean_off=$(median_of "$route" off 6); mean_base=$(median_of "$route" base 6); mean_on=$(median_of "$route" on 6)
    p95_off=$(median_of "$route" off 8); p95_base=$(median_of "$route" base 8); p95_on=$(median_of "$route" on 8)
    p99_off=$(median_of "$route" off 9); p99_base=$(median_of "$route" base 9); p99_on=$(median_of "$route" on 9)
    printf '| %s | %s | %s | %s | %s | %s | %s | %s→%s→%s | %s→%s→%s |\n' \
      "$route" "$rps_off" "$rps_base" "$rps_on" "$mean_off" "$mean_base" "$mean_on" \
      "$p95_off" "$p95_base" "$p95_on" "$p99_off" "$p99_base" "$p99_on"
  done
  echo
  echo "## Where the cost comes from (median, on vs its own baseline)"
  echo
  echo '| route | drop off→base (platform) | drop base→on (product) | total drop off→on | added ms/req off→base | added ms/req base→on | added ms/req off→on |'
  echo '| --- | --- | --- | --- | --- | --- | --- |'
  for spec in "${ROUTES[@]}"; do
    route=${spec%%|*}
    rps_off=$(median_of "$route" off 5); rps_base=$(median_of "$route" base 5); rps_on=$(median_of "$route" on 5)
    mean_off=$(median_of "$route" off 6); mean_base=$(median_of "$route" base 6); mean_on=$(median_of "$route" on 6)
    d_platform=$(pct "$rps_off" "$rps_base")
    d_product=$(pct "$rps_base" "$rps_on")
    d_total=$(pct "$rps_off" "$rps_on")
    ms_platform=$(awk -v a="$mean_base" -v b="$mean_off" 'BEGIN{printf "%+.2f", a-b}')
    ms_product=$(awk -v a="$mean_on" -v b="$mean_base" 'BEGIN{printf "%+.2f", a-b}')
    ms_total=$(awk -v a="$mean_on" -v b="$mean_off" 'BEGIN{printf "%+.2f", a-b}')
    printf '| %s | %s | %s | %s | %s | %s | %s |\n' \
      "$route" "$d_platform" "$d_product" "$d_total" "$ms_platform" "$ms_product" "$ms_total"
  done
  echo
  echo "## Long run"
  echo
  echo '| item | value |'
  echo '| --- | --- |'
  echo "| attack requests | $LONG_N |"
  echo "| findings written | $LONG_FINDING_LINES |"
  echo "| failed requests | ${LONG_AB_LINE#*failed=} |"
  echo "| heap cap | -Xmx$LONG_XMX |"
  echo "| process alive at end | $LONG_ALIVE |"
  echo "| RSS at end | ${LONG_RSS} kB |"
  echo "| exception/OOM lines in log | $LONG_ERRORS |"
  echo "| wall time | ${elapsed}s |"
  echo
  echo "## Heap (jcmd GC.run + GC.heap_info, so used = retained)"
  echo
  echo '```'
  echo "--- base only, after the paired reps ---"; cat "$OUT/base-heap.txt"
  echo "--- agent on, after the paired reps ---"; cat "$OUT/on-heap.txt"
  echo "--- agent off, after the paired reps ---"; cat "$OUT/off-heap.txt"
  echo "--- long run, before ---"; cat "$OUT/long-heap-before.txt"
  echo "--- long run, after ---"; cat "$OUT/long-heap-after.txt"
  echo '```'
} >"$OUT/summary.md"

log "summary: $OUT/summary.md"
cat "$OUT/table-rows.md"
echo
printf '%s\n' "long run: $LONG_FINDING_LINES findings for $LONG_N attack requests, alive=$LONG_ALIVE, errors=$LONG_ERRORS, rss=${LONG_RSS}kB"
