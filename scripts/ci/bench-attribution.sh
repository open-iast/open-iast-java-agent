#!/usr/bin/env bash
# Attribute the base→on cost of docs/release-readiness.md §5 to a subsystem.
#
# §5 measures three modes on one binary (off / base / on) and finds the product layer costs
# about +1 ms per request on /orders/ping but several times that on /orders/search (the attack
# route, where a finding is written). That number is real but unexplained: a reader cannot tell
# whether the store, the export path (stack capture + JSON + fsync), or both are responsible.
# This script splits it by launching five instances that differ ONLY in plugin configuration,
# all alive at once, and driving them round-robin with `ab` so the host's load drift (dozens of
# other agent sessions) lands on every mode alike.
#
#   ./scripts/ci/bench-attribution.sh              # N=20000 C=32 REP=5, search route
#   N=5000 REP=3 ./scripts/ci/bench-attribution.sh
#
# Modes (base agent jar + capabilities identical in all five; only the plugin dir/config differs):
#   base      agent on, plugins = base capabilities only        ← the platform's cost
#   full      open-iast + open-iast-collector, stock config     ← the product layer's cost
#   nostore   full, with `open-iast.store.enabled: false`
#   noexport  full, with `open-iast-collector.findingExportEnabled: false`
#   neither   both of the above
#
# Read the table as: (full − noexport) is the export path, (full − nostore) is the store, and
# (neither − base) is what is left (route collection, triage, grading).
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

N=${N:-20000}
C=${C:-32}
REP=${REP:-5}
OUT=${OUT:-target/bench-attr}
ROUTE_PATH=${ROUTE_PATH:-/orders/search?id=1%27%20OR%20%271%27%3D%271}
# No default: a source checkout is opt-in. The staged jar (written by run-spring-demo.sh,
# which this script requires to have run once) is the fallback, so this script never needs a
# second path configured.
WEAVER_ROOT=${WEAVER_ROOT:-}
NV=${NV:-1.2.0}
AGENT_JAR="${WEAVER_ROOT:+$WEAVER_ROOT/weaver-girl-agent/target/weaver-girl-agent-$NV.jar}"
[ -f "$AGENT_JAR" ] || AGENT_JAR=$(ls target/weaver-girl/weaver-girl-agent-*.jar 2>/dev/null | head -1)
STOCK_CONFIG=spring-demo/target/iast-spring.yml
PRODUCT_PLUGINS=target/iast-spring-plugins

mkdir -p "$OUT"
rm -f "$OUT"/*.txt "$OUT"/summary.md "$OUT"/table-rows.md
jcmd_bin=/usr/lib/jvm/java-17-openjdk-amd64/bin/jcmd

log() { printf '[attr] %s\n' "$*"; }
for f in "$STOCK_CONFIG" ; do
  [ -f "$f" ] || { log "ERROR: $f missing; run ./scripts/ci/bench-load.sh (or ./run-spring-demo.sh) once first"; exit 1; }
done
for f in "$AGENT_JAR" ; do
  [ -f "$f" ] || { log "ERROR: base agent jar not found at $AGENT_JAR"; exit 1; }
done
[ -d "$PRODUCT_PLUGINS" ] || { log "ERROR: $PRODUCT_PLUGINS missing; run ./run-spring-demo.sh once first"; exit 1; }

free_port() { python3 -c 'import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'; }

PORTS=(); PIDS=(); NAMES=(base full nostore noexport neither)
declare -A PORT_OF
for m in "${NAMES[@]}"; do PORTS+=("$(free_port)"); done
for i in "${!NAMES[@]}"; do PORT_OF["${NAMES[$i]}"]="${PORTS[$i]}"; done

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
  for p in "${PIDS[@]}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
  for port in "${PORTS[@]}"; do kill "$(pid_for_port "$port")" 2>/dev/null; done
  return 0
}
trap cleanup EXIT

wait_ready() {
  local port=$1 i=0
  while [ "$i" -lt 180 ]; do
    curl -sS -m 2 -o /dev/null "http://127.0.0.1:$port/orders/ping" 2>/dev/null && return 0
    sleep 1; i=$((i + 1))
  done
  return 1
}

# Plugin dirs: `base` gets only the capability jars; the four product modes get all of them.
# The base capability jars come from the staged dir run-spring-demo.sh filled; the three product
# jars come from their own module `target/` directories, NOT from the staged dir — staging happens
# only when run-spring-demo.sh runs, so a jar rebuilt since then (exactly what a fix does) would
# otherwise be silently ignored and the "after" measurement would be of the old code.
mkdir -p "$OUT/base-plugins" "$OUT/product-plugins"
rm -f "$OUT/base-plugins"/* "$OUT/product-plugins"/*
cp "$PRODUCT_PLUGINS"/weaver-girl-*.jar "$OUT/base-plugins"/
cp "$PRODUCT_PLUGINS"/weaver-girl-*.jar "$OUT/product-plugins"/
for product in agent collector triage; do
  jar=$(ls "$ROOT/$product"/target/open-iast-"$product"-*.jar 2>/dev/null | head -1)
  [ -n "$jar" ] || { log "ERROR: no built $product jar under $product/target"; exit 1; }
  cp "$jar" "$OUT/product-plugins"/
done
log "product jars under test: $(cd "$OUT/product-plugins" && md5sum open-iast-*.jar | awk '{printf "%s=%s ", $2, $1}')"
# Config variants: the stock fixture config is YAML, and these are single boolean leaves, so a
# line-level edit is safe and keeps every other key byte-identical (the point is that ONLY the
# switch under test differs). `full` uses the stock file untouched.
python3 -I - "$STOCK_CONFIG" "$OUT" <<'PY'
import sys
src, out = sys.argv[1], sys.argv[2]
text = open(src, encoding='utf-8').read()

def with_switch(text, section, key, value):
    """Insert `key: value` right after the given plugin section header, or replace it."""
    header = '  ' + section + ':'
    lines = text.split('\n')
    i = lines.index(header)
    # Existing key under this section (indented 4 spaces), else insert before the next section.
    for j in range(i + 1, len(lines)):
        if lines[j].startswith('    ' + key + ':'):
            lines[j] = '    ' + key + ': ' + value
            return '\n'.join(lines)
        if lines[j].strip() and not lines[j].startswith('    '):
            lines.insert(j, '    ' + key + ': ' + value)
            return '\n'.join(lines)
    lines.append('    ' + key + ': ' + value)
    return '\n'.join(lines)

open(out + '/full.yml', 'w', encoding='utf-8').write(text)
open(out + '/nostore.yml', 'w', encoding='utf-8').write(
    with_switch(text, 'open-iast', 'store.enabled', 'false'))
open(out + '/noexport.yml', 'w', encoding='utf-8').write(
    with_switch(text, 'open-iast-collector', 'findingExportEnabled', 'false'))
noexport = with_switch(text, 'open-iast-collector', 'findingExportEnabled', 'false')
open(out + '/neither.yml', 'w', encoding='utf-8').write(
    with_switch(noexport, 'open-iast', 'store.enabled', 'false'))

# Every product mode gets its OWN finding file: the stock file is appended to, so a previous run's
# lines would otherwise be indistinguishable from this run's, and /orders/search writes one line
# per request, so a shared file makes "how many did this mode write" unanswerable.
for m in ('full', 'nostore', 'noexport', 'neither'):
    t = open(out + '/' + m + '.yml', encoding='utf-8').read()
    # Absolute, not `target/...`: the plugin resolves a relative path against the working dir of
    # the process it runs in. The stock file keeps the spring-findings.jsonl name here as the
    # anchor because the checkout path is guaranteed present; the replacement is OUT's own path.
    t = t.replace('target/spring-findings.jsonl', out + '/findings-' + m + '.jsonl')
    open(out + '/' + m + '.yml', 'w', encoding='utf-8').write(t)
PY

grep -q "store.enabled: false" "$OUT/nostore.yml" || { log "ERROR: nostore.yml not edited"; exit 1; }
grep -q "findingExportEnabled: false" "$OUT/noexport.yml" || { log "ERROR: noexport.yml not edited"; exit 1; }
grep -q "findingExportEnabled: false" "$OUT/neither.yml" || { log "ERROR: neither.yml not edited"; exit 1; }
grep -q "findingExportEnabled: true" "$OUT/full.yml" || { log "ERROR: full.yml lost its switch"; exit 1; }
grep -q "store.enabled" "$OUT/full.yml" && { log "ERROR: full.yml is not stock"; exit 1; }
grep -q "findings-full.jsonl" "$OUT/full.yml" || { log "ERROR: full.yml still writes the shared file"; exit 1; }
grep -q "spring-findings" "$OUT/noexport.yml" && { log "ERROR: noexport.yml still names the shared file"; exit 1; }

PLUGINS_OF() { case "$1" in base) echo "$OUT/base-plugins";; *) echo "$OUT/product-plugins";; esac; }
CONFIG_OF() { echo "$OUT/$1.yml"; }

CP="spring-demo/target/classes:spring-demo/target/dependency/*"
# A full disk does not stop the driver: `ab` still completes its requests, and every one of the
# findings lands in a write that fails and is dropped. That is what turned one run's "full" into
# 25156 lines out of 180000 with every other signal green. Refuse up front instead. 3 finding
# lines per attack request is about 3 KB (each line carries a rendered stack); the run needs
# 2 * N * REP of them, and ab's per-rep output and the five logs need a few MB on top.
need_kb=$(( (2 * N * REP * 3) + 50000 ))
avail_kb=$(df -Pk "$(dirname "$OUT")" | awk 'NR==2 {print $4}')
if [ "${avail_kb:-0}" -lt "$need_kb" ]; then
  log "ERROR: ${avail_kb} KB free on $(dirname "$OUT"), need about ${need_kb} KB for $((2 * N * REP)) finding lines"
  log "Free space first: a full disk silently drops findings and the table below would be a lie."
  exit 1
fi
log "disk preflight: ${avail_kb} KB free, ${need_kb} KB expected"

# Disk telemetry: a rep measured while the volume is out of space is a rep whose finding writes
# are being dropped, and the summary pairs each rep's window with the free space it ran in.
( while :; do printf '%s %s\n' "$(date +%s)" "$(df -Pk "$(dirname "$OUT")" | awk 'NR==2 {print $4}')"; sleep 2; done ) >"$OUT/disk-free.txt" 2>/dev/null &
DISK_SAMPLER=$!

loadavg_start=$(cat /proc/loadavg)
for m in "${NAMES[@]}"; do
  port=${PORT_OF[$m]}
  java -javaagent:"$AGENT_JAR"=plugins="$(PLUGINS_OF "$m")",config="$(CONFIG_OF "$m")",taint=true \
    -Ddemo.port="$port" ${EXTRA_JAVA_OPTS:-} -cp "$CP" \
    com.example.openiast.springdemo.SpringDemoApplication >"$OUT/$m.log" 2>&1 &
  PIDS+=($!)
done
for m in "${NAMES[@]}"; do
  port=${PORT_OF[$m]}
  if ! wait_ready "$port"; then log "$m did not start; log follows:"; tail -40 "$OUT/$m.log"; exit 1; fi
done
log "all five modes up: $(for m in "${NAMES[@]}"; do printf '%s=%s ' "$m" "${PORT_OF[$m]}"; done)"
# Prove the switches take effect *before* any attack request lands: one attack on `full` must
# write exactly one finding line, the same attack on `noexport` must write none, and the store
# switch is proven by the core plugin announcing its off state in each instance's log.
: >"$OUT/findings-full.jsonl"
: >"$OUT/findings-nostore.jsonl"
: >"$OUT/findings-neither.jsonl"
curl -sS -o /dev/null "http://127.0.0.1:${PORT_OF[full]}$ROUTE_PATH"
curl -sS -o /dev/null "http://127.0.0.1:${PORT_OF[noexport]}$ROUTE_PATH"
sleep 1
full_probe=$(wc -l <"$OUT/findings-full.jsonl" | tr -d ' \n')
noexport_probe=$( [ -f "$OUT/findings-noexport.jsonl" ] && wc -l <"$OUT/findings-noexport.jsonl" | tr -d ' \n' || echo 0)
log "wiring check: full wrote $full_probe finding line(s), noexport wrote $noexport_probe (expected 1 and 0)"
if [ "${full_probe:-0}" -ne 1 ] || [ "${noexport_probe:-0}" -ne 0 ]; then
  log "ERROR: the export switch did not behave as declared; not measuring a comparison that is not real"
  exit 1
fi

for r in $(seq 1 "$REP"); do
  # Offset the start of the mode rotation by the rep number, so each mode occupies each position
  # in the sequence equally often.
  offset=$(( (r - 1) % ${#NAMES[@]} ))
  for k in "${!NAMES[@]}"; do
    m=${NAMES[$(( (k + offset) % ${#NAMES[@]} ))]}
    port=${PORT_OF[$m]}
    file="$OUT/$m-$r.txt"
    ab -k -q -n "$N" -c "$C" "http://127.0.0.1:$port$ROUTE_PATH" >"$file" 2>&1
    awk -v m="$m" -v r="$r" '
      /Complete requests:/ {complete=$3}
      /Failed requests:/ {failed=$3}
      /Requests per second:/ {rps=$4}
      /Time per request:/ {if (!mean) mean=$4}
      /  50%/{p50=$2} /  95%/{p95=$2} /  99%/{p99=$2}
      END {printf "| %s | %s | %s | %s | %s | %s | %s | %s/%s |\n",
           m, r, rps, mean, p50, p95, p99, failed, complete}
    ' "$file" | tee -a "$OUT/table-rows.md"
  done
done
loadavg_end=$(cat /proc/loadavg)
kill "$DISK_SAMPLER" 2>/dev/null

python3 -I "$ROOT/scripts/ci/bench_attr_summarize.py" "$OUT" "$N" "$C" "$REP" \
  "$ROUTE_PATH" "${loadavg_start//$'\n'/}" "${loadavg_end//$'\n'/}" "${NAMES[@]}" || {
  log "ERROR: this run is not a measurement (see above); no cost numbers were written"
  exit 1
}

log "summary: $OUT/summary.md"
cat "$OUT/table-rows.md"
