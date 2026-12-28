#!/bin/bash
# Reproduce the rule-pack ablation of docs/release-readiness.md §3.7–3.9.
#
# The claim measured there: on the 224 GAP cases the product propagator list contributes
# nothing except the three al-* rendered-number shapes. This script proves it by launching
# isolated bench instances whose rule packs differ only in the `propagators` list, replaying the
# same id sets against each, and printing the readings.
#
#   ./scripts/ci/bench-ablation.sh            # ports 19296 19297 19298
#
# Instances (all share the committed sources/sinks/sanitizers):
#   1. 19296  propagators emptied                          (expect 219-220/224)
#   2. 19297  propagators emptied + all product rules + the three al-* rules
#   3. 19298  committed pack minus serde-part              (serde-part-clean goes silent)
#   4. 19299  propagators emptied + ONLY the three al-* rules  (the clean 3-up-3-back test)
#
# Prerequisites: the bench tree built (target/classes + target/dependency), the base 1.2.0 jars
# in ~/.m2, and the product jars installed by `mvn -o clean install`.
set -euo pipefail

PORT_EMPTY=${1:-19296}
PORT_AL=${2:-19297}
PORT_NOSERDE=${3:-19298}
PORT_EMPTY_AL=${4:-19299}   # propagators emptied + only the three al-* rules
OUT=${OUT:-/tmp/ablation}
# No default: the bench repository is not part of this repo, so its path must be given.
BENCH_ROOT=${BENCH_ROOT:-}
if [ -z "$BENCH_ROOT" ]; then
  echo "ERROR: BENCH_ROOT must point at the bench repository (it is not part of this repo)" >&2
  exit 1
fi
OIAST_ROOT=${OIAST_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
WEAVER_VERSION=${WEAVER_VERSION:-1.2.0}
M2=${M2:-$HOME/.m2/repository/io/github/cc11001100}
REPLAY="$OIAST_ROOT/scripts/ci/bench-replay.py"
RULES="$BENCH_ROOT/config/taint-rules.yml"
API_JAR="$M2/weaver-girl-api/$WEAVER_VERSION/weaver-girl-api-$WEAVER_VERSION.jar"
AGENT_JAR="$M2/weaver-girl-agent/$WEAVER_VERSION/weaver-girl-agent-$WEAVER_VERSION.jar"

mkdir -p "$OUT"

# --- 1. the three packs, derived from the committed one ---------------------------------------
python3 -I - "$RULES" "$OUT" <<'PY'
"""Derive the measurement packs.

A pack's propagators are the list between `propagators:` and the next top-level key; the variants
only reshape that list, so a line transform keeps every other section byte-identical.
"""
import sys

src, out = sys.argv[1], sys.argv[2]
lines = open(src, encoding='utf-8').read().split('\n')
start = lines.index('propagators:')
end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith('sources:'))
head, body, tail = lines[:start + 1], lines[start + 1:end], lines[end:]

AL = """  # MEASUREMENT ONLY: the al-* rendered-number shapes render a String from a helper whose return
  # the base cannot follow (a number is bits). Declaring that helper a propagator is the product
  # layer's normal remedy for an application-method boundary.
  - id: shapes-int-round-trip
    className: com.example.taintbench.Shapes
    methodName: intRoundTrip
    positions: [P0]
    targets: [R]
  - id: shapes-long-round-trip
    className: com.example.taintbench.Shapes
    methodName: longRoundTrip
    positions: [P0]
    targets: [R]
  - id: shapes-float-round-trip
    className: com.example.taintbench.Shapes
    methodName: floatRoundTrip
    positions: [P0]
    targets: [R]""".split('\n')

EMPTY = ['  # EMPTIED for the measurement: no product propagation rules at all.']


def drop_rule(rule_id, block):
    """Remove one rule block: its `- id:` line plus the four field lines after it."""
    i = block.index('  - id: ' + rule_id)
    return block[:i] + block[i + 5:]


open(out + '/rules-empty.yml', 'w', encoding='utf-8').write('\n'.join(head + EMPTY + [''] + tail))
open(out + '/rules-empty-al.yml', 'w', encoding='utf-8').write('\n'.join(head + EMPTY + AL + tail))
open(out + '/rules-al.yml', 'w', encoding='utf-8').write('\n'.join(head + body + AL + tail))
open(out + '/rules-no-serde.yml', 'w', encoding='utf-8').write(
    '\n'.join(head + drop_rule('serde-part', body) + tail))
PY

for f in "$OUT"/rules-*.yml; do
  printf '%s: propagators=%s other=%s\n' "$(basename "$f")" \
    "$(awk '/^propagators:/{f=1;next} /^[a-zA-Z]+:/{f=0} f && /^  - id:/{n++} END{print n+0}' "$f")" \
    "$(awk '/^sources:/{f=1} f && /^  - id:/{n++} END{print n+0}' "$f")"
done

# --- 2. one isolated instance per pack -----------------------------------------------------------
launch() {  # $1 port, $2 rules pack
  local port=$1 rules=$2
  local dir="$OUT/inst-$port"
  rm -rf "$dir"; mkdir -p "$dir"
  for p in weaver-girl-plugin-servlet weaver-girl-plugin-jdbc weaver-girl-runtime-taint \
           weaver-girl-runtime-management-api weaver-girl-runtime-json-events; do
    cp "$M2/$p/$WEAVER_VERSION/$p-$WEAVER_VERSION.jar" "$dir"/
  done
  cp "$OIAST_ROOT"/agent/target/open-iast-agent-*.jar "$dir"/
  cp "$OIAST_ROOT"/collector/target/open-iast-collector-*.jar "$dir"/
  cp -R "$BENCH_ROOT/target/classes" "$dir/classes"
  # rulesPath is substituted first: the BENCH_ROOT substitution would otherwise eat its prefix.
  # The output paths are written as BENCH_ROOT/target/...: substitute them whole, before the
  # BENCH_ROOT rule otherwise turns them into $BENCH_ROOT/.../tmp/....
  sed -e "s#BENCH_ROOT/config/taint-rules.yml#$rules#g" \
      -e "s#BENCH_ROOT/target/open-iast-findings.jsonl#$OUT/inst-$port/findings.jsonl#g" \
      -e "s#BENCH_ROOT/target/open-iast-flows.jsonl#$OUT/inst-$port/flows.jsonl#g" \
      -e "s#BENCH_ROOT/target/open-iast-triage.jsonl#$OUT/inst-$port/triage.jsonl#g" \
      -e "s#BENCH_ROOT#$BENCH_ROOT#g" \
      "$BENCH_ROOT/src/main/resources/weaver-taint-bench.yml" > "$dir/bench.yml"
  grep -q "rulesPath: $rules" "$dir/bench.yml" || { echo "rulesPath not substituted" >&2; return 1; }
  JAVA_TOOL_OPTIONS= nohup java -Xbootclasspath/a:"$API_JAR" -Xmx2g -XX:+UseSerialGC \
    -XX:TieredStopAtLevel=1 \
    -javaagent:"$AGENT_JAR"=plugins="$dir",config="$dir/bench.yml",taint=true \
    -Ddemo.port="$port" -Dbench.frameworks=false -Dbench.family=all \
    -Ddemo.findings="$OUT/inst-$port/findings.jsonl" \
    -cp "$dir/classes:$BENCH_ROOT/target/dependency/*" \
    com.example.taintbench.BenchApplication > "$OUT/inst-$port.log" 2>&1 &
  echo "launched $port ($(basename "$rules"))"
}

wait_up() {  # $1 port
  for _ in $(seq 1 40); do
    sleep 3
    [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$1/cases.json")" = 200 ] && return 0
  done
  echo "ERROR: instance on $1 did not come up; see $OUT/inst-$1.log" >&2
  return 1
}

launch "$PORT_EMPTY" "$OUT/rules-empty.yml"
launch "$PORT_AL" "$OUT/rules-al.yml"
launch "$PORT_NOSERDE" "$OUT/rules-no-serde.yml"
launch "$PORT_EMPTY_AL" "$OUT/rules-empty-al.yml"
wait_up "$PORT_EMPTY"; wait_up "$PORT_AL"; wait_up "$PORT_NOSERDE"; wait_up "$PORT_EMPTY_AL"
for port in "$PORT_EMPTY" "$PORT_AL" "$PORT_NOSERDE" "$PORT_EMPTY_AL"; do
  echo "$port registered: $(grep -m1 'interceptor definition' "$OUT/inst-$port.log" | sed 's/.*- //')"
done

# --- 3. the readings -----------------------------------------------------------------------------
ID_AL=al-int-round-trip,al-long-round-trip,al-float-round-trip,al-boolean-render,al-int-clean
ID_SERDE=serde-part-clean,serde-object,fin-acc-serde-item-clean,fin-acc-serde-set-clean,cf-loop-exit-before

run() {  # $1 port, $2 out name, rest: replay args
  local port=$1 name=$2
  shift 2
  "$REPLAY" "$port" --findings "$OUT/inst-$port/findings.jsonl" --no-s "$@" --out "$OUT/$name.jsonl"
}

for port in "$PORT_EMPTY" "$PORT_AL" "$PORT_EMPTY_AL"; do
  echo "== $port: 224 GAP ids"
  run "$port" "gap-$port" --status GAP --wait 0.25
  echo "== $port: 121 expect=NO_REPORT ids"
  run "$port" "silent-$port" --expect NO_REPORT --wait 0.3
  echo "== $port: al-* and clean controls"
  run "$port" "al-$port" --id "$ID_AL" --wait 0.4
done
echo "== $PORT_NOSERDE: serde family"
run "$PORT_NOSERDE" "serde-$PORT_NOSERDE" --id "$ID_SERDE" --wait 0.4

echo "done -> $OUT"
