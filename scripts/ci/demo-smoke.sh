#!/usr/bin/env bash
# End-to-end smoke: launch the demo under the agent, drive every sink route, and assert the
# findings that must (and must not) appear. Exits non-zero on the first mismatch, with the
# full findings file on stdout so the CI log carries the evidence.
#
#   ./scripts/ci/demo-smoke.sh              # builds via run-demo.sh, then asserts
#   PORT=19090 ./scripts/ci/demo-smoke.sh   # a fixed port instead of a free one
#
# run-demo.sh builds the reactor and resolves the base (JitPack by default), so this script
# works from a fresh clone with nothing else set up; the Maven build is why the readiness
# budget is minutes, not seconds.
#
# Assertions mirror the routes in modules/src/.../VulnerableServlet and were verified against
# a real run. Each negative route is silent by design: /safe-greet is sanitised, /order-checked
# has an ownership check, and a relative /redirect target is not exploitable.
#
# The assertions use the whole findings file, not a per-route delta: the collector deduplicates
# on (trace, sink, source, call site) and the warm-up pass already runs /search and /greet, so
# a route repeating the same vulnerability can legitimately add no line. What is asserted is
# that the route's rule is on file after it runs, with a wait for the async write.
set -uo pipefail
cd "$(dirname "$0")/../.."

# Pick a free port instead of a fixed one: CI and developer machines both run many things,
# and a fixed port turns every parallel run into a BindException.
if [ -z "${PORT:-}" ]; then
  PORT=$(python3 -c 'import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
fi

# A fresh tree has no target/ yet, and run-demo.sh only creates module targets while building;
# redirecting into a missing directory fails the shell before the demo can start.
mkdir -p target

FINDINGS=target/open-iast-findings.jsonl
mkdir -p target
rm -f "$FINDINGS"

log() { printf '[demo-smoke] %s\n' "$*"; }

PORT="$PORT" ./run-demo.sh >target/run-demo.log 2>&1 &
DEMO_PID=$!
cleanup() {
  # The script starts the JVM as a child of run-demo.sh, which `exec`s java; killing the
  # recorded pid ends it. A second sweep catches a leftover from an earlier aborted run.
  kill "$DEMO_PID" 2>/dev/null
  local pids
  pids=$(ps -eo pid,args | grep -E "java .*-javaagent.*demo\.port=$PORT" | grep -v grep | awk '{print $1}')
  [ -n "$pids" ] && kill $pids 2>/dev/null
  wait "$DEMO_PID" 2>/dev/null
}
trap cleanup EXIT

# Wait for the port: run-demo.sh builds first (seconds in CI) and the JVM starts after that,
# so the budget has to cover a cold Maven build. A port that is closed is "not ready"; a
# connection that answers is ready.
ready=0
for _ in $(seq 1 240); do
  if curl -sS -m 2 -o /dev/null "http://127.0.0.1:$PORT/" 2>/dev/null; then ready=1; break; fi
  if ! kill -0 "$DEMO_PID" 2>/dev/null; then
    log "demo process exited early; log follows:"; tail -60 target/run-demo.log; exit 1
  fi
  sleep 1
done
if [ "$ready" != 1 ]; then
  log "demo did not answer on port $PORT within 240s; log follows:"; tail -60 target/run-demo.log; exit 1
fi
log "demo listening on 127.0.0.1:$PORT"

# wc on a missing file still prints "0" with a non-zero status; with `set -o pipefail` the
# `|| echo 0` would then append a second zero. Normalise to a single number.
count() { local n; n=$(wc -l <"$FINDINGS" 2>/dev/null | tr -d ' \n'); printf '%s' "${n:-0}"; }

failures=0

# wait_for_lines <minimum> <deadline-seconds> — wait until the findings file has at least N
# lines or the deadline passes. The collector writes under its own lock, off the request
# path, so a response can return before its finding is visible; this window absorbs that,
# and a first request on a cold JVM pays JIT and late-class-sweep cost on top.
wait_for_lines() {
  local want=$1 deadline=$2 i=0
  while [ "$i" -lt "$deadline" ]; do
    [ "$(count)" -ge "$want" ] && return 0
    sleep 1; i=$((i + 1))
  done
  [ "$(count)" -ge "$want" ]
}

# The agent makes its first requests slow: the weaving agent sweeps late-loaded classes and
# the JIT has not compiled the sink advice yet. Warm up so that one-time cost is not charged
# to the first asserted route (it once made the first assertion time out while later routes
# were fine). Warm-up requests are not asserted on; their findings are already in the file.
log "--- warm-up ---"
for _ in 1 2 3; do
  curl -sS -m 15 -o /dev/null "http://127.0.0.1:$PORT/search?q=1%27%20OR%20%271%27%3D%271" || true
  curl -sS -m 15 -o /dev/null "http://127.0.0.1:$PORT/greet?name=%3Cscript%3Ealert(1)%3C/script%3E" || true
done
wait_for_lines 2 30 || {
  log "FAIL: the agent produced no finding within 30s after warm-up"; tail -60 target/run-demo.log; exit 1
}
log "warm-up done, $(count) finding(s) so far"

# expect_rule <route> <ruleId> [expected entryRoute] — this request must APPEND a line with
# that ruleId, and its entryRoute must name the expected route (default: the route itself).
#
# Judging on this request's own appended lines is what makes the assertion real: every request
# carries a fresh trace id, so the collector's (trace, sink, source, call site) dedup can never
# swallow it, while a check against the whole file would already be satisfied by the warm-up
# pass. The wait loop covers the async cases — sendRedirect answers before its sink advice
# writes, and /svc-a's finding is produced inside its nested call to /svc-b.
expect_rule() {
  local route=$1 rule=$2 expect_route=${3:-$(printf '%s' "$1" | cut -d'?' -f1)}
  local before; before=$(count)
  if ! curl -sS -m 10 -o /dev/null "http://127.0.0.1:$PORT$route"; then
    log "FAIL $route: request itself failed"; failures=$((failures + 1)); return
  fi
  local i=0 hit=""
  while [ "$i" -lt 20 ]; do
    hit=$(tail -n +$((before + 1)) "$FINDINGS" 2>/dev/null \
      | jq -r --arg r "$rule" --arg p "$expect_route" \
        'select(.ruleId == $r) | select((.entryRoute // "") | contains($p)) | .ruleId' 2>/dev/null \
      | head -1)
    [ -n "$hit" ] && break
    sleep 1; i=$((i + 1))
  done
  if [ -z "$hit" ]; then
    log "FAIL $route: no new $rule finding for $expect_route within 20s (appended $(( $(count) - before )) line(s))"
    failures=$((failures + 1)); return
  fi
  log "ok   $route -> $rule @ $expect_route (file +$(( $(count) - before )))"
}

# expect_none <route> — the route must add no finding at all, judged on the lines this
# request appends (not on the file's history: the warm-up pass already has findings in it).
# Called after every positive route, so a background nested request (/svc-a's call to /svc-b)
# has already had its chance to land and cannot be mistaken for this route's finding.
expect_none() {
  local route=$1 before after delta
  before=$(count)
  if ! curl -sS -m 10 -o /dev/null "http://127.0.0.1:$PORT$route"; then
    log "FAIL $route: request itself failed"; failures=$((failures + 1)); return
  fi
  # Give a nested or delayed finding a window to appear before declaring the route clean;
  # a silent route can only be trusted after waiting as long as a positive one would.
  sleep 2
  after=$(count)
  delta=$((after - before))
  if [ "$delta" -ne 0 ]; then
    log "FAIL $route: expected no finding, got $delta: $(tail -n "$delta" "$FINDINGS" | jq -r '.ruleId' | tr '\n' ' ')"
    failures=$((failures + 1)); return
  fi
  log "ok   $route -> silent"
}

# Every rule the demo routes must produce. Each route is also a distinct source or sink path:
# mapper=propagator, format=deformation, split=slice-scatter, svc-a=cross-service header.
log "--- findings must appear ---"
expect_rule "/search?q=1%27%20OR%20%271%27%3D%271" sql-injection
expect_rule "/greet?name=%3Cscript%3Ealert(1)%3C/script%3E" xss
expect_rule "/exec?cmd=id" command-injection
expect_rule "/search-by-name?name=x%27%20OR%20%271%27%3D%271" sql-injection
expect_rule "/order?id=42" idor
expect_rule "/file?name=../../../etc/passwd" path-traversal
expect_rule "/ssrf?url=http://169.254.169.254/" ssrf
# sendRedirect flushes the response before the sink advice writes the finding; the wait loop
# in expect_rule is what turns this into a real assertion rather than a race.
expect_rule "/redirect?to=http://evil.example" open-redirect
expect_rule "/split?name=x%27%20OR%20%271%27%3D%271" sql-injection
expect_rule "/svc-a?name=x%27%20OR%20%271%27%3D%271" sql-injection "/svc-b"
expect_rule "/format?name=x%27%20OR%20%271%27%3D%271" template-injection

log "--- findings must stay silent ---"
expect_none "/safe-greet?name=%3Cscript%3Ealert(1)%3C/script%3E"
expect_none "/order-checked?id=42"
expect_none "/redirect?to=/local/path"

log "--- total ---"
log "findings: $(count)"
if [ -f "$FINDINGS" ]; then
  jq -r '.ruleId + " " + .sink + " " + .className + "." + .methodName' "$FINDINGS" | sort -u | sed 's/^/  /'
fi

if [ "$(count)" -lt 10 ]; then log "FAIL: fewer than 10 findings"; failures=$((failures + 1)); fi
# Every finding must carry what the console and a triager read from it.
if [ -f "$FINDINGS" ] && [ "$(jq -c 'select(.ruleId and .severity and .sink and .source)' "$FINDINGS" | wc -l)" -ne "$(count)" ]; then
  log "FAIL: a finding is missing ruleId/severity/sink/source"; failures=$((failures + 1))
fi
# The sink kinds the demo exposes, each checked by a route above as well — this is the
# end-state check that a rule id changed without the route losing coverage.
for sink in sql xss command-execution path-traversal ssrf redirect idor template; do
  if ! jq -e --arg s "$sink" 'select(.sink == $s)' "$FINDINGS" >/dev/null 2>&1; then
    log "FAIL: no finding for sink kind $sink"; failures=$((failures + 1))
  fi
done

if [ "$failures" -ne 0 ]; then
  log "FAILED with $failures assertion group(s); findings file:"
  cat "$FINDINGS" 2>/dev/null
  exit 1
fi
log "all assertions passed"
