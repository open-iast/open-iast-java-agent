#!/usr/bin/env bash
# End-to-end through a real Spring MVC dispatch: launch the fixture under the agent (embedded
# Tomcat + Spring's DispatcherServlet), drive the controller, and assert what must and must not
# be reported.
#
#   ./scripts/ci/spring-demo-smoke.sh              # builds via run-spring-demo.sh, then asserts
#   PORT=18181 ./scripts/ci/spring-demo-smoke.sh   # a fixed port instead of a free one
#
# Why this exists next to demo-smoke.sh: the demo's servlet overrides service() itself, so it
# cannot show that the product works through a framework entry point. Here the request is routed
# by Spring's own DispatcherServlet (an HttpServlet subclass reached through its inherited
# service()), and the controller method is bound by Spring's argument resolvers — the shape every
# Spring MVC deployment has.
#
# Each assertion reads the lines the request appended, not the file's history, and every request
# carries a fresh trace id, so the collector's dedup cannot swallow a real new finding.
set -uo pipefail
cd "$(dirname "$0")/../.."

if [ -z "${PORT:-}" ]; then
  PORT=$(python3 -c 'import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
fi

FINDINGS=target/spring-findings.jsonl
RUN_LOG=target/run-spring-demo.log
mkdir -p target
rm -f "$FINDINGS" "$RUN_LOG"

log() { printf '[spring-smoke] %s\n' "$*"; }

PORT="$PORT" ./run-spring-demo.sh >"$RUN_LOG" 2>&1 &
LAUNCHER_PID=$!
cleanup() {
  kill "$LAUNCHER_PID" 2>/dev/null
  local pids
  pids=$(ps -eo pid,args | grep -E "java .*-javaagent.*demo\.port=$PORT" | grep -v grep | awk '{print $1}')
  [ -n "$pids" ] && kill $pids 2>/dev/null
  wait "$LAUNCHER_PID" 2>/dev/null
}
trap cleanup EXIT

# run-demo.sh builds before it launches, so the wait budget covers a cold Maven build and an
# agent attach plus a Spring context refresh.
ready=0
for _ in $(seq 1 300); do
  if curl -sS -m 2 -o /dev/null "http://127.0.0.1:$PORT/orders/ping" 2>/dev/null; then ready=1; break; fi
  if ! kill -0 "$LAUNCHER_PID" 2>/dev/null; then
    log "the launcher exited before the app answered; log follows:"; tail -80 "$RUN_LOG"; exit 1
  fi
  sleep 1
done
if [ "$ready" != 1 ]; then
  log "the Spring fixture did not answer on port $PORT within 300s; log follows:"; tail -80 "$RUN_LOG"; exit 1
fi
log "fixture listening on 127.0.0.1:$PORT"

count() { local n; n=$(wc -l <"$FINDINGS" 2>/dev/null | tr -d ' \n'); printf '%s' "${n:-0}"; }

failures=0
fail() { log "FAIL $*"; failures=$((failures + 1)); }

# The framework entry point must be the woven one: the servlet plugin registers on
# HttpServlet subclasses, so the log naming the dispatcher's superclass proves the dispatch the
# assertion relies on is the instrumented one (and not the demo servlet's override).
log "--- agent wiring ---"
grep -q "Registered interceptor: servlet-javax.servlet.http.HttpServlet-service" "$RUN_LOG" \
  || fail "the servlet plugin did not register its HttpServlet.service hook; log follows: $(tail -20 "$RUN_LOG")"
if grep -q "Inactive plugins" "$RUN_LOG" && grep "Inactive plugins" "$RUN_LOG" | grep -q "servlet"; then
  fail "the servlet plugin is in the inactive set: $(grep 'Inactive plugins' "$RUN_LOG")"
fi

# wait_for_lines <minimum> <deadline-seconds>
wait_for_lines() {
  local want=$1 deadline=$2 i=0
  while [ "$i" -lt "$deadline" ]; do
    [ "$(count)" -ge "$want" ] && return 0
    sleep 1; i=$((i + 1))
  done
  [ "$(count)" -ge "$want" ]
}

log "--- warm-up ---"
# The agent's first request pays the late-class sweep and the JIT; that cost is not charged to
# the asserted route.
for _ in 1 2 3; do
  curl -sS -m 15 -o /dev/null "http://127.0.0.1:$PORT/orders/search?id=1%27%20OR%20%271%27%3D%271" || true
done
wait_for_lines 1 40 || { log "no finding after warm-up; log follows:"; tail -80 "$RUN_LOG"; exit 1; }
log "warm-up done, $(count) finding(s) so far"

INJECTION='id=1%27%20OR%20%271%27%3D%271'

log "--- a Spring MVC request must report through the dispatcher ---"
before=$(count)
# The assertion reads the lines this one request appended, never the file's history: the warm-up
# pass already has findings in it. Every request opens its own taint scope (the base's servlet
# hook), and the collector's dedup key carries that scope's trace, so a retried request's finding
# is a new line rather than a duplicate.
if ! curl -sS -m 10 -o /dev/null "http://127.0.0.1:$PORT/orders/search?$INJECTION"; then
  fail "/orders/search: the request itself failed"
fi
hit=""
for i in $(seq 1 20); do
  hit=$(tail -n +$((before + 1)) "$FINDINGS" 2>/dev/null \
    | jq -c 'select(.ruleId == "sql-injection")' 2>/dev/null \
    | head -1)
  [ -n "$hit" ] && break
  sleep 1
done
if [ -z "$hit" ]; then
  fail "/orders/search: no sql-injection finding among the lines this request appended ($(( $(count) - before )) line(s)) within 20s"
else
  log "ok   /orders/search -> sql-injection (trace $(printf '%s' "$hit" | jq -r '.traceId'))"
  # The finding must name the framework entry route, the application call site and its line —
  # the four fields the console and a triager read from a finding.
  printf '%s' "$hit" | jq -e '.entryRoute == "GET /orders/search"' >/dev/null 2>&1 \
    || fail "entryRoute is not 'GET /orders/search': $(printf '%s' "$hit" | jq -r '.entryRoute')"
  printf '%s' "$hit" | jq -e '.className | endswith("OrdersDao")' >/dev/null 2>&1 \
    || fail "className is not the application DAO: $(printf '%s' "$hit" | jq -r '.className')"
  printf '%s' "$hit" | jq -e '.methodName == "findOrder"' >/dev/null 2>&1 \
    || fail "methodName is not findOrder: $(printf '%s' "$hit" | jq -r '.methodName')"
  printf '%s' "$hit" | jq -e '.line >= 0' >/dev/null 2>&1 \
    || fail "line is the -1 placeholder: $(printf '%s' "$hit" | jq -r '.line')"
  printf '%s' "$hit" | jq -e '.source | startswith("http.parameter:")' >/dev/null 2>&1 \
    || fail "source is not a request parameter: $(printf '%s' "$hit" | jq -r '.source')"
  printf '%s' "$hit" | jq -e '.argument | contains("OR")' >/dev/null 2>&1 \
    || fail "the reported argument is not the concatenated statement: $(printf '%s' "$hit" | jq -r '.argument')"
  printf '%s' "$hit" | jq -e '.severity == "CRITICAL" and .sink == "sql"' >/dev/null 2>&1 \
    || fail "severity/sink is not the SQL grade: $(printf '%s' "$hit" | jq -r '.severity + "/" + .sink')"
fi

# wait_for_finding <rule-id> <since-line> <deadline-seconds>: the first line this request appended
# whose ruleId matches, or nothing. Reads the appended tail, never the file's history.
wait_for_finding() {
  local rule_id=$1 since=$2 deadline=$3 i=0 hit=""
  while [ "$i" -lt "$deadline" ]; do
    hit=$(tail -n +$((since + 1)) "$FINDINGS" 2>/dev/null \
      | jq -c --arg r "$rule_id" 'select(.ruleId == $r)' 2>/dev/null | head -1)
    [ -n "$hit" ] && { printf '%s' "$hit"; return 0; }
    sleep 1; i=$((i + 1))
  done
  return 1
}

log "--- a reflected value must reach the xss sink through the dispatcher ---"
# /orders/greet binds the name by Spring's argument resolver, echoes it into the fixture's own
# response writer (the product's sensor: true xss sink), and Spring writes the handler's String
# out as the body. The unencoded shape is the point: nothing on this path sanitises it.
XSS_PAYLOAD='name=%3Cscript%3Ealert(1)%3C%2Fscript%3E'
before=$(count)
if ! curl -sS -m 10 -o /dev/null "http://127.0.0.1:$PORT/orders/greet?$XSS_PAYLOAD"; then
  fail "/orders/greet: the request itself failed"
fi
if hit=$(wait_for_finding xss "$before" 20); then
  log "ok   /orders/greet -> xss (trace $(printf '%s' "$hit" | jq -r '.traceId'))"
  printf '%s' "$hit" | jq -e '.entryRoute == "GET /orders/greet"' >/dev/null 2>&1 \
    || fail "xss entryRoute is not 'GET /orders/greet': $(printf '%s' "$hit" | jq -r '.entryRoute')"
  # className is the app frame the finding was reported from (the controller), while the sink
  # method that was actually hit is the first stack frame. Both are asserted: a report whose
  # stack never shows the fixture's writer would mean something else fired.
  printf '%s' "$hit" | jq -e '.className | endswith("OrdersController")' >/dev/null 2>&1 \
    || fail "xss className is not the fixture's controller: $(printf '%s' "$hit" | jq -r '.className')"
  printf '%s' "$hit" | jq -e '.stackTrace | split("\n")[0] | contains("ResponseWriter.write")' >/dev/null 2>&1 \
    || fail "xss stack does not start at the fixture's writer: $(printf '%s' "$hit" | jq -r '.stackTrace | split("\n")[0]')"
  printf '%s' "$hit" | jq -e '.sink == "xss" and .severity == "HIGH"' >/dev/null 2>&1 \
    || fail "xss grade is not HIGH/HIGH: $(printf '%s' "$hit" | jq -r '.severity + "/" + .sink')"
  printf '%s' "$hit" | jq -e '.source | startswith("http.parameter:")' >/dev/null 2>&1 \
    || fail "xss source is not a request parameter: $(printf '%s' "$hit" | jq -r '.source')"
  printf '%s' "$hit" | jq -e '.argument | contains("<script>")' >/dev/null 2>&1 \
    || fail "xss argument is not the reflected script: $(printf '%s' "$hit" | jq -r '.argument')"
else
  fail "/orders/greet: no xss finding among the lines this request appended ($(( $(count) - before )) line(s)) within 20s"
fi

log "--- the encoded neighbour must be silent ---"
# Same sink, same writer, but the value goes through the pack's html-encoding sanitiser first:
# the encoded copy carries the tag, so the sink's disallowed set suppresses it. A finding here
# would mean the tag check is not applied and every sanitiser route would misfire.
before=$(count)
for _ in 1 2 3; do
  curl -sS -m 10 -o /dev/null "http://127.0.0.1:$PORT/orders/safe-greet?$XSS_PAYLOAD" \
    || fail "/orders/safe-greet returned an error"
done
sleep 3
delta=$(( $(count) - before ))
[ "$delta" -eq 0 ] || fail "/orders/safe-greet: expected no finding, got $delta: $(tail -n "$delta" "$FINDINGS" | jq -r '.ruleId + " " + .source' | tr '\n' ' ')"

log "--- whitelisted route must be silent ---"
# The controller maps the parsed id onto a constant list, so the statement carries text this
# class wrote. No source reaches the sink text; three requests must append nothing.
before=$(count)
for _ in 1 2 3; do
  curl -sS -m 10 -o /dev/null "http://127.0.0.1:$PORT/orders/safe?id=42" || fail "/orders/safe returned an error"
done
sleep 3
delta=$(( $(count) - before ))
[ "$delta" -eq 0 ] || fail "/orders/safe: expected no finding, got $delta: $(tail -n "$delta" "$FINDINGS" | jq -r '.ruleId + " " + .source' | tr '\n' ' ')"

log "--- a route with no request data must be silent ---"
before=$(count)
for _ in 1 2 3; do
  curl -sS -m 10 -o /dev/null "http://127.0.0.1:$PORT/orders/ping" || fail "/orders/ping returned an error"
done
sleep 2
delta=$(( $(count) - before ))
[ "$delta" -eq 0 ] || fail "/orders/ping: expected no finding, got $delta"

log "--- total ---"
log "findings: $(count)"
if [ -f "$FINDINGS" ]; then
  jq -r '.ruleId + " " + .sink + " " + .className + "." + .methodName + " @" + (.entryRoute // "?")' "$FINDINGS" | sort -u | sed 's/^/  /'
fi
# Every finding must carry what the console reads from it.
if [ -f "$FINDINGS" ] && [ "$(jq -c 'select(.ruleId and .severity and .sink and .source and .entryRoute and .traceId)' "$FINDINGS" | wc -l)" -ne "$(count)" ]; then
  fail "a finding is missing one of ruleId/severity/sink/source/entryRoute/traceId"
fi

if [ "$failures" -ne 0 ]; then
  log "FAILED with $failures assertion(s); findings file:"
  cat "$FINDINGS" 2>/dev/null
  exit 1
fi
log "all assertions passed"
