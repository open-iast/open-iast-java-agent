#!/usr/bin/env bash
# End-to-end proof of the shipped default rule pack (config/default-rules.yml).
#
#   ./scripts/ci/default-rules-smoke.sh                       # offline build, fixed port
#   PORT=18184 ./scripts/ci/default-rules-smoke.sh            # a different port
#   MVN_FLAGS="-q -o -Dweaver-girl.groupId=... -Dweaver-girl.version=1.2.0" ...   # offline
#
# Why this exists next to spring-demo-smoke.sh: that smoke runs the *fixture's own* pack
# (spring-demo-rules.yml), whose sinks name classes the fixture wrote (ResponseWriter,
# HtmlEscaper). It proves the engine works through a Spring dispatch, but it says nothing about
# what a real application gets out of the box. This script launches the same fixture with
# RULES_PATH=config/default-rules.yml, so every finding it asserts comes from the pack a user
# would install, and every silence it asserts is a safe route the pack must not report.
#
# It asserts four things a shipped pack can get wrong:
#   1. it loads and maps to interceptors (no malformed entry, every rule registered);
#   2. its xss rule fires on a framework body writer, with the request value as the argument;
#   3. its ssrf rule fires on a framework HTTP client used with an attacker-chosen URL;
#   4. it stays silent on the three safe neighbours (encoded body, constant-host URL, whitelisted
#      query) and does not disturb the base's own SQL sink.
set -uo pipefail
cd "$(dirname "$0")/../.."

if [ -z "${PORT:-}" ]; then
  PORT=$(python3 -c 'import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
fi

RULES=config/default-rules.yml
if [ ! -f "$RULES" ]; then
  echo "[default-smoke] FAIL $RULES is missing" >&2
  exit 1
fi

FINDINGS=target/spring-findings.jsonl
RUN_LOG=target/run-default-rules.log
mkdir -p target
rm -f "$FINDINGS" "$RUN_LOG"

log() { printf '[default-smoke] %s\n' "$*"; }

RULES_PATH="$RULES" PORT="$PORT" ./run-spring-demo.sh >"$RUN_LOG" 2>&1 &
LAUNCHER_PID=$!
cleanup() {
  kill "$LAUNCHER_PID" 2>/dev/null
  local pids
  pids=$(ps -eo pid,args | grep -E "java .*-javaagent.*demo\.port=$PORT" | grep -v grep | awk '{print $1}')
  [ -n "$pids" ] && kill $pids 2>/dev/null
  wait "$LAUNCHER_PID" 2>/dev/null
}
trap cleanup EXIT

# run-spring-demo.sh builds before it launches, so the wait budget covers a cold Maven build plus
# an agent attach and a Spring context refresh.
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
log "fixture listening on 127.0.0.1:$PORT with $RULES"

count() { local n; n=$(wc -l <"$FINDINGS" 2>/dev/null | tr -d ' \n'); printf '%s' "${n:-0}"; }

failures=0
fail() { log "FAIL $*"; failures=$((failures + 1)); }

log "--- the pack loads and maps every rule to an interceptor ---"
# The override must have reached the agent: rule packs are resolved at plugin start, so a config
# that still pointed at the fixture's pack would leave no trace of this line.
grep -q "Rule pack overridden: rulesPath: .*config/default-rules.yml" "$RUN_LOG" \
  || fail "RULES_PATH override did not reach the launcher: $(grep -m1 'Rule pack overridden' "$RUN_LOG" || echo 'no override line')"
registered=$(grep -m1 -o "registered [0-9]* interceptor definition(s) from rules" "$RUN_LOG" | grep -o "[0-9]*" | head -1)
if [ -z "${registered:-}" ]; then
  fail "the plugin never logged its rule→interceptor mapping; log follows: $(tail -20 "$RUN_LOG")"
else
  # 11 sink rules + 1 sanitiser; a smaller number means an entry was dropped.
  [ "$registered" -ge 12 ] || fail "only $registered rule(s) mapped to interceptors, expected >= 12"
  log "ok   $registered interceptor definition(s) registered from $RULES"
fi
for rule in default-xss-response-body default-ssrf-execute default-html-escape; do
  grep -q "$rule" "$RUN_LOG" || fail "rule $rule is not in the registered set: $(grep -m3 'open-iast-default-' "$RUN_LOG" || echo 'none')"
done
# A malformed entry is skipped rather than fatal, so a pack can "load" while silently losing a
# rule — the plugin logs every such entry as `rules: <entry> skipped: <reason>`, which is what
# this assertion refuses to see.
if grep -qE "rules: .*entry skipped:|rules: rule pack root is not a map" "$RUN_LOG"; then
  fail "a rule entry was malformed or skipped: $(grep -m3E 'rules: .*entry skipped:|rules: rule pack root is not a map' "$RUN_LOG")"
fi

log "--- agent wiring ---"
grep -q "Registered interceptor: servlet-javax.servlet.http.HttpServlet-service" "$RUN_LOG" \
  || fail "the servlet plugin did not register its HttpServlet.service hook; log follows: $(tail -20 "$RUN_LOG")"

# wait_for_finding <rule-id> <since-line> <deadline-seconds>: the first line appended after
# `since` whose ruleId matches, or nothing.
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

log "--- warm-up ---"
# The first dispatch pays class loading and the late-class sweep; the cost is not charged to the
# asserted request. /orders/ping touches no request data, so it cannot add a finding.
for _ in 1 2 3; do
  curl -sS -m 15 -o /dev/null "http://127.0.0.1:$PORT/orders/ping" || true
done
sleep 2
[ "$(count)" -eq 0 ] || fail "warm-up (/orders/ping) produced $(count) finding(s) before any attack"

log "--- a reflected body must reach the pack's xss sink through Spring's writer ---"
# /orders/direct returns the bound name inside a @ResponseBody String. Nothing encodes it and
# nothing in the fixture is involved: the value is written by AbstractMessageConverterMethodProcessor,
# the framework method the pack names.
XSS_PAYLOAD='name=%3Cscript%3Ealert(1)%3C%2Fscript%3E'
before=$(count)
if ! curl -sS -m 10 -o /dev/null "http://127.0.0.1:$PORT/orders/direct?$XSS_PAYLOAD"; then
  fail "/orders/direct: the request itself failed"
fi
if hit=$(wait_for_finding xss "$before" 20); then
  log "ok   /orders/direct -> xss (trace $(printf '%s' "$hit" | jq -r '.traceId'))"
  printf '%s' "$hit" | jq -e '.className | endswith("AbstractMessageConverterMethodProcessor")' >/dev/null 2>&1 \
    || fail "xss className is not the framework writer: $(printf '%s' "$hit" | jq -r '.className')"
  printf '%s' "$hit" | jq -e '.methodName == "writeWithMessageConverters"' >/dev/null 2>&1 \
    || fail "xss methodName is not writeWithMessageConverters: $(printf '%s' "$hit" | jq -r '.methodName')"
  printf '%s' "$hit" | jq -e '.entryRoute == "GET /orders/direct"' >/dev/null 2>&1 \
    || fail "xss entryRoute is not 'GET /orders/direct': $(printf '%s' "$hit" | jq -r '.entryRoute')"
  printf '%s' "$hit" | jq -e '.source | startswith("http.parameter:")' >/dev/null 2>&1 \
    || fail "xss source is not a request parameter: $(printf '%s' "$hit" | jq -r '.source')"
  printf '%s' "$hit" | jq -e '.argument | contains("<script>")' >/dev/null 2>&1 \
    || fail "xss argument is not the reflected script: $(printf '%s' "$hit" | jq -r '.argument')"
  printf '%s' "$hit" | jq -e '.sink == "xss" and .severity == "HIGH" and .line >= 0' >/dev/null 2>&1 \
    || fail "xss is not HIGH/xss with a real line: $(printf '%s' "$hit" | jq -r '.severity + "/" + .sink + " line=" + (.line|tostring)')"
else
  fail "/orders/direct: no xss finding among the lines this request appended ($(( $(count) - before )) line(s)) within 20s"
fi

log "--- an attacker-chosen URL must reach the pack's ssrf sink ---"
# /orders/fetch hands the request value to RestTemplate unchanged. Port 1 is closed, so the call
# fails fast; a failed connection has still received the attacker's URL, which is the finding.
SSRF_PAYLOAD='url=http:%2F%2F127.0.0.1:1%2F'
before=$(count)
if ! curl -sS -m 10 -o /dev/null "http://127.0.0.1:$PORT/orders/fetch?$SSRF_PAYLOAD"; then
  fail "/orders/fetch: the request itself failed"
fi
if hit=$(wait_for_finding ssrf "$before" 20); then
  log "ok   /orders/fetch -> ssrf (trace $(printf '%s' "$hit" | jq -r '.traceId'))"
  # getForObject delegates to execute; the interceptor sits on RestTemplate itself, so either
  # frame may be reported — but it must be RestTemplate and it must name the outbound URL.
  printf '%s' "$hit" | jq -e '.className | endswith("RestTemplate")' >/dev/null 2>&1 \
    || fail "ssrf className is not RestTemplate: $(printf '%s' "$hit" | jq -r '.className')"
  printf '%s' "$hit" | jq -e '.entryRoute == "GET /orders/fetch"' >/dev/null 2>&1 \
    || fail "ssrf entryRoute is not 'GET /orders/fetch': $(printf '%s' "$hit" | jq -r '.entryRoute')"
  printf '%s' "$hit" | jq -e '.source | startswith("http.parameter:")' >/dev/null 2>&1 \
    || fail "ssrf source is not a request parameter: $(printf '%s' "$hit" | jq -r '.source')"
  printf '%s' "$hit" | jq -e '.argument | contains("127.0.0.1")' >/dev/null 2>&1 \
    || fail "ssrf argument is not the attacker URL: $(printf '%s' "$hit" | jq -r '.argument')"
  printf '%s' "$hit" | jq -e '.sink == "ssrf" and .severity == "HIGH"' >/dev/null 2>&1 \
    || fail "ssrf is not HIGH/ssrf: $(printf '%s' "$hit" | jq -r '.severity + "/" + .sink')"
else
  fail "/orders/fetch: no ssrf finding among the lines this request appended ($(( $(count) - before )) line(s)) within 20s"
fi

# The negative routes come after the positive ones so every rule has already been exercised: a
# silence here is the value-level check doing its job, not a rule that never fired.
assert_silent() {
  local route=$1 query=$2 why=$3
  local before n i delta
  before=$(count)
  for _ in 1 2 3; do
    curl -sS -m 10 -o /dev/null "http://127.0.0.1:$PORT$route$query" || fail "$route returned an error"
  done
  # Interceptors sit on the response path; a finding written after the HTTP response returns
  # would still land within this window.
  for i in $(seq 1 5); do
    delta=$(( $(count) - before ))
    [ "$delta" -eq 0 ] && break
    sleep 1
  done
  delta=$(( $(count) - before ))
  if [ "$delta" -ne 0 ]; then
    fail "$route: expected no finding ($why), got $delta: $(tail -n "$delta" "$FINDINGS" | jq -r '.ruleId + " " + .className' | tr '\n' ' ')"
  else
    log "ok   $route silent ($why)"
  fi
}

log "--- the encoded neighbour must be silent ---"
# /orders/direct-safe returns HtmlUtils.htmlEscape of the finished text, the pack's own sanitiser:
# the value the xss sink sees carries html-encoded, which is in that sink's disallowed set.
assert_silent /orders/direct-safe "?$XSS_PAYLOAD" "encoded by the pack's own sanitiser"

log "--- the constant-host neighbour must be silent ---"
# /orders/fetch-safe keeps only the caller's path and prefixed it with a constant host, so the
# host under the taint slice is the fixture's own — hasAttackerHost says no.
assert_silent /orders/fetch-safe "?url=%2Forders%2Fping" "URL host is a constant"
assert_silent /orders/fetch-safe "?url=http:%2F%2Fevil.example%2Forders%2Fping" "attacker host dropped, constant host kept"

log "--- the whitelisted query and the data-free route must be silent ---"
assert_silent /orders/safe "?id=42" "id maps onto a constant list"
assert_silent /orders/ping "" "no request data"
# The pack must not disturb the base's own catalogue: the SQL sink is the base's, and it has to
# keep firing with a pack that names only xss/ssrf.
log "--- the base's SQL sink still fires under the default pack ---"
before=$(count)
curl -sS -m 10 -o /dev/null "http://127.0.0.1:$PORT/orders/search?id=1%27%20OR%20%271%27%3D%271" \
  || fail "/orders/search returned an error"
if hit=$(wait_for_finding sql-injection "$before" 20); then
  log "ok   /orders/search -> sql-injection (trace $(printf '%s' "$hit" | jq -r '.traceId'))"
  printf '%s' "$hit" | jq -e '.entryRoute == "GET /orders/search" and .sink == "sql"' >/dev/null 2>&1 \
    || fail "sql finding does not name the search route and the sql sink: $(printf '%s' "$hit" | jq -r '.entryRoute + "/" + .sink')"
else
  fail "/orders/search: the base SQL sink stopped firing under the default pack"
fi

log "--- total ---"
log "findings: $(count)"
if [ -f "$FINDINGS" ]; then
  jq -r '.ruleId + " " + .sink + " @" + (.entryRoute // "?") + "  " + .className + "." + .methodName' "$FINDINGS" \
    | sort | uniq -c | sed 's/^/  /'
  # Every finding must carry what the console reads from it.
  bad=$(jq -c 'select(.ruleId and .severity and .sink and .source and .entryRoute and .traceId)' "$FINDINGS" | wc -l)
  [ "$bad" -eq "$(count)" ] || fail "a finding is missing one of ruleId/severity/sink/source/entryRoute/traceId"
fi
# Only the three attack routes may report; the pack's own negatives must account for the rest.
if [ -f "$FINDINGS" ]; then
  other=$(jq -r 'select(.ruleId != "xss" and .ruleId != "ssrf" and .ruleId != "sql-injection") | .ruleId' "$FINDINGS" | head -1)
  [ -z "$other" ] || fail "an unexpected rule id reported under the default pack: $other"
fi

if [ "$failures" -ne 0 ]; then
  log "FAILED with $failures assertion(s); findings file:"
  cat "$FINDINGS" 2>/dev/null
  exit 1
fi
log "all assertions passed"
