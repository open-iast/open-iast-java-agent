#!/usr/bin/env bash
# Self-test for the two properties the CI gate depends on, runnable without GitHub:
#
#   1. The base release is pinned in exactly one place, and both jobs read it from there.
#      A green run has to say which base it proved; a pin that a step quietly bypasses
#      (by inheriting a pom default, say) makes the green meaningless.
#   2. A gate run whose jar lacks a required symbol exits non-zero, and that exit status
#      reaches the job. GitHub runs a `run:` step under `bash -e`, so the script's own
#      failure is the job's failure -- the point of this test is to run the workflow's
#      verbatim step body under the same shell and watch it go red.
#
#   ./scripts/ci/gate-selftest.sh
#
# The negative case uses the base's previous release, whose api jar is known to miss the
# symbol this product adopted (TaintBridge#inheritedScopeId), so the failure is real rather
# than a fabricated jar. It needs that jar in the local repository (or reachable from
# JitPack), which is why this is a developer check and not a CI step.
set -uo pipefail
cd "$(dirname "$0")/../.."

WORKFLOW=.github/workflows/ci.yml
SCRATCH=target/gate-selftest
fails=0
ok()   { printf 'ok   %s\n' "$*"; }
bad()  { printf 'FAIL %s\n' "$*"; fails=$((fails + 1)); }

# --- 1. one pin, read by both jobs -----------------------------------------
[ "$(grep -c 'WEAVER_VERSION:' "$WORKFLOW")" -ge 1 ] || bad "the workflow does not pin WEAVER_VERSION"
grep -qE '^  WEAVER_VERSION: v[0-9]' "$WORKFLOW" && ok "top-level WEAVER_VERSION is a release tag" \
  || bad "the top-level WEAVER_VERSION is not a release tag"
grep -qE '^  WEAVER_GROUP_ID: ' "$WORKFLOW" && ok "top-level WEAVER_GROUP_ID is set" \
  || bad "the top-level WEAVER_GROUP_ID is missing"
# The build step must pass the pin through; a hardcoded tag here would drift when the env
# changes, which is the failure this pin exists to prevent.
grep -q 'Dweaver-girl.version="$WEAVER_VERSION"' "$WORKFLOW" && ok "mvn install reads WEAVER_VERSION" \
  || bad "mvn install does not pass \$WEAVER_VERSION"
grep -q 'weaver-girl-api:$WEAVER_VERSION' "$WORKFLOW" && ok "the gate resolves the pinned api jar" \
  || bad "the gate does not resolve the pinned api jar"
grep -q 'bash scripts/ci/demo-smoke.sh' "$WORKFLOW" || bad "the demo job lost its smoke step"
# "One place" means a release tag appears exactly once in the file. A second literal tag
# (in a step, in a job-level env, in a -D flag) is the drift this pin prevents, and it would
# still pass the greps above if it happened to be the same tag today.
TAG_LITERALS=$(grep -cE 'v[0-9]+\.[0-9]+\.[0-9]+' "$WORKFLOW")
[ "$TAG_LITERALS" -eq 1 ] && ok "the release tag is written once, in the top-level env" \
  || bad "the release tag is written $TAG_LITERALS times; expected 1 (top-level env only)"

# --- 2. a missing symbol reds the run --------------------------------------
# The gate step's own body, lifted from the workflow verbatim: testing a transcribed copy
# would prove nothing about what CI actually runs. Only the output directory is swapped so
# this test cannot seed the next real build; the coordinates come from the workflow's own
# `env:` block, exactly as GitHub would supply them.
GROUP_ID=$(sed -nE 's/^  WEAVER_GROUP_ID: (.+)$/\1/p' "$WORKFLOW" | head -1)
REF_TAG=$(sed -nE 's/^  WEAVER_VERSION: (v[0-9.]+)$/\1/p' "$WORKFLOW" | head -1)

body_for() {
  python3 - "$1" <<'PY'
import sys
out = sys.argv[1]
lines = open('.github/workflows/ci.yml', encoding='utf-8').read().splitlines()
i = next(n for n in range(len(lines)) if lines[n].strip() == '- name: 底座 api 契约守门')
j = next(n for n in range(i + 1, len(lines)) if lines[n].strip() == 'run: |')
body = []
for l in lines[j + 1:]:
    if l.strip() and len(l) - len(l.lstrip()) <= 8:
        break
    body.append(l[10:])
print('\n'.join(body).replace('target/base-api', out))
PY
}

run_case() { # run_case <tag> <expected-exit> <must-mention>
  local tag=$1 want=$2 says=$3 out="$SCRATCH/$1"
  local body; body=$(body_for "$out") || { bad "$tag: could not lift the gate step"; return; }
  rm -rf "$out"; mkdir -p "$out"
  # `-e` is the shell GitHub uses for a `run:` step: the first non-zero command ends it.
  local log="$out/step.log"
  WEAVER_GROUP_ID="$GROUP_ID" WEAVER_VERSION="$tag" bash -eo pipefail -c "$body" >"$log" 2>&1
  local got=$?
  if [ "$got" -ne "$want" ]; then
    bad "$tag: gate exited $got, expected $want"; tail -5 "$log"; return
  fi
  if [ "$want" -eq 0 ]; then
    ok "$tag: gate passes the pinned jar ($(grep 'base-api\] OK' "$log" | tail -1))"
  else
    grep -q "$says" "$log" && ok "$tag: gate fails and names $says (exit $got, survives to the job)" \
      || { bad "$tag: gate failed without naming $says"; tail -5 "$log"; }
  fi
}

# Positive control: the release the workflow pins.
[ -n "$REF_TAG" ] && [ -n "$GROUP_ID" ] && run_case "$REF_TAG" 0 '' \
  || bad "could not read the pinned coordinates to test against"

# Negative control: the immediately preceding release, which lacks the adopted symbol.
PREV_TAG=$(python3 - "$REF_TAG" <<'PY'
import sys
maj, min, pat = (int(x) for x in sys.argv[1].lstrip('v').split('.'))
print('v%d.%d.%d' % (maj, min, pat - 1) if pat else 'v%d.%d.0' % (maj, min - 1))
PY
)
run_case "$PREV_TAG" 1 'inheritedScopeId'

printf '\n'
if [ "$fails" -ne 0 ]; then printf 'GATE SELFTEST FAILED: %d\n' "$fails"; exit 1; fi
printf 'GATE SELFTEST OK: pinned in one place, and a missing symbol reds the job\n'
