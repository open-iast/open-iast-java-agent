#!/usr/bin/env bash
# Self-test for the properties the two workflows depend on, runnable without GitHub:
#
#   1. The base release is pinned in exactly one place in each workflow, and every job reads it
#      from there. A green run has to say which base it proved; a pin that a step quietly
#      bypasses (by inheriting a pom default, say) makes the green meaningless.
#   2. A gate run whose jar lacks a required symbol exits non-zero, and that exit status
#      reaches the job. GitHub runs a `run:` step under `bash -e`, so the script's own
#      failure is the job's failure -- the point of this test is to run the workflow's
#      verbatim step body under the same shell and watch it go red.
#   3. The release workflow stages a plugins/ directory and proves it with deploy-check.sh,
#      publishes only the product's own jars (never the base agent, which the base itself
#      releases), and refuses to replace an existing Release.
#   4. deploy-check.sh itself answers red when a product jar demands a newer base than the staged
#      agent: the loader only refuses plugins whose floor is above the running agent, so a wrong
#      floor loads quietly and breaks inside a woven call. The fixtures below are real jars
#      rewritten in place, and the positive half uses the real staged directory when it exists.
#   5. release-notes.sh (the release workflow's notes step) writes the eight-jar table from the
#      jars it is given, names the minimum JVM and the three 0.1.0 limitations, and refuses a
#      dist/ that holds a base artifact or a tag with no CHANGELOG section.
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
RELEASE=.github/workflows/release.yml
SCRATCH=target/gate-selftest
fails=0
ok()   { printf 'ok   %s\n' "$*"; }
bad()  { printf 'FAIL %s\n' "$*"; fails=$((fails + 1)); }

# pin_check <workflow> <label> — one tag literal, top-level, and read by the build step.
pin_check() {
  local file=$1 label=$2
  grep -qE '^  WEAVER_VERSION: v[0-9]' "$file" && ok "$label: top-level WEAVER_VERSION is a release tag" \
    || bad "$label: the top-level WEAVER_VERSION is not a release tag"
  grep -qE '^  WEAVER_GROUP_ID: ' "$file" && ok "$label: top-level WEAVER_GROUP_ID is set" \
    || bad "$label: the top-level WEAVER_GROUP_ID is missing"
  # The build step must pass the pin through; a hardcoded tag here would drift when the env
  # changes, which is the failure this pin exists to prevent.
  grep -q 'Dweaver-girl.version="$WEAVER_VERSION"' "$file" && ok "$label: the build reads WEAVER_VERSION" \
    || bad "$label: the build does not pass \$WEAVER_VERSION"
  grep -q 'weaver-girl-api:$WEAVER_VERSION' "$file" && ok "$label: the gate resolves the pinned api jar" \
    || bad "$label: the gate does not resolve the pinned api jar"
  # "One place" means a release tag appears exactly once in the file. A second literal tag
  # (in a step, in a job-level env, in a -D flag) is the drift this pin prevents, and it would
  # still pass the greps above if it happened to be the same tag today. Only full numeric
  # triples count, so a `v0.x.0` placeholder in a description is not a second pin.
  local n
  n=$(grep -cE 'v[0-9]+\.[0-9]+\.[0-9]+' "$file")
  [ "$n" -eq 1 ] && ok "$label: the release tag is written once, in the top-level env" \
    || bad "$label: the release tag is written $n times; expected 1 (top-level env only)"
}

# --- 1. one pin, read by both jobs -----------------------------------------
pin_check "$WORKFLOW" ci
pin_check "$RELEASE" release
grep -q 'bash scripts/ci/demo-smoke.sh' "$WORKFLOW" || bad "the ci demo job lost its smoke step"

# --- 1b. the release workflow stages, checks, and publishes only its own jars -----------
grep -q 'run-spring-demo.sh' "$RELEASE" && ok "release: stages through the launcher a user runs" \
  || bad "release: the plugins/ directory is not staged through run-spring-demo.sh"
grep -q 'deploy-check.sh' "$RELEASE" && ok "release: the staged directory goes through deploy-check.sh" \
  || bad "release: the staged plugins/ directory is never checked with deploy-check.sh"
grep -q 'bash scripts/ci/demo-smoke.sh' "$RELEASE" && ok "release: the artifacts are smoke-tested end to end" \
  || bad "release: no end-to-end smoke before the artifacts are uploaded"
grep -q -- '--notes-file release-notes.md dist/\*' "$RELEASE" && ok "release: assets attach to the Release" \
  || bad "release: nothing is attached to a GitHub Release"
# The notes are written by release-notes.sh now, which names docs/ci.md, docs/rules.md and
# KNOWN-ISSUES.md; the workflow must call it rather than inlining a heredoc.
grep -q 'scripts/ci/release-notes.sh' "$RELEASE" && ok "release: the notes come from the checked script" \
  || bad "release: the notes are not written by scripts/ci/release-notes.sh"
# The build job previews the same notes against the jars it just built, so a dry run (no tag
# named, nothing published) still prints the exact text the Release would carry.
grep -q '发布说明预览' "$RELEASE" && ok "release: a dry run previews the notes from the built jars" \
  || bad "release: the notes are only written in the publish job, so a dry run never shows them"
# The base agent is the base's to publish. If this workflow copied it into dist/, the Release
# would read as this repository repackaging the base.
grep -qE 'cp .*weaver-girl-agent' "$RELEASE" && bad "release: the workflow copies the base agent into the assets" \
  || ok "release: the base agent is not republished"
grep -q 'gh release view' "$RELEASE" && ok "release: an existing Release is never overwritten" \
  || bad "release: the publish step would overwrite an existing Release"
grep -qE '^  workflow_dispatch:' "$RELEASE" && ok "release: workflow_dispatch exists for a dry run" \
  || bad "release: no workflow_dispatch, so the pipeline can only be tested by publishing"
# A dispatch with no tag is the dry run CI uses; it must not be treated as a tag mismatch (the
# first real dispatch failed on exactly that).
grep -q 'GITHUB_EVENT_NAME" = "workflow_dispatch"' "$RELEASE" \
  && ok "release: an unnamed dispatch is a dry run, not a tag mismatch" \
  || bad "release: an unnamed dispatch would be rejected as a non-tag ref"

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

# --- 3. deploy-check reds a plugin whose floor is newer than the agent ------
# The loader (PluginCompatibilityChecker) refuses a plugin only when its declared floor is newer
# than the running agent; a floor that is too *low* is accepted and the mismatch surfaces inside a
# woven call. So the check has to be tested on the side that is easy to get wrong. Fixtures are
# the real product jars with only the one properties line rewritten, staged exactly as release.yml
# stages them, so the red is the launch a user would really have made.
DEPLOY_CHECK=scripts/ci/deploy-check.sh
check_dir="$SCRATCH/deploy-check"
rm -rf "$check_dir"; mkdir -p "$check_dir"
stage_fixture() { # stage_fixture <dir> <jar> <minimumAgentVersion> — rewrite one line of the real jar
  local stage=$1 jar=$2 min=$3
  mkdir -p "$stage"
  python3 - "$jar" "$stage/$(basename "$jar")" "$min" <<'PY'
import sys, zipfile
src, dst, minimum = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(src) as zin:
    entries = [(i, zin.read(i.filename)) for i in zin.infolist()]
# A fresh archive, not append: the appended properties entry would leave the original first, and
# Properties.load keeps the first value it sees.
with zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED) as out:
    for info, data in entries:
        if info.filename == 'META-INF/weaver-girl-plugin.properties':
            lines = data.decode('utf-8').splitlines()
            data = '\n'.join(
                'plugin.minimumAgentVersion=' + minimum if l.startswith('plugin.minimumAgentVersion=') else l
                for l in lines).encode('utf-8') + b'\n'
        out.writestr(info, data)
PY
}

declare -a A=()
while IFS= read -r f; do
  A=("${A[@]}" "$f")
done < <(ls -1 "${STAGED_DIR:-target/iast-spring-plugins}"/*.jar 2>/dev/null)
# The real agent jar is the only fixture source: it is the file whose declared floor decides
# whether a v1.2.0 directory loads on an older base at all. A bare checkout (nothing staged yet)
# skips these two cases rather than inventing a jar — run ./run-spring-demo.sh once to seed it.
fixture=${STAGED_DIR:-target/iast-spring-plugins}/open-iast-agent-0.1.0.jar
if [ ! -f "$fixture" ]; then
  ok "deploy-check: skipped (no $fixture staged yet; ./run-spring-demo.sh seeds it)"
else
  # Copy every other staged jar beside the fixture, so the directory is otherwise complete and
  # the single FAIL under test is the only one the check can raise.
  fill_dir() { for f in "${A[@]}"; do [ "$f" = "$fixture" ] || cp "$f" "$1/"; done; }

  stage_fixture "$check_dir/agent-overdeclared" "$fixture" 9.0.0; fill_dir "$check_dir/agent-overdeclared"
  out=$(bash "$DEPLOY_CHECK" "$check_dir/agent-overdeclared" --version 1.2.0 --product-version 0.1.0 2>&1)
  got=$?
  if [ "$got" -eq 1 ] && grep -q 'product plugin agent needs agent >= 9.0.0, but the staged agent is 1.2.0' <<<"$out"; then
    ok "deploy-check: a plugin whose floor is newer than the agent is a FAIL before launch"
  else
    bad "deploy-check: did not red a plugin with minimumAgentVersion 9.0.0 (exit $got)"
    printf '%s\n' "$out" | tail -6
  fi

  stage_fixture "$check_dir/agent-understated" "$fixture" 1.0.0; fill_dir "$check_dir/agent-understated"
  # The too-low floor is accepted by the loader, so staging is the only place it can be seen: the
  # check must still report the floor it was handed instead of only saying "ok".
  out=$(bash "$DEPLOY_CHECK" "$check_dir/agent-understated" --version 1.2.0 --product-version 0.1.0 2>&1)
  got=$?
  if [ "$got" -eq 0 ] && grep -q 'product plugin agent needs agent >= 1.0.0' <<<"$out"; then
    ok "deploy-check: the declared floor is reported verbatim (1.0.0 is accepted, but named)"
  else
    bad "deploy-check: an accepted floor was not reported, or the dir failed (exit $got)"
    printf '%s\n' "$out" | tail -6
  fi
fi

# --- 5. release-notes.sh writes the table it is given and refuses the wrong dist ----
NOTES=scripts/ci/release-notes.sh
notes_dir="$SCRATCH/release-notes"
rm -rf "$notes_dir"; mkdir -p "$notes_dir"
notes_src=${STAGED_DIR:-target/iast-spring-plugins}
if [ ! -f "$notes_src/open-iast-agent-0.1.0.jar" ]; then
  ok "release-notes: skipped (no staged product jars yet; ./run-spring-demo.sh seeds them)"
else
  # Positive: the product jars plus default-rules.yml, tagged 0.1.0, base v1.2.0 -- the exact
  # set `组织发布附件` produces (three jars + one yml, no capability jar).
  cp "$notes_src"/open-iast-*.jar config/default-rules.yml "$notes_dir/"
  notes_out="$SCRATCH/release-notes-golden.md"
  if WEAVER_VERSION=v1.2.0 bash "$NOTES" v0.1.0 --dist "$notes_dir" --out "$notes_out" >/dev/null 2>&1; then
    ok "release-notes: wrote the notes for v0.1.0 from the three product jars"
  else
    bad "release-notes: refused the real staged jars"
  fi
  # Counts plugin rows only: a row starts with a backticked jar name and has the four cells
  # `| jar | source | plugin.name | role |`. The table header/separator lines do not match.
  table_rows=$(grep -cE '^\| `[^`]+\.jar` \|' "$notes_out" 2>/dev/null || true)
  if [ "${table_rows:-0}" -eq 8 ] \
     && grep -q 'weaver-girl-runtime-management-api-1.2.0.jar' "$notes_out" \
     && grep -q '### 最低 JVM' "$notes_out" \
     && grep -q '流（flow）只记 servlet 线程' "$notes_out" \
     && grep -q '无 MQ、无跨重启' "$notes_out" \
     && grep -q '规则包须自备或按默认包边界使用' "$notes_out"; then
    ok "release-notes: eight plugin rows (3 product + 5 capability), the JVM table and the three limitations"
  else
    bad "release-notes: the table/limitations are missing ($table_rows rows)"
    sed -n '/### 一个 plugins/,/### 最低 JVM/p' "$notes_out" 2>/dev/null | head -12
  fi

  # Negative: a base jar in dist/. This repository publishes the three product jars only; a
  # capability jar here would read as repackaging the base, which the install steps deny.
  cp "$notes_src/weaver-girl-plugin-servlet-v1.2.0.jar" "$notes_dir/" 2>/dev/null || true
  if [ -f "$notes_dir/weaver-girl-plugin-servlet-v1.2.0.jar" ]; then
    out=$(WEAVER_VERSION=v1.2.0 bash "$NOTES" v0.1.0 --dist "$notes_dir" --out /dev/null 2>&1)
    got=$?
    if [ "$got" -eq 1 ] && grep -q 'is a base artifact' <<<"$out"; then
      ok "release-notes: a base jar in dist/ is refused before the notes are written"
    else
      bad "release-notes: did not refuse a base jar in dist/ (exit $got)"
    fi
    rm "$notes_dir/weaver-girl-plugin-servlet-v1.2.0.jar"
  fi

  # Negative: no CHANGELOG section -- the notes would list install steps with no account of
  # what changed, so the workflow must go red before `gh release create`.
  out=$(WEAVER_VERSION=v1.2.0 bash "$NOTES" v9.9.9 --dist "$notes_dir" --out /dev/null 2>&1)
  got=$?
  # -F: the bracket in `[9.9.9]` is literal text in the message, not a grep character class.
  if [ "$got" -eq 1 ] && grep -qF "has no '## [9.9.9]' section" <<<"$out"; then
    ok "release-notes: a tag with no CHANGELOG section is refused"
  else
    bad "release-notes: did not refuse v9.9.9 (exit $got)"
  fi
fi

printf '\n'
if [ "$fails" -ne 0 ]; then printf 'GATE SELFTEST FAILED: %d\n' "$fails"; exit 1; fi
printf 'GATE SELFTEST OK: pinned in one place, and a missing symbol reds the job\n'
