#!/usr/bin/env bash
# Check a staged plugins/ directory before an agent is launched with it.
#
#   ./scripts/ci/deploy-check.sh target/iast-spring-plugins --version 1.2.0 \
#       --agent-jar <weaver-girl-agent-1.2.0.jar>
#
# Why this exists: a bad plugin directory does not fail at staging time, it fails minutes later
# inside the instrumented JVM — a missing capability jar looks like "the hook never fired", two
# copies of the same capability look like duplicated findings, and a stray base jar on the
# plugin classpath collides with the agent's own copy (the plugin classloader is its own island;
# see CLAUDE.md's classloader rules). A staging-time check turns each of those into one line.
#
# What is asserted:
#   1. The directory holds exactly the required jars, one version each: five base capabilities
#      (servlet, jdbc, runtime-taint, runtime-json-events, runtime-management-api) and the three
#      product plugins (open-iast-agent / -collector / -triage). A second copy of any of them is
#      a FAIL: the loader sees two plugins of the same name.
#   2. No product jar carries base internals: `weaver-girl-core` or `weaver-girl-api` classes
#      (the api must be provided by the agent; a private copy would drift) and no ByteBuddy.
#   3. Every product jar declares its SPI three ways (services file, weaver-girl-plugin.properties,
#      weavergirl-capabilities) — a jar without those is silently "unloaded". Its
#      plugin.minimumAgentVersion must not demand a newer base than --version: the loader refuses
#      only plugins that need a *newer* agent, so an under-declared floor loads next to an older
#      base and breaks later, inside a woven call.
#   4. When --agent-jar is given, its Implementation-Version must equal --version, and every
#      staged capability jar's pom.properties must name the same version: the product plugin
#      speaks the api of the agent it is staged next to, so a mixed pair is the same classloader
#      crash one launch later.
#
# Exit 0 only when every check passed; each failure prints `FAIL <reason>` and the last line is
# either `PASS:` or `FAILED:` with the count, so a CI greps one line.
set -uo pipefail

CAPABILITIES="plugin-servlet plugin-jdbc runtime-taint runtime-json-events runtime-management-api"
PRODUCTS="agent collector triage"

DIR=${1:-}
if [ -z "$DIR" ] || [ ! -d "$DIR" ] || [ "$(ls -A "$DIR" 2>/dev/null)" = "" ]; then
  echo "usage: $0 <plugins-dir> [--version V] [--agent-jar J] [--product-version PV]" >&2
  [ -n "$DIR" ] && echo "FAIL directory '$DIR' is missing or empty" >&2
  exit 2
fi
shift
VERSION=1.2.0
AGENT_JAR=""
PRODUCT_VERSION=0.1.0
while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION=$2; shift 2 ;;
    --agent-jar) AGENT_JAR=$2; shift 2 ;;
    --product-version) PRODUCT_VERSION=$2; shift 2 ;;
    *) echo "FAIL unknown argument '$1'" >&2; exit 2 ;;
  esac
done

fails=0
ok() { printf '  ok   %s\n' "$*"; }
fail() { printf 'FAIL %s\n' "$*"; fails=$((fails + 1)); }

# jar_entries <jar> — the archive's member names, or nothing when the file is not a zip.
jar_entries() { unzip -Z1 "$1" 2>/dev/null; }

# version_gt A B — true when A is a strictly newer dot-separated number than B. Both sides come
# from build metadata, never user input; a malformed value compares as "not newer", which leaves
# the explicit emptiness check above as the guard against a missing declaration.
version_gt() {
  [ "$1" = "$2" ] && return 1
  printf '%s\n%s\n' "$2" "$1" | sort -t. -k1,1n -k2,2n -k3,3n | tail -1 | grep -qx "$1"
}

# The jars actually present, one per line.
present=$(ls -1 "$DIR" 2>/dev/null | sed -n 's/\.jar$/&/p')

echo "== required capability jars (version $VERSION)"
for cap in $CAPABILITIES; do
  # Any spelling of the capability counts, including JitPack's `-v1.2.0`: the launcher accepts
  # both, so a directory can hold `-1.2.0.jar` and `-v1.2.0.jar` at once and the loader would
  # register the same plugin twice. Matching only the `-<digit>` spelling hid exactly that.
  matches=$(grep -E "^weaver-girl-$cap-" <<<"$present" || true)
  count=$(printf '%s' "$matches" | grep -c . || true)
  if [ "$count" -eq 0 ]; then
    fail "capability $cap is absent (looked for weaver-girl-$cap-<version>.jar)"
    continue
  fi
  if [ "$count" -gt 1 ]; then
    fail "capability $cap has $count copies: $(printf '%s' "$matches" | tr '\n' ' ') (the loader would register it twice)"
    continue
  fi
  jar="$DIR/$matches"
  # Version, from the jar's own pom.properties: a capability built for another api version next
  # to this agent is a NoSuchMethodError at first weave, not a "missing plugin".
  jar_version=$(unzip -p "$jar" META-INF/maven/io.github.cc11001100/*/pom.properties 2>/dev/null \
    | sed -n 's/^version=//p' | head -1)
  # The staged name is what the launcher publishes as its version; if a jar was renamed (a stale
  # copy relabelled to look current), the name and the manifest disagree and neither can be trusted.
  # Bash, not sed: GNU sed rejects a backreference when no earlier capture group exists, so
  # `s/^a-$cap-(.*).jar/\1/p` aborted the whole script under `set -e`-like failure. The shell
  # pattern `*-.jar` is the same match without the engine's backreference rule.
  named_version=${matches#weaver-girl-$cap-}
  named_version=${named_version%.jar}
  named_version=${named_version#v}
  if [ -z "$jar_version" ]; then
    fail "capability $cap: $matches has no pom.properties version; cannot prove version alignment"
  elif [ "$jar_version" != "$VERSION" ]; then
    fail "capability $cap is version $jar_version, expected $VERSION"
  elif [ "$named_version" != "$jar_version" ]; then
    fail "capability $cap: staged as $named_version but its contents say $jar_version (renamed jar)"
  else
    ok "capability $cap -> $matches ($jar_version)"
  fi
done

echo "== required product jars (version $PRODUCT_VERSION)"
for product in $PRODUCTS; do
  matches=$(printf '%s\n' "$present" | grep -E "^open-iast-$product-[0-9]" || true)
  count=$(printf '%s' "$matches" | grep -c . || true)
  if [ "$count" -eq 0 ]; then
    fail "product plugin $product is absent (looked for open-iast-$product-<version>.jar)"
    continue
  fi
  if [ "$count" -gt 1 ]; then
    fail "product plugin $product has $count copies: $(printf '%s' "$matches" | tr '\n' ' ')"
    continue
  fi
  jar="$DIR/$matches"

  entries=$(jar_entries "$jar")
  if [ -z "$entries" ]; then
    fail "product plugin $product: $matches is not a readable jar"
    continue
  fi

  # 1. Base internals must not ride along. `api` is provided-scope; `core` is the agent's.
  internal=$(printf '%s\n' "$entries" \
    | grep -E '^(com/github/cc11001100/weavergirl/(core|api)/.*\.class|net/bytebuddy/.*\.class)$' || true)
  if [ -n "$internal" ]; then
    fail "product plugin $product bundles base internals: $(printf '%s' "$internal" | head -3 | tr '\n' ' ')"
  else
    ok "product plugin $product carries no weaver-girl-core/api classes and no ByteBuddy"
  fi

  # 2. SPI, three ways. The services file names the class; the properties name the plugin.
  svc="META-INF/services/com.github.cc11001100.weavergirl.api.plugin.WeaverPlugin"
  # here-string, not a pipe: `grep -q` exits at the first match, `printf` then gets SIGPIPE and
  # `pipefail` turns a successful match into a false FAIL every few runs.
  if ! grep -qx "$svc" <<<"$entries"; then
    fail "product plugin $product has no $svc; the loader will skip it"
  else
    impl=$(unzip -p "$jar" "$svc" 2>/dev/null | grep -vE '^\s*#|^\s*$' | head -1)
    [ -n "$impl" ] || fail "product plugin $product: the services file names no class"
  fi
  if ! grep -qx 'META-INF/weaver-girl-plugin.properties' <<<"$entries"; then
    fail "product plugin $product has no META-INF/weaver-girl-plugin.properties"
  else
    name=$(unzip -p "$jar" META-INF/weaver-girl-plugin.properties 2>/dev/null | sed -n 's/^plugin.name=//p')
    [ -n "$name" ] || fail "product plugin $product: plugin.name is empty in the properties"
  fi
  if ! grep -qx 'META-INF/weavergirl-capabilities' <<<"$entries"; then
    fail "product plugin $product has no META-INF/weavergirl-capabilities"
  fi

  # 3. The base this plugin declares it needs must not be newer than the agent it is staged
  #    beside. PluginCompatibilityChecker reads plugin.minimumAgentVersion only to refuse a plugin
  #    that needs a *newer* agent than the one running — so a 0.1.0 jar claiming 1.0.0 next to a
  #    v1.1.0 agent is loaded happily and breaks on the first woven call, minutes later. The
  #    declared floor is therefore a staging-time fact and this is where it is checked.
  min=$(unzip -p "$jar" META-INF/weaver-girl-plugin.properties 2>/dev/null | sed -n 's/^plugin\.minimumAgentVersion=//p' | head -1)
  if [ -z "$min" ]; then
    fail "product plugin $product declares no plugin.minimumAgentVersion; alignment cannot be proven"
  elif version_gt "$min" "$VERSION"; then
    fail "product plugin $product needs agent >= $min, but the staged agent is $VERSION (the base would load it and fail later, inside a woven call)"
  else
    ok "product plugin $product needs agent >= $min"
  fi

  # 4. The staged file name must be the version it was built at, else the next staging picks a
  #    stale jar from target/ and the two versions silently co-exist.
  if ! grep -qx "open-iast-$product-$PRODUCT_VERSION.jar" <<<"$matches"; then
    fail "product plugin $product is staged as $matches, expected open-iast-$product-$PRODUCT_VERSION.jar"
  else
    ok "product plugin $product -> $matches (SPI complete)"
  fi
done

echo "== unknown jars (anything not required is a collision risk)"
for jar in $present; do
  keep=0
  for cap in $CAPABILITIES; do
    case "$jar" in weaver-girl-$cap-*) keep=1 ;; esac
  done
  for product in $PRODUCTS; do
    case "$jar" in open-iast-$product-*) keep=1 ;; esac
  done
  [ "$keep" = 1 ] || fail "unexpected jar in the plugin dir: $jar (a stray core/api/capability copy collides with the agent's own)"
done
[ "$fails" -gt 0 ] || ok "only the required jars are present"

if [ -n "$AGENT_JAR" ]; then
  echo "== agent jar version alignment"
  if [ ! -f "$AGENT_JAR" ]; then
    fail "agent jar $AGENT_JAR does not exist"
  else
    manifest=$(unzip -p "$AGENT_JAR" META-INF/MANIFEST.MF 2>/dev/null)
    agent_version=$(printf '%s' "$manifest" | tr -d '\r' | sed -n 's/^Implementation-Version: //p' | head -1)
    premain=$(printf '%s' "$manifest" | tr -d '\r' | sed -n 's/^Premain-Class: //p' | head -1)
    if [ -z "$premain" ]; then
      fail "agent jar is the product plugin jar, not the base agent: no Premain-Class (the -javaagent launch would abort)"
    elif [ -z "$agent_version" ]; then
      fail "agent jar has a Premain-Class but no Implementation-Version; cannot prove version alignment"
    elif [ "$agent_version" != "$VERSION" ]; then
      fail "agent jar is version '${agent_version:-none}', but the staged plugins are for $VERSION"
    else
      ok "agent $VERSION with Premain-Class $premain"
    fi
  fi
fi

if [ "$fails" -eq 0 ]; then
  echo "PASS: $DIR is a deployable plugin directory ($(printf '%s\n' "$present" | grep -c . ) jars, version $VERSION)"
  exit 0
fi
echo "FAILED: $fails problem(s) in $DIR — do not launch the agent with this directory"
exit 1
