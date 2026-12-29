#!/bin/bash
# Run the deliberately vulnerable demo under the weaver-girl agent with this product's plugins.
#
#   ./run-demo.sh                    # build the product, then launch
#   PORT=18099 ./run-demo.sh         # different port
#   WEAVER_ROOT=... ./run-demo.sh    # use a base built from source
#   MVN_FLAGS="-q -o" ./run-demo.sh  # offline build (base must then be installed in ~/.m2)
#
# The base agent jar and the capability plugins this product relies on are looked up in this order:
#
#   1. a base checkout built from source — set WEAVER_ROOT to the weaver-girl checkout;
#   2. Maven resolution from JitPack, using the coordinates in the root pom.
#
# There is no default for WEAVER_ROOT: a source build is opt-in, so the second path is what
# makes the demo runnable from a fresh clone with nothing else set up.
set -euo pipefail
cd "$(dirname "$0")"

PORT=${PORT:-18080}
MVN_FLAGS=${MVN_FLAGS:--q}
# Empty means "no source checkout": the `-f` test below then falls through to Maven.
WEAVER_ROOT=${WEAVER_ROOT:-}
# Must match the root pom's weaver-girl.groupId / weaver-girl.version (the default is JitPack's
# coordinates; a local install overrides the group id). The version is the release tag JitPack
# publishes. A user may pass either the tag (`v1.2.0`) or the plain number (`1.2.0`): the number is
# normalised into the tag, because JitPack resolves by tag while a local ~/.m2 install has the
# bare version.
WEAVER_GROUP_ID=${WEAVER_GROUP_ID:-com.github.weaver-girl.weaver-girl}
VERSION_INPUT=${WEAVER_VERSION:-v1.2.0}
case "$VERSION_INPUT" in
  v*) WEAVER_TAG="$VERSION_INPUT" ;;
  *)  WEAVER_TAG="v$VERSION_INPUT" ;;
esac
WEAVER_NUMBER=${WEAVER_TAG#v}

BASE_VENDOR="target/weaver-girl"
PLUGIN_DIR="target/iast-plugins"
CAPABILITIES="plugin-servlet plugin-jdbc runtime-taint runtime-json-events runtime-management-api"
# The Maven coordinate for the base depends on where it comes from: JitPack resolves by release
# tag (`v1.2.0`) and names its jars after the tag; a local `./mvnw install` registers the bare
# version (`1.2.0`) and names its jars that way. One flag picks both, since the group id decides
# which repository is being addressed.
case "$WEAVER_GROUP_ID" in
  com.github.weaver-girl.*) WEAVER_COORD="$WEAVER_TAG" ;;
  *)                        WEAVER_COORD="$WEAVER_NUMBER" ;;
esac
WEAVER_ARGS=(-Dweaver-girl.groupId="$WEAVER_GROUP_ID" -Dweaver-girl.version="$WEAVER_COORD")
JITPACK_ARGS=(-Dweaver-girl.groupId="$WEAVER_GROUP_ID" -Dweaver-girl.version="$WEAVER_TAG")

AGENT_JAR="${WEAVER_ROOT:+$WEAVER_ROOT/weaver-girl-agent/target/weaver-girl-agent-$WEAVER_NUMBER.jar}"
if [ -n "$WEAVER_ROOT" ] && [ -f "$AGENT_JAR" ] && [ -d "$WEAVER_ROOT/weaver-girl-agent/target/plugins" ]; then
  echo "Using weaver-girl from $WEAVER_ROOT (built from source)"
  BASE_PLUGINS="$WEAVER_ROOT/weaver-girl-agent/target/plugins"
else
  echo "Resolving weaver-girl $WEAVER_TAG from Maven ($WEAVER_GROUP_ID)..."
  rm -rf "$BASE_VENDOR"
  mkdir -p "$BASE_VENDOR"
  artifacts=(weaver-girl-agent)
  for capability in $CAPABILITIES; do
    artifacts+=("weaver-girl-$capability")
  done
  for artifact in "${artifacts[@]}"; do
    mvn $MVN_FLAGS -N "${JITPACK_ARGS[@]}" dependency:copy \
      -Dartifact="$WEAVER_GROUP_ID:$artifact:$WEAVER_TAG" \
      -DoutputDirectory="$BASE_VENDOR"
  done
  AGENT_JAR="$BASE_VENDOR/weaver-girl-agent-$WEAVER_TAG.jar"
  BASE_PLUGINS="$BASE_VENDOR"
fi

if [ ! -f "$AGENT_JAR" ]; then
  echo "ERROR: weaver-girl agent jar not found at $AGENT_JAR" >&2
  exit 1
fi

echo "Building open-iast..."
mvn $MVN_FLAGS "${WEAVER_ARGS[@]}" -DskipTests package

echo "Staging plugins/ ..."
rm -rf "$PLUGIN_DIR"
mkdir -p "$PLUGIN_DIR"
# Each capability is pinned to the resolved version: a glob over the base's plugins/ would stage
# every published version of the same capability and whichever the loader picked first would win.
# JitPack names the file after the tag (`-v1.2.0.jar`); a source build names it after the version
# (`-1.2.0.jar`), so both spellings are tried.
for capability in $CAPABILITIES; do
  jar="$BASE_PLUGINS/weaver-girl-$capability-$WEAVER_NUMBER.jar"
  if [ ! -f "$jar" ]; then
    jar="$BASE_PLUGINS/weaver-girl-$capability-$WEAVER_TAG.jar"
  fi
  if [ ! -f "$jar" ]; then
    echo "ERROR: no $capability jar at $BASE_PLUGINS (looked for -$WEAVER_NUMBER and -$WEAVER_TAG)" >&2
    exit 1
  fi
  cp "$jar" "$PLUGIN_DIR"/
done
# The product: the core plugin, the collector and the triage layer. The version is pinned so a stale
# jar of a previous version left in the module's target/ is never staged: two copies of the same
# plugin load side by side, with two collectors writing the same file (the loader warns and the
# output is duplicated).
PRODUCT_VERSION=${PRODUCT_VERSION:-0.1.0}
for product in agent collector triage; do
  jar="$product/target/open-iast-$product-$PRODUCT_VERSION.jar"
  if [ ! -f "$jar" ]; then
    echo "ERROR: build did not produce $jar" >&2
    exit 1
  fi
  cp "$jar" "$PLUGIN_DIR"/
done
echo "Resolving the demo's runtime dependencies..."
mvn $MVN_FLAGS "${WEAVER_ARGS[@]}" -pl modules dependency:copy-dependencies \
  -DoutputDirectory=target/dependency -DincludeScope=runtime

# A caller that has already written a config (the console end-to-end run does: two runs, two
# sink modes) points here instead, and the template substitution below is skipped — rewriting
# it would drop the caller's collector block.
CONFIG=${IAST_CONFIG:-modules/target/iast-demo.yml}
mkdir -p "$(dirname "$CONFIG")"
if [ -z "${IAST_CONFIG:-}" ]; then
  # The template names DEMO_ROOT so the file works wherever it is copied; write the resolved one.
  # CONSOLE_URL / CONSOLE_AGENT_KEY, when exported, point the demo at a console for cut-point sync.
  sed -e "s#DEMO_ROOT#$PWD#g" \
      -e "s#consoleUrl: \"\"#consoleUrl: \"${CONSOLE_URL:-}\"#g" \
      -e "s#consoleAgentKey: \"\"#consoleAgentKey: \"${CONSOLE_AGENT_KEY:-}\"#g" \
      modules/src/main/resources/weaver-demo.yml > "$CONFIG"
fi

# A missing or duplicated plugin jar, or a stray base jar on the plugin classpath, fails minutes
# later inside the JVM (a hook that never fires, duplicated findings). Check the staged directory
# while it is still just files. Read-only; DEPLOY_CHECK=0 skips it for a deliberately odd setup.
if [ "${DEPLOY_CHECK:-1}" != "0" ]; then
  ./scripts/ci/deploy-check.sh "$PLUGIN_DIR" --version "$WEAVER_NUMBER" \
    --agent-jar "$AGENT_JAR" --product-version "$PRODUCT_VERSION" \
    || { echo "ERROR: the staged plugins/ directory is not deployable (see FAIL lines above)" >&2; exit 1; }
fi

echo "Running demo with agent on port $PORT"
exec java \
  -javaagent:"$AGENT_JAR"=plugins="$PLUGIN_DIR",config="$CONFIG",taint=true \
  -Ddemo.port="$PORT" ${EXTRA_JAVA_OPTS:-} \
  -cp "modules/target/classes:modules/target/dependency/*" \
  com.example.openiast.demo.DemoApplication
