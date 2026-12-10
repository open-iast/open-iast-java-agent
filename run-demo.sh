#!/bin/bash
# Run the deliberately vulnerable demo under the weaver-girl agent with this product's plugins.
#
#   ./run-demo.sh                 # build the product, then launch
#   PORT=18099 ./run-demo.sh      # different port
#
# The base agent jar and its capability plugins come from ../weaver-girl (already built there); this
# script copies the base's servlet/jdbc/taint capability jars and the product jars into one
# plugins/ directory, so the launch is a single -javaagent line.
set -euo pipefail
cd "$(dirname "$0")"

PORT=${PORT:-18080}
WEAVER_ROOT=${WEAVER_ROOT:-/home/cc11001100/github/weaver-girl/weaver-girl}
# Must match ${weaver-girl.version} in the root pom: a base agent of a different version than the
# api the plugin compiled against fails at load time with a link error, not a helpful message.
WEAVER_VERSION=${WEAVER_VERSION:-1.1.0}
AGENT_JAR="$WEAVER_ROOT/weaver-girl-agent/target/weaver-girl-agent-$WEAVER_VERSION.jar"
BASE_PLUGINS="$WEAVER_ROOT/weaver-girl-agent/target/plugins"
PLUGIN_DIR="target/iast-plugins"

if [ ! -f "$AGENT_JAR" ]; then
  echo "ERROR: weaver-girl agent jar not found at $AGENT_JAR" >&2
  exit 1
fi
if [ ! -d "$BASE_PLUGINS" ]; then
  echo "ERROR: weaver-girl capability plugins not found at $BASE_PLUGINS" >&2
  exit 1
fi

echo "Building open-iast..."
mvn -q -o -DskipTests package

echo "Staging plugins/ ..."
rm -rf "$PLUGIN_DIR"
mkdir -p "$PLUGIN_DIR"
# The base capabilities this product relies on. The base's plugins/ directory holds every
# published version side by side, so each copy is pinned: a glob would stage both the 1.0.0-SNAPSHOT
# and the 1.1.0 jar of the same capability and whichever the loader picked first would win.
for capability in plugin-servlet plugin-jdbc runtime-taint runtime-json-events runtime-management-api; do
  cp "$BASE_PLUGINS/weaver-girl-$capability-$WEAVER_VERSION.jar" "$PLUGIN_DIR"/
done
# The product: the core plugin and the collector.
cp agent/target/open-iast-agent-*.jar "$PLUGIN_DIR"/
cp collector/target/open-iast-collector-*.jar "$PLUGIN_DIR"/
cp triage/target/open-iast-triage-*.jar "$PLUGIN_DIR"/

echo "Resolving the demo's runtime dependencies..."
mvn -q -o -pl modules dependency:copy-dependencies -DoutputDirectory=target/dependency -DincludeScope=runtime

CONFIG="modules/target/iast-demo.yml"
mkdir -p "$(dirname "$CONFIG")"
# The template names DEMO_ROOT so the file works wherever it is copied; write the resolved one.
sed "s#DEMO_ROOT#$PWD#g" modules/src/main/resources/weaver-demo.yml > "$CONFIG"

echo "Running demo with agent on port $PORT"
exec java \
  -javaagent:"$AGENT_JAR"=plugins="$PLUGIN_DIR",config="$CONFIG",taint=true \
  -Ddemo.port="$PORT" ${EXTRA_JAVA_OPTS:-} \
  -cp "modules/target/classes:modules/target/dependency/*" \
  com.example.openiast.demo.DemoApplication
