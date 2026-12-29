#!/bin/bash
# Run the Spring MVC fixture under the weaver-girl agent with this product's plugins.
#
#   ./run-spring-demo.sh                    # build the product, then launch
#   PORT=18091 ./run-spring-demo.sh         # different port
#   MVN_FLAGS="-q -o" ./run-spring-demo.sh  # offline build (base must then be installed in ~/.m2)
#
# The base agent jar and the capability plugins are looked up the same way run-demo.sh does:
# a base checkout built from source (`WEAVER_ROOT`, no default) first, Maven resolution
# (JitPack by default) second. The product jars are the ones run-demo.sh stages, so this
# script cannot drift from it.
#
# What is different from run-demo.sh is only the application: a real Spring MVC dispatch
# (DispatcherServlet, an HttpServlet subclass) instead of the demo's own servlet. A finding
# here proves the product works through a framework entry point, not only through a servlet
# the demo wrote itself.
set -euo pipefail
cd "$(dirname "$0")"

PORT=${PORT:-18081}
MVN_FLAGS=${MVN_FLAGS:--q}
# Empty means "no source checkout": the `-f` test below then falls through to Maven.
WEAVER_ROOT=${WEAVER_ROOT:-}
WEAVER_GROUP_ID=${WEAVER_GROUP_ID:-com.github.weaver-girl.weaver-girl}
VERSION_INPUT=${WEAVER_VERSION:-v1.2.0}
case "$VERSION_INPUT" in
  v*) WEAVER_TAG="$VERSION_INPUT" ;;
  *)  WEAVER_TAG="v$VERSION_INPUT" ;;
esac
WEAVER_NUMBER=${WEAVER_TAG#v}
case "$WEAVER_GROUP_ID" in
  com.github.weaver-girl.*) WEAVER_COORD="$WEAVER_TAG" ;;
  *)                        WEAVER_COORD="$WEAVER_NUMBER" ;;
esac
WEAVER_ARGS=(-Dweaver-girl.groupId="$WEAVER_GROUP_ID" -Dweaver-girl.version="$WEAVER_COORD")

BASE_VENDOR="target/weaver-girl"
PLUGIN_DIR="target/iast-spring-plugins"
CAPABILITIES="plugin-servlet plugin-jdbc runtime-taint runtime-json-events runtime-management-api"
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
    mvn $MVN_FLAGS -N "${WEAVER_ARGS[@]}" dependency:copy \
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

echo "Building the product and the Spring fixture..."
mvn $MVN_FLAGS "${WEAVER_ARGS[@]}" -DskipTests package

echo "Staging plugins/ ..."
rm -rf "$PLUGIN_DIR"
mkdir -p "$PLUGIN_DIR"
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
PRODUCT_VERSION=${PRODUCT_VERSION:-0.1.0}
for product in agent collector triage; do
  jar="$product/target/open-iast-$product-$PRODUCT_VERSION.jar"
  if [ ! -f "$jar" ]; then
    echo "ERROR: build did not produce $jar" >&2
    exit 1
  fi
  cp "$jar" "$PLUGIN_DIR"/
done

echo "Resolving the Spring fixture's runtime dependencies..."
mvn $MVN_FLAGS "${WEAVER_ARGS[@]}" -pl spring-demo dependency:copy-dependencies \
  -DoutputDirectory=target/dependency -DincludeScope=runtime

CONFIG="spring-demo/target/iast-spring.yml"
mkdir -p "$(dirname "$CONFIG")"
sed -e "s#DEMO_ROOT#$PWD#g" spring-demo/src/main/resources/weaver-spring-demo.yml > "$CONFIG"

# RULES_PATH points the fixture at a different rule pack (the default pack's own verification
# runs it against config/default-rules.yml). It rewrites only the rulesPath line of the generated
# config, so the finding-file path and the other plugin settings stay exactly as the fixture ships
# them — and an empty RULES_PATH leaves the config byte-identical to before.
if [ -n "${RULES_PATH:-}" ]; then
  rules_abs="$RULES_PATH"
  case "$rules_abs" in
    /*) ;;
    *) rules_abs="$PWD/$rules_abs" ;;
  esac
  if [ ! -f "$rules_abs" ]; then
    echo "ERROR: RULES_PATH=$RULES_PATH does not name a file (resolved to $rules_abs)" >&2
    exit 1
  fi
  # The rule path is substituted into YAML unquoted, so it must not contain a newline (the only
  # realistic hazard is a Windows path; this script is POSIX-only) and must not contain `#`, which
  # YAML would start a comment with. Refuse both rather than silently rewriting a truncated or
  # commented-out rule path.
  case "$rules_abs" in
    *"#"*)
      echo "ERROR: RULES_PATH=$rules_abs contains '#'; YAML would cut the value there" >&2
      exit 1
      ;;
    *'
'*)
      echo "ERROR: RULES_PATH must not contain a newline" >&2
      exit 1
      ;;
  esac
  awk -v rules="$rules_abs" '
    /rulesPath:/ { sub(/rulesPath:.*/, "rulesPath: " rules); }
    { print }
  ' "$CONFIG" > "$CONFIG.rules"
  mv "$CONFIG.rules" "$CONFIG"
  echo "Rule pack overridden: rulesPath: $rules_abs"
fi

if [ "${DEPLOY_CHECK:-1}" != "0" ]; then
  ./scripts/ci/deploy-check.sh "$PLUGIN_DIR" --version "$WEAVER_NUMBER" \
    --agent-jar "$AGENT_JAR" --product-version "$PRODUCT_VERSION" \
    || { echo "ERROR: the staged plugins/ directory is not deployable (see FAIL lines above)" >&2; exit 1; }
fi

echo "Running the Spring demo with the agent on port $PORT"
exec java \
  -javaagent:"$AGENT_JAR"=plugins="$PLUGIN_DIR",config="$CONFIG",taint=true \
  -Ddemo.port="$PORT" ${EXTRA_JAVA_OPTS:-} \
  -cp "spring-demo/target/classes:spring-demo/target/dependency/*" \
  com.example.openiast.springdemo.SpringDemoApplication
