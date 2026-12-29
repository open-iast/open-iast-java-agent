#!/usr/bin/env bash
# Write the Release notes for a tag: the CHANGELOG section, the install steps, the eight-jar
# plugin table, the minimum-JVM table and the 0.1.0 known limitations.
#
#   ./scripts/ci/release-notes.sh v0.1.0 --dist dist [--out release-notes.md]
#
# Why this is a script and not an inline run: block: the notes make two claims a user acts on
# before ever starting a JVM -- "this plugins/ directory needs exactly these eight jars" and
# "this base version is the one that carries them" -- and an inline heredoc cannot be checked.
# Here the table is generated from the jars that will actually be uploaded (their plugin.name
# read out of META-INF/weaver-girl-plugin.properties), so the Release and the assets cannot
# disagree, and gate-selftest runs the same script against the staged directory to prove it.
#
# What it refuses:
#   * a dist/ that holds a base jar (weaver-girl-*): this repository publishes three product jars
#     and must not look like it repackages the base;
#   * a dist/ whose product jars are not exactly the three expected plugin.name values;
#   * a tag that has no `## [<version>]` section in CHANGELOG.md (the notes would then be an
#     install page with no account of what changed).
#
# WEAVER_VERSION (the base tag, e.g. v1.2.0) is required: it names the five capability jars the
# install steps tell the user to take from the base's own Release.
#
# Exit 0 with the notes written; every refusal prints `FAIL <reason>` first.
set -euo pipefail

usage() {
  echo "usage: $0 <tag> --dist <dir> [--out <file>]   (WEAVER_VERSION required, e.g. v1.2.0)" >&2
  exit 2
}

TAG=""
DIST=""
OUT=release-notes.md
while [ $# -gt 0 ]; do
  case "$1" in
    --dist) DIST=${2:-}; shift 2 ;;
    --out) OUT=${2:-}; shift 2 ;;
    -h|--help) usage ;;
    v*|[0-9]*) [ -z "$TAG" ] || usage; TAG=$1; shift ;;
    *) echo "FAIL unknown argument '$1'" >&2; exit 2 ;;
  esac
done
[ -n "$TAG" ] && [ -n "$DIST" ] || usage
[ -n "${WEAVER_VERSION:-}" ] || { echo "FAIL WEAVER_VERSION is unset; the notes cannot name the base" >&2; exit 2; }
REPO=${GITHUB_REPOSITORY:-open-iast/open-iast-java-agent}

BASE_VERSION=${WEAVER_VERSION#v}
TAG_VERSION=${TAG#v}

# --- the product jars, read from the directory that will be uploaded -------------
# Product plugin.name values the install steps promise. The agent plugin is plain `open-iast`;
# collector and triage carry their own names (a plugins/ directory holds all three side by side).
declare -a ROLE_AGENT=() ROLE_COLLECT=() ROLE_TRIAGE=()
product_jars=()
for jar in "$DIST"/*.jar; do
  [ -f "$jar" ] || continue
  base_name=$(basename "$jar")
  case "$base_name" in
    weaver-girl-*)
      echo "FAIL $base_name is a base artifact; this Release publishes only the product's own jars" >&2
      exit 1 ;;
  esac
  name=$(unzip -p "$jar" META-INF/weaver-girl-plugin.properties 2>/dev/null \
          | sed -n 's/^plugin\.name=//p' | head -1)
  case "$name" in
    open-iast) product_jars+=("$base_name|agent") ;;
    open-iast-collector) product_jars+=("$base_name|collector") ;;
    open-iast-triage) product_jars+=("$base_name|triage") ;;
    *)
      echo "FAIL $base_name declares plugin.name='${name:-<none>}', which is not one of the three product plugins" >&2
      exit 1 ;;
  esac
done

for kind in agent collector triage; do
  count=0
  for row in "${product_jars[@]}"; do
    [ "${row##*|}" = "$kind" ] && count=$((count + 1))
  done
  if [ "$count" -ne 1 ]; then
    echo "FAIL dist has $count jars for the $kind plugin, expected exactly 1" >&2
    exit 1
  fi
done
[ "$(ls -1 "$DIST"/default-rules.yml 2>/dev/null | wc -l)" -eq 1 ] \
  || { echo "FAIL $DIST holds no default-rules.yml; the install steps promise one" >&2; exit 1; }

# --- the CHANGELOG section -------------------------------------------------------
# Slice from this tag's heading to the next version heading; `sed '$d'` drops the next heading
# that the range would otherwise include. The slice must be non-empty -- an empty section means
# the notes would describe install steps with nothing to report.
changelog=$(sed -n "/^## \[${TAG_VERSION}\]/,/^## \[[0-9]/p" CHANGELOG.md | sed '$d')
if [ -z "$(printf '%s' "$changelog" | tr -d '[:space:]')" ]; then
  echo "FAIL CHANGELOG.md has no '## [$TAG_VERSION]' section; write one before tagging" >&2
  exit 1
fi

row() { printf '| `%s` | %s |\n' "$1" "$2"; }

{
  printf '%s\n' "$changelog"
  echo
  echo "### 安装"
  echo
  echo "1. **底座**：从 [weaver-girl $WEAVER_VERSION](https://github.com/weaver-girl/weaver-girl/releases/tag/$WEAVER_VERSION) 下载 \`weaver-girl-agent-$BASE_VERSION.jar\` 和 \`weaver-girl-agent-$BASE_VERSION-dist.zip\`（本仓库不重打包底座，dist 包里的五个能力 jar 是第 2 步要用的）。"
  echo "2. **插件目录**：把本 Release 的三件产品 jar 与下表的五个能力 jar 全部放进同一个目录（\`plugins/\`）。八件缺一不可，少一件的后果是「织入没发生」而不是启动报错——因此用 \`scripts/ci/deploy-check.sh\` 预检（见 [docs/ci.md](https://github.com/$REPO/blob/$TAG/docs/ci.md)）。"
  echo "3. **启动**：\`java -javaagent:weaver-girl-agent-$BASE_VERSION.jar=plugins=<dir>,config=<yml>,taint=true -jar your-app.jar\`。\`taint=true\` 不可省（JDK 字符串/进程传播靠它）。"
  echo "4. **规则**：本 Release 附 \`default-rules.yml\`，覆盖 Spring MVC 的 \`xss\`/\`ssrf\` 与 \`HtmlUtils.htmlEscape\` 净化器。把它放进配置目录并让 \`plugins.open-iast.rulesPath\` 指向它；覆盖边界见 [docs/rules.md](https://github.com/$REPO/blob/$TAG/docs/rules.md#default-pack-vs-custom-pack)。"
  echo
  echo "### 一个 plugins/ 目录要的八件插件"
  echo
  echo "| jar | 来自 | plugin.name | 作用 |"
  echo "|---|---|---|---|"
  for row_spec in "${product_jars[@]}"; do
    jar=${row_spec%|*}; kind=${row_spec##*|}
    case "$kind" in
      agent)     row "$jar" "本 Release | \`open-iast\` | 检测核心：源/汇规则包、污点判定、finding 分级" ;;
      collector) row "$jar" "本 Release | \`open-iast-collector\` | 上报：console ingest API（未配 \`findingUrl\` 时落 JSONL）" ;;
      triage)    row "$jar" "本 Release | \`open-iast-triage\` | 研判：LLM/启发式判定与修复建议" ;;
    esac
  done
  row "weaver-girl-plugin-servlet-$BASE_VERSION.jar"      "weaver-girl $WEAVER_VERSION dist | \`servlet\` | Servlet/Filter 源捕获"
  row "weaver-girl-plugin-jdbc-$BASE_VERSION.jar"         "weaver-girl $WEAVER_VERSION dist | \`jdbc\` | JDBC 语句汇"
  row "weaver-girl-runtime-taint-$BASE_VERSION.jar"       "weaver-girl $WEAVER_VERSION dist | \`taint\` | JDK 字符串/进程传播（\`taint=true\` 时生效）"
  row "weaver-girl-runtime-json-events-$BASE_VERSION.jar" "weaver-girl $WEAVER_VERSION dist | \`json-events\` | 事件 JSON 行流（\`jsonEvents=true\` 时生效）"
  row "weaver-girl-runtime-management-api-$BASE_VERSION.jar" "weaver-girl $WEAVER_VERSION dist | \`management-api\` | 管理 REST API（\`apiPort\` 时生效）"
  echo
  echo "产品 jar 的 \`plugin.minimumAgentVersion\` 为 \`$BASE_VERSION\`：底座只拒绝「要求更新的 agent」的插件，声明更低的 floor 会在首次织入时才炸成 \`NoSuchMethodError\`，所以版本必须与上表的底座一致。"
  echo
  echo "### 最低 JVM"
  echo
  echo "| 项 | 要求 |"
  echo "|---|---|"
  echo "| JDK | Java 8+（编译目标 \`<release>8</release>\`） |"
  echo "| 堆 | \`-Xmx512m\` 起（2 万请求长跑实测） |"
  echo "| 必需参数 | \`taint=true\`（JDK 字符串/进程传播；省掉则只捕获方法参数与返回值） |"
  echo "| 原生层偶发 SIGSEGV 时 | \`-Dweavergirl.weave.engine=agent\`（[KNOWN-ISSUES.md](https://github.com/$REPO/blob/$TAG/KNOWN-ISSUES.md) #2） |"
  echo
  echo "### 已知限制（0.1.0）"
  echo
  echo "- **流（flow）只记 servlet 线程**：sink 落在线程池任务上时归到提交它的请求；但一个线程的污点不会被搬回（[KNOWN-ISSUES.md](https://github.com/$REPO/blob/$TAG/KNOWN-ISSUES.md) #3、#10）。"
  echo "- **无 MQ、无跨重启**：写入 Kafka/RocketMQ 或文件/缓存后再读出的值会丢失污点；进程重启后 store 里的污点不续存（[KNOWN-ISSUES.md](https://github.com/$REPO/blob/$TAG/KNOWN-ISSUES.md) #4）。"
  echo "- **规则包须自备或按默认包边界使用**：\`default-rules.yml\` 只覆盖 Spring MVC 的 xss/ssrf；Spring 之外的应用不写规则包时只能判底座自带的 SQL 与命令注入汇（[KNOWN-ISSUES.md](https://github.com/$REPO/blob/$TAG/KNOWN-ISSUES.md) #7）。"
  echo
  echo "全部 15 条出厂已知问题见 [KNOWN-ISSUES.md](https://github.com/$REPO/blob/$TAG/KNOWN-ISSUES.md)。"
  echo
  echo "### 附件"
  echo
  for f in "$DIST"/*; do echo "- \`$(basename "$f")\`"; done
} > "$OUT"

echo "wrote $OUT (${#product_jars[@]} product jars + default-rules.yml, base $WEAVER_VERSION)"
