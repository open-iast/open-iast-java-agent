#!/usr/bin/env bash
# Post a CI result card to a Feishu (Lark) custom-bot webhook.
#
# This repository is public: neither the webhook URL nor the signing secret may live in the
# repo or in a workflow file. They come only from GitHub Actions secrets and reach this
# script as environment variables. Never echo them, never put them on a command line that
# lands in `ps`, never commit a file containing them.
#
# Inputs (environment):
#   FEISHU_WEBHOOK_URL     bot webhook URL; unset => skip (the normal case in a fork PR)
#   FEISHU_WEBHOOK_SECRET  bot signing secret; when set every request is signed
#   FEISHU_ENABLED         "false" disables everything (local runs, forks)
#   FEISHU_DRY_RUN         "1" builds and prints the payload without sending
#
# Job context (set by the workflow from the GitHub context; defaults are for a local run):
#   JOB_STATUS (arg 1)  success | failure | cancelled | skipped
#   JOB_TITLE  (arg 2)  human name of what failed, e.g. "构建与测试"
#   GITHUB_REPOSITORY, GITHUB_WORKFLOW, GITHUB_JOB, GITHUB_REF_NAME, GITHUB_SHA,
#   GITHUB_ACTOR, GITHUB_EVENT_NAME
#   RUN_URL            link to the run
#   DURATION_MS        wall time of the measured part of the job, in milliseconds
#   SUMMARY            extra text (e.g. "测试 132 通过 / 0 失败"), may contain newlines
#   FINDINGS           number of findings the end-to-end job observed, optional
#
# The script always exits 0: it runs in an `if: always()` step, and a failed notification
# must never turn a green build red. It reports its own outcome on stderr instead.
set -uo pipefail

log() { printf '[feishu-notify] %s\n' "$*" >&2; }

if [ "${FEISHU_ENABLED:-true}" != "true" ]; then
  log "disabled (FEISHU_ENABLED=${FEISHU_ENABLED:-})"; exit 0
fi
if [ -z "${FEISHU_WEBHOOK_URL:-}" ]; then
  log "FEISHU_WEBHOOK_URL not set in this context; skipping (expected for fork PRs)"; exit 0
fi
if ! command -v jq >/dev/null 2>&1; then
  log "jq not found; cannot build the payload"; exit 0
fi

STATUS=${1:-${JOB_STATUS:-unknown}}
TITLE=${2:-${JOB_TITLE:-CI}}
REPO=${GITHUB_REPOSITORY:-unknown/unknown}
WORKFLOW=${GITHUB_WORKFLOW:-CI}
JOB=${GITHUB_JOB:-job}
BRANCH=${GITHUB_REF_NAME:-(detached)}
SHA=${GITHUB_SHA:-0000000}
ACTOR=${GITHUB_ACTOR:-local}
EVENT=${GITHUB_EVENT_NAME:-local}
RUN_URL=${RUN_URL:-}
DURATION_MS=${DURATION_MS:-}
SUMMARY=${SUMMARY:-}
FINDINGS=${FINDINGS:-}

case "$STATUS" in
  success)   TEMPLATE="green";  ICON="✅" ;;
  failure)   TEMPLATE="red";    ICON="❌" ;;
  cancelled) TEMPLATE="grey";   ICON="⚠️" ;;
  skipped)   TEMPLATE="yellow"; ICON="⏭️" ;;
  *)         TEMPLATE="grey";   ICON="❓" ;;
esac

SHORT_SHA=${SHA:0:8}
if [ -n "$DURATION_MS" ] && [ "$DURATION_MS" -ge 0 ] 2>/dev/null; then
  DURATION_TEXT=$(awk -v ms="$DURATION_MS" 'BEGIN{ s=int(ms/1000); printf "%dm %02ds", s/60, s%60 }')
else
  DURATION_TEXT=""
fi

# A PR run is worth marking: on a fork PR the notification is skipped anyway, but on an
# internal PR the branch name alone does not say "this is a pre-merge check".
if [ "$EVENT" = "pull_request" ] || [ "$EVENT" = "pull_request_target" ]; then
  CARD_TITLE="$ICON $TITLE · $STATUS (PR)"
else
  CARD_TITLE="$ICON $TITLE · $STATUS"
fi

# Each card element is a lark_md line; every value is injected through --arg, so no shell
# quoting can break the JSON.
ELEMENTS=$(jq -n \
  --arg repo "$REPO" \
  --arg workflow "$WORKFLOW" \
  --arg job "$JOB" \
  --arg branch "$BRANCH" \
  --arg sha "$SHORT_SHA" \
  --arg actor "$ACTOR" \
  --arg duration "$DURATION_TEXT" \
  --arg summary "$SUMMARY" \
  --arg findings "$FINDINGS" \
  --arg url "$RUN_URL" \
  '
  [
    {tag: "div", fields: [
      {is_short: true, text: {tag: "lark_md", content: ("**仓库**\n" + $repo)}},
      {is_short: true, text: {tag: "lark_md", content: ("**工作流 / 作业**\n" + $workflow + " / " + $job)}},
      {is_short: true, text: {tag: "lark_md", content: ("**分支**\n" + $branch)}},
      {is_short: true, text: {tag: "lark_md", content: ("**提交**\n`" + $sha + "` by " + $actor)}}
    ]},
    (if $duration != "" then
       {tag: "div", text: {tag: "lark_md", content: ("**耗时** " + $duration)}}
     else empty end),
    (if $summary != "" then
       {tag: "div", text: {tag: "lark_md", content: $summary}}
     else empty end),
    (if $findings != "" then
       {tag: "div", text: {tag: "lark_md", content: ("**靶场 findings** " + $findings + " 条")}}
     else empty end),
    (if $url != "" then
       {tag: "action", actions: [
         {tag: "button", type: "primary", text: {tag: "plain_text", content: "查看运行详情"}, url: $url}
       ]}
     else empty end)
  ]')

BODY=$(jq -c -n \
  --arg title "$CARD_TITLE" \
  --arg template "$TEMPLATE" \
  --argjson elements "$ELEMENTS" \
  '{msg_type: "interactive",
    card: {config: {wide_screen_mode: true},
           header: {template: $template, title: {tag: "plain_text", content: $title}},
           elements: $elements}}')

# Feishu signing: string_to_sign = "<timestamp>\n<secret>"; key = string_to_sign, data = "";
# sign = base64(HMAC-SHA256). The secret travels via the environment only, never argv.
sign_payload() {
  local body=$1
  if [ -z "${FEISHU_WEBHOOK_SECRET:-}" ]; then
    printf '%s' "$body"; return 0
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    log "secret is set but python3 is unavailable for signing; sending unsigned would be rejected"
    return 1
  fi
  local ts sign
  ts=$(date +%s)
  sign=$(FEISHU_WEBHOOK_SECRET="$FEISHU_WEBHOOK_SECRET" TS="$ts" python3 -I -c '
import base64, hashlib, hmac, os
key = (os.environ["TS"] + "\n" + os.environ["FEISHU_WEBHOOK_SECRET"]).encode("utf-8")
print(base64.b64encode(hmac.new(key, digestmod=hashlib.sha256).digest()).decode("utf-8"))
') || { log "signing failed"; return 1; }
  jq -c -n --arg ts "$ts" --arg sign "$sign" --argjson body "$body" \
    '$body + {timestamp: $ts, sign: $sign}'
}

PAYLOAD=$(sign_payload "$BODY") || exit 0

if [ "${FEISHU_DRY_RUN:-0}" = "1" ]; then
  log "dry run: not sending; url length ${#FEISHU_WEBHOOK_URL}; secret $([ -n "${FEISHU_WEBHOOK_SECRET:-}" ] && echo set || echo unset)"
  printf '%s\n' "$PAYLOAD" | jq .
  exit 0
fi

# The webhook URL carries the bot's token, so it is kept off curl's argument list: a shared
# runner's `ps` would otherwise show it. It goes into a 0600 config file that is removed as
# soon as curl exits; the payload goes in on stdin.
CONFIG=$(mktemp) || { log "mktemp failed"; exit 0; }
chmod 600 "$CONFIG" 2>/dev/null
trap 'rm -f "$CONFIG"' EXIT
printf 'url = "%s"\n' "$(printf '%s' "$FEISHU_WEBHOOK_URL" | sed 's/[\\"]/\\&/g')" >"$CONFIG"
response=$(curl -sS --max-time 15 -X POST \
  -H 'Content-Type: application/json' \
  -K "$CONFIG" \
  --data-binary @- <<<"$PAYLOAD" 2>&1) || {
  log "curl failed: $response"; exit 0
}

code=$(printf '%s' "$response" | jq -r '.code // .StatusCode // "missing"' 2>/dev/null)
if [ "$code" = "0" ]; then
  log "post ok ($STATUS)"
else
  log "post rejected: $(printf '%s' "$response" | jq -c '.' 2>/dev/null || printf '%s' "$response")"
  # 19021 = "sign match fail or timestamp ...": the bot demands a signature, so an unsigned
  # request means the secret is missing from this context, not that the card was malformed.
  if [ "$code" = "19021" ] && [ -z "${FEISHU_WEBHOOK_SECRET:-}" ]; then
    log "hint: the bot has signing enabled; set FEISHU_WEBHOOK_SECRET as well as FEISHU_WEBHOOK_URL"
  fi
fi
exit 0
