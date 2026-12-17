# CI and Feishu notifications

`.github/workflows/ci.yml` runs on every push and pull request, and on manual dispatch. It runs
two jobs, and both of their conclusions are pushed to the same Feishu chat.

## The two jobs

| Job | What it does | On failure |
|---|---|---|
| `构建与测试` | `mvn -B clean install` (JUnit 5; `core` weaves real classes in-process through the base's testkit) and folds the surefire pass/fail/skip counts into the notification | Any compile or test failure fails the job; surefire reports are uploaded as an artifact |
| `靶场端到端` | `scripts/ci/demo-smoke.sh` launches the demo through `run-demo.sh` (resolving the base from JitPack `v1.1.0` when there is no local checkout) and asserts per route | A failed assertion fails the job and prints the whole `target/open-iast-findings.jsonl` into the log |

`demo-smoke.sh` asserts two sets of routes:

- **must fire**: `/search` (SQL), `/greet` (XSS), `/exec` (command), `/search-by-name` (propagator
  through a mapper), `/order` (IDOR), `/file` (path traversal), `/ssrf`, `/redirect` (open
  redirect), `/split` (slice scatter), `/svc-a` (cross-service header), `/format` (template + SQL).
- **must stay silent**: `/safe-greet` (encoder sanitiser), `/order-checked` (ownership check), and
  `/redirect` to a relative path (not exploitable).

The unit of assertion is "this request appended a line with that rule id and that entry route",
not "the rule exists somewhere in the file": the warm-up pass already exercises `/search` and
`/greet`, so a whole-file check would pass even if the asserted request produced nothing. Every
request carries a fresh trace id, so the collector's `(trace, sink, source, call site)` dedup can
never swallow an asserted finding. Asynchronous writes (`sendRedirect` answers before its sink
advice writes; `/svc-a` reaches `/svc-b` through a nested request, so its finding is asserted on
the `/svc-b` entry route) are covered by a wait window, not by assuming the line is on disk when
the response returns.

## Feishu notification

`scripts/ci/feishu-notify.sh` sends one interactive card per job: repository, workflow/job,
branch, short commit and actor, duration, test results, findings summary, and a "查看运行详情"
button. The job status picks the card colour (green / red / grey / yellow).

### The credentials live only in Actions secrets

**This repository is public, so the webhook URL and its signing secret are not in the repo.** They
exist only under Settings → Secrets and variables → Actions:

| Secret | Contents |
|---|---|
| `FEISHU_WEBHOOK_URL` | the custom bot's webhook URL |
| `FEISHU_WEBHOOK_SECRET` | the bot's "signature verification" secret |

The workflow passes both through `env:`; the script never prints them and never puts them on a
command line (the payload goes in on stdin and the URL is the only curl argument), so neither
shows up in a shared runner's `ps`. A fork PR gets no secrets, the script sees an empty URL and
skips, and the job stays green.

**Rotating** the bot means editing the two secrets in Settings; nothing in the repository changes.

### The signature

Feishu custom bots sign a request as:

```
string_to_sign = "<timestamp>\n<secret>"
sign           = base64(HMAC-SHA256(key=string_to_sign, data=""))
```

`timestamp` is seconds since the epoch and must be within an hour of Feishu's server clock, so the
script recomputes it at send time instead of reusing the job's start time.

### Trying it locally

```bash
# Print the card JSON and the signature without sending anything:
FEISHU_DRY_RUN=1 \
FEISHU_WEBHOOK_URL=https://example.invalid/hook \
FEISHU_WEBHOOK_SECRET=dummy \
JOB_STATUS=failure JOB_TITLE="构建与测试" \
GITHUB_REPOSITORY=open-iast/open-iast-java-agent RUN_URL=https://example.invalid \
bash scripts/ci/feishu-notify.sh

# Actually send one (real secret; output is only ok/rejected and never echoes the secret):
FEISHU_WEBHOOK_URL=<real url> FEISHU_WEBHOOK_SECRET=<real secret> \
JOB_STATUS=success JOB_TITLE="接入验证" bash scripts/ci/feishu-notify.sh
```

The script always `exit 0`: it runs in an `if: always()` step, and a failed notification must not
turn a green build red. On rejection it writes `post rejected: {...}` to stderr; on `code:19021`
with no secret in the environment it adds a hint that the bot has signing enabled and needs
`FEISHU_WEBHOOK_SECRET` too.

## Other notes

- Both jobs set `concurrency` (same branch cancels an in-flight older run) and `timeout-minutes`.
  The demo job's 40-minute budget covers a cold JVM start, the base's Maven resolution and every
  route; steady-state is a few minutes.
- `demo-smoke.sh` picks a free port with `python3` instead of a fixed one, so CI and a developer
  machine cannot collide on it.
- `workflow_dispatch` exists so a change to the notification or the assertions can be verified
  once without waiting for the next push.
