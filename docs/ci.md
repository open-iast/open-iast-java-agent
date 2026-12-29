# CI and Feishu notifications

`.github/workflows/ci.yml` runs on every push and pull request, and on manual dispatch. It runs
two jobs, and both of their conclusions are pushed to the same Feishu chat.

## The two CI jobs

| Job | What it does | On failure |
|---|---|---|
| `构建与测试` | `mvn -B clean install` against the base release the workflow pins, then the api gate (below), then folds the surefire pass/fail/skip counts into the notification | Any compile or test failure fails the job; surefire reports are uploaded as an artifact |
| `靶场端到端` | `scripts/ci/demo-smoke.sh` launches the demo through `run-demo.sh` with the same pinned base and asserts per route | A failed assertion fails the job and prints the whole `target/open-iast-findings.jsonl` into the log |

### The base release is pinned in one place

The workflow's top-level `env:` names the release:

```yaml
env:
  WEAVER_GROUP_ID: com.github.weaver-girl.weaver-girl
  WEAVER_VERSION: v1.2.0
```

and three steps read it rather than carrying their own copy — `mvn clean install`
(`-Dweaver-girl.groupId`/`-Dweaver-girl.version`), the api gate (`dependency:copy` of
`weaver-girl-api:$WEAVER_VERSION`), and the demo job, which exports the pair to `run-demo.sh`
(`WEAVER_GROUP_ID`/`WEAVER_VERSION`, the same names). Changing a release is one edit; a hardcoded
tag in a step is exactly the drift this pin exists to prevent (the build and demo jobs once pinned
different things, and the demo's outcome depended on whatever `~/.m2` held).

### The api gate (`scripts/ci/base-api.sh check`)

The base api jar is the one dependency this product does not compile from source, so "it built
against a base from some other checkout" is a real, repeated failure: symbols this product uses
were only in a source build, the suite went green on a polluted machine, and a clean clone could
not compile. The gate resolves the pinned tag's api jar, then asserts every class and member the
sources name is present in it, exiting non-zero with the missing symbols and the reason
(`every missing symbol is in a published base; the jar in use is an older one` when a newer release
has them, `this product needs a weaver-girl built from source` when none does). It runs before the
test summary is trusted.

`scripts/ci/gate-selftest.sh` checks both halves of that without GitHub: that the pin exists and
the steps read it, and that a jar missing a symbol really reds the run — it lifts the gate step's
body out of the workflow verbatim, exports the workflow's own coordinates, substitutes the previous
release (whose jar lacks `TaintBridge#inheritedScopeId`), and runs it under `bash -eo pipefail`
(the shell a `run:` step gets) to watch the non-zero status propagate. It also tests the staging
check on the other side: a real product jar with only its `plugin.minimumAgentVersion` line
rewritten to `9.0.0` must FAIL `deploy-check.sh` and name both versions, because the loader
refuses only a floor that is *newer* than the running agent — the too-low floor (what 0.1.0 shipped
before) is accepted and would break inside a woven call, so staging is the only place it shows.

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

## The release pipeline (`release.yml`)

`ci.yml` proves the tree is green on every push. `release.yml` proves a **tag** is publishable
and then publishes it. The two share one property — the base release is pinned in exactly one
place — and `scripts/ci/gate-selftest.sh` checks that property in both files, so the pin
cannot drift in one and stay correct in the other.

| Trigger | What runs | Releases created |
| --- | --- | --- |
| push of a `v*` tag | build job, then publish | yes, unconditionally |
| `workflow_dispatch`, tag empty | build job only | no (dry run; artifacts stay on the run) |
| `workflow_dispatch`, tag given | build job, then publish | yes |

`INPUT_TAG` is a top-level environment variable fed from `inputs.tag`, not an `inputs`
expression in the steps: an undefined workflow input breaks run evaluation for both triggers,
while an unset variable is just empty. Every step reads `"{$INPUT_TAG:-$GITHUB_REF_NAME}"`,
so the tag-push run takes the tag it was triggered by and the dispatch run takes what was typed.

### What each step proves

| Step | Property | Why it is here and not on a developer machine |
| --- | --- | --- |
| 版本与 tag 一致 | the tag's `v<version>` equals the poms' `<version>` | a Release whose asset names disagree with the jars is a defect the user finds after downloading |
| mvn clean install | the tree builds and its suite passes against the pinned base | tests are not optional in a release build (CLAUDE.md §4: shade only regenerates on a clean build) |
| 底座 api 契约守门 | 72 base symbols exist in the *published* api jar | the base is the one dependency this product does not control |
| 暂存 plugins 目录并部署自检 | the exact directory the notes tell a user to build passes `deploy-check.sh`, including each product jar's declared `plugin.minimumAgentVersion` ≤ the staged base | the path a user recreates by hand is the path the pipeline proved; a floor that is too low loads quietly and breaks inside a woven call |
| 分辨率守门 | no artifact failed to resolve | an unpublished dependency fails here, not in a user's JVM |
| 记录底座来源 | no source-installed base is in the runner's repository; the agent is the pinned version with a `Premain-Class` | the runner starts empty, so the pin — not a machine's state — decided which base was proved |
| servlet 靶场端到端 | the artifacts detect the sink classes through real HTTP | a green build is not a working agent |
| 发布说明预览 | the notes are written from the jars this run built (eight rows read out of the jars), and uploaded as `release-notes-preview` | a dispatch is a dry run that publishes nothing, so the notes have to be provable before a tag exists |

The staging step drives `run-spring-demo.sh`, the launcher a user runs, for its staging half:
it resolves the base, copies the five capability jars and three product jars into
`target/iast-spring-plugins`, and runs `deploy-check.sh` on that directory. The script's last
line is `exec java`, so the step starts it in the background and stops it as soon as the
script's own `PASS:`/`FAILED:` line appears — before a JVM starts. The step then re-runs
`deploy-check.sh` so the run log carries the jar count and the versions on their own line.

`MVN_FLAGS` is `-q`, not `-q -o`: the runner's Maven repository starts empty, so an offline
run could not resolve anything. What makes "built against the published base" true is instead
that every build command passes the pinned coordinates explicitly and the runner has nothing
else to fall back on — no `io.github.cc11001100` base, which the `记录底座来源` step asserts.

### What the Release carries, and what it deliberately does not

`dist/` holds exactly:

- `open-iast-agent-<version>.jar`, `open-iast-collector-<version>.jar`, `open-iast-triage-<version>.jar`
- `default-rules.yml` (the shipped pack for Spring MVC; see `docs/rules.md`)

`release-notes.md` is the notes attached to the Release; `target/release-stage.log` and the
surefire reports are uploaded as run artifacts only, because they describe how the release was
proved, not the release itself.

It does **not** carry `weaver-girl-agent.jar` or any capability jar. The base releases those
itself; copying them here would read as this repository repackaging the base, which is the rule
`CLAUDE.md` opens with. The notes say where to get them and which version.

The publish job is the only job with `contents: write`, refuses to replace an existing Release
(`gh release view` first), and writes the notes through `scripts/ci/release-notes.sh`. The script
is what keeps four claims in the Release true:

| Claim in the notes | How the script makes it true |
| --- | --- |
| the CHANGELOG section for this tag | sliced from `CHANGELOG.md`; a tag with no `## [<version>]` section is a `FAIL` before `gh release create` |
| the eight jars a `plugins/` directory needs | the three product rows are generated from the jars in `dist/`, each `plugin.name` read out of the jar; a base jar in `dist/` or a missing product plugin is a `FAIL` |
| the minimum-JVM table | fixed rows (Java 8+, `-Xmx512m`, `taint=true`, `-Dweavergirl.weave.engine=agent` when the native layer SIGSEGVs) |
| the three 0.1.0 limitations | servlet-thread flows, no MQ/cross-restart taint, rule pack must be authored; each links its KNOWN-ISSUES entry |

`gate-selftest.sh` §5 runs the same script against the staged directory, asserts the eight rows
(three product + five capability), the JVM table and the three limitations by text, and drives
the three refusals red (base jar in `dist/`, unknown tag, unset `WEAVER_VERSION`). That makes the
publish step's behaviour testable without GitHub, which an inline heredoc never was.

The build job also runs the script (`发布说明预览`) against the jars that run just built and
uploads the result as the `release-notes-preview` artifact, so a `workflow_dispatch` dry run
proves the exact text — eight rows, JVM table, limitations — without publishing anything. The
step echoes `$GITHUB_SHA`, because a dispatch is only a statement about the tree it ran on.

### Trying it locally

```bash
./scripts/ci/gate-selftest.sh            # both workflows: one pin each, release shape, the red cases
./scripts/ci/deploy-check.sh target/iast-spring-plugins --version 1.2.0 \
    --agent-jar target/weaver-girl/weaver-girl-agent-v1.2.0.jar --product-version 0.1.0
# Preview the Release notes exactly as the publish job writes them (needs the staged jars):
WEAVER_VERSION=v1.2.0 ./scripts/ci/release-notes.sh v0.1.0 --dist target/notes-fixture \
    --out /tmp/release-notes.md
```

To exercise the real workflow without publishing, run the **Release** workflow with
`workflow_dispatch` and an empty `tag`. To publish, push the tag; the workflow refuses if the
poms and the tag disagree, so the tag is created only after the version is bumped.
