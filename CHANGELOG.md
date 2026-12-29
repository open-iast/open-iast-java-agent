# Changelog

All notable changes to this project. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

Nothing yet. The next release's entries go here; `0.1.0` below is the first version that
carries the reporting channel and is meant to be installed next to the base's `v1.2.0`.

## [0.1.0] — 2026-12-29

First version published as an installable product rather than an internal demo build: the jar
names, the three product plugins and their `META-INF/weaver-girl-plugin.properties` all read
`0.1.0`, and the deploy check defaults to it. The `plugin.apiVersion` stays at `1.0.0` — it is the
plugin contract (`WeaverPlugin.API_VERSION`), not the jar version — while
`plugin.minimumAgentVersion` now reads `1.2.0` (`docs/release-readiness.md` §6.4 #4).

### Changed

- **All version numbers move `0.0.1` → `0.1.0`.** The root pom and every module pom, the
  `PRODUCT_VERSION` default in `run-demo.sh` / `run-spring-demo.sh` and `scripts/ci/deploy-check.sh`
  agree, so a stale jar from the previous line can never be staged silently beside the current one.
- **Pinned to weaver-girl `v1.2.0`.** The root pom, `run-demo.sh`, `deploy-check.sh` and
  `bench-ablation.sh` resolve the base from the published `v1.2.0` tag instead of needing a
  source-built checkout. `v1.2.0` carries the ten symbols the product uses but the `v1.1.0` tag
  never had (`ThreadStacks`, the propagation-observer seam, `setCallerResolver`/`CallerResolver`,
  `inheritedScopeId`) and fixes the long-shift weaving template that made
  `derivedArithmetic=true` + `arrayStore=true` fail to load with `VerifyError`.
- **The base-api gate classifies against every published release, not one.** Each release now has
  its own ledger under `core/src/test/resources/base-api/`, so a build holding the older jar
  fails as "this symbol is in `v1.2.0`, upgrade" rather than "no published base has it".
  `BaseApiGateTest` additionally asserts the newest ledger really carries
  `TaintBridge#inheritedScopeId` (and the oldest does not).
- **CI pins both base coordinates and gates the api jar before trusting a test result.** The
  `构建与测试` job passes `-Dweaver-girl.groupId`/`-Dweaver-girl.version` explicitly, then
  `dependency:copy`s the pinned tag's api jar and runs `scripts/ci/base-api.sh check` over it.

### Fixed

- **The three product jars now declare `plugin.minimumAgentVersion=1.2.0`, not `1.0.0`.** The
  loader (`PluginCompatibilityChecker`) refuses a plugin only when its declared floor is *newer*
  than the running agent, so a `1.0.0` declaration loaded 0.1.0 happily beside a v1.1.0 agent and
  the mismatch surfaced as a `NoSuchMethodError` at the first woven call (0.1.0's sources use
  `ThreadStacks`, the propagation-observer seam, the caller resolver and
  `TaintBridge#inheritedScopeId`, all first published in `v1.2.0`). `deploy-check.sh` now reads
  each product jar's floor and FAILs when it is newer than `--version`, and `gate-selftest.sh`
  proves both the red and the verbatim report on rewritten copies of the real jars.
- **store: a shared leaf now takes one root reference per value.** The mid-tier leaf index hands
  one cell to every value of the same `(length, source)`, but `bindLeaf` only called `retainRoot`
  when the cell was not already rooted. A tag benchmark measured a 3.6× cliff at 17 characters
  (18 ns inline vs 69 ns); after the fix, 17-1024 characters tag in ~21 ns and the retained heap of
  a loop whose parts are mid-tier values no longer drifts.
- **store: a superseded loop node leaves the pool index.** `unrootOnly` dropped the root flag but
  kept the cell indexed, so a 1000-step loop kept 1000 intermediate REPEATs live; the live counter
  also went negative when the same unit was released through a second path. Now the index entry
  goes with the root flag, and `CellPool.size()` counts the authoritative set (cached per
  millisecond, since the tests read it per iteration).
- **store: a second tag from a different source UNIONS.** `tag` used to build a fresh
  single-source cell on the second tag, silently dropping the first source (one slice instead of
  two). Same-source re-tags are a no-op (and skip the bookkeeping entirely).
- **store: `Expander.expand(null, …)` answers no slices** instead of throwing an NPE (the sink
  path legitimately reaches it with an unmarked value).

### Performance

- **store: a single-source slice list is merged without sorting.** `mergeSameSource` copied the
  expanded list and sorted it by (source, start, end) before folding, then `cap` sorted the result
  again — for the linear chain whose spans the expander already emits in ascending order, that was
  two sorts and one defensive copy of work that needed none. A fast path detects "one source, ascending"
  and folds linearly, allocating only the result. Measured on `normalize`: 16 slices **76 → 36 ns**,
  64 slices **267 → 79 ns**. A mixed-source list still takes the sort (and never merges across
  sources), pinned by `SingleSourceMergeTest`.
- **store: the intern pool answers a repeat shape without building a `Key`.** A quick-hash bucket
  in front of the exact index holds the structural hash of `(op, children, length, sources, tags)`;
  a repeat intern (the common append in a request) hits it with zero allocation. A bucket entry is
  only a HINT: a hit is confirmed against an id-indexed liveness table, so a cell released by
  `release`/`drop`/`checkpoint` can never be handed back (pinned by
  `QuickBucketLivenessTest`). Measured, a warm append step: **108 → ~90 ns**. Two things tried and
  reverted because they measured no better: skipping the `Cell.Builder` (the JIT already
  scalar-replaces it, and the wider argument list cost more than the builder saved) and an
  `index.get(keyOf(cell))` liveness check (it reallocated the `Key` the bucket exists to avoid).

### Added

- **store: an ALTERNATING append loop folds into one whole-cycle `REPEAT`.** `acc + id + name +
  id + name …` (the second most common long-chain shape) used to keep one cell per iteration; it
  now keeps a single node whose child `a` is the prefix and `b` the cycle unit (`seed + part0 +
  … + partK`). The bug was one step in `stepAtOffset`: an offset landing EXACTLY on a cycle
  boundary returned that step's successor, so a loop folded once and never extended. Slices are
  byte-for-byte identical to the unfolded chain (verified per length, 4…1001 steps, in separate
  JVMs). Measured, alternating loop: 1000 steps 6 cells / 15.9 ms against 1003 cells / 22.8 ms;
  **5000 steps 6 cells / 28.6 ms against 5003 cells / 33.4 s** (the unfolded 2n-deep recursion
  also collapses into whole-value slices past the depth cap). `AlternatingLoopTest` pins the
  fold engaging, the one-node property at 1000 steps, identical slices, and the three-part cycle.

### Fixed (follow-up)

- **store: `CellPool.size()` went O(n) and made appends quadratic.** The live counter was replaced
  by a walk over the tracked set (`HashMap.containsValue` per cell), and `maxCells` read it on
  every `internDerived`/`internValue`: a 20,000-step morph chain ran **354 s and was still going**
  (jstack: `HashMap.containsValue → CellPool.size → internDerived → append`). Restored the O(1)
  counter (falling back to `index.size()` if it ever underflows) and made `maxCells` read the O(1)
  `indexed()`. Same test now **0.25 s**, and `StringMorphChainTest` asserts a 5 s ceiling.

### Added

- **The reporting channel, end to end.** The collector is now the agent half of a durable
  channel rather than a best-effort POST loop: every batch carries the agent's self-description
  (host, app, product version, project, service) that the console writes onto the agent row; a
  quiet agent sends `…/agent/ping` every 20 s so it stays ONLINE; batching is capped at the
  console's 500-finding batch limit; the buffer is bounded in findings *and* bytes, the oldest
   dropped and counted, and the count reported so the console's `dropped_total` covers loss on
   both sides of the link; a console outage's refused window is spilled to a spool file at
  shutdown and reloaded into the buffer at the next start. Verified against a live console:
  identity landed on the agent row, three findings ingested, heartbeat kept `lastSeenAt` fresh
  with no traffic, and a finding generated during an outage was spooled and delivered after
  the restart.
- **CI pipeline** (`.github/workflows/ci.yml`): `构建与测试` runs `mvn clean install` and
  summarises the test counts; `靶场端到端` runs `scripts/ci/demo-smoke.sh`, which launches the
  demo under the agent and asserts, per route, the rule that must appear and that the
  sanitised / checked / relative-redirect routes stay silent. A failed assertion prints the
  whole findings file into the job log; both jobs upload their findings, demo log and
  surefire reports as artifacts.
- **Feishu CI notifications** (`scripts/ci/feishu-notify.sh`): a signed interactive card per job
  with branch, commit, actor, duration, test results, findings summary and a run link. The
  webhook URL and signing secret are read only from Actions secrets (`FEISHU_WEBHOOK_URL`,
  `FEISHU_WEBHOOK_SECRET`) — this repository is public and contains neither. A run without
  secrets (a fork PR) skips the notification instead of failing; the script never fails the
  job it reports on.
- **A shipped default rule pack** (`config/default-rules.yml`), closing the release-readiness
  §7.5 A1 gap: out of the box a real Spring MVC application now gets an `xss` sink on Spring's
  body writer (`AbstractMessageConverterMethodProcessor#writeWithMessageConverters`) and `ssrf`
  sinks on the ten String-URL `RestTemplate` methods, plus an `HtmlUtils.htmlEscape`
  sanitiser. Every entry is a plain `sinks:` rule rather than `sensor`/`callSite`, because only
  the interceptor form runs the product's value-level checks (`hasMarkupInTaint`,
  `hasAttackerHost`) and its tag table — the sensor form reports encoded responses and
  whitelisted URLs. `path-traversal`, `redirect` and `template` are left to custom packs,
  with the reasons written in the pack and in `docs/rules.md` § "Default pack vs custom pack".
  `scripts/ci/default-rules-smoke.sh` proves the pack end to end against the Spring fixture
  (12 interceptors, xss and ssrf findings, four silent safe routes, the base's SQL sink intact);
  both demo launchers gained a `RULES_PATH` override so the pack can be run against them.

## [0.0.1] — 2026-12-16

First published version. The frame is complete end to end: a real request enters through the
servlet envelope, taint follows it through the base's JDK engine and the product's propagator
rules, a sink judges the value, and a graded finding lands in JSONL or on the console's ingest
API. What is deliberately *not* in this version is listed under [Known issues](KNOWN-ISSUES.md)
and the README's scope notes.

### Added

- **Product plugin on the Weaver-Girl base** (`agent/`, `core/`). Rules are data: a YAML pack
  declares `SOURCE` / `SINK` / `SANITIZER` / `PROPAGATOR` / `AUTHORIZER` / `IDOR` entries and the
  plugin maps each to a base interceptor definition. No module here owns a
  `ClassFileTransformer`, an `AgentBuilder` or an advice body.
- **Sink catalogue with grading** (`common/SinkCatalog`): SQL, command execution, XSS, SSRF,
  template, LDAP, deserialization, path traversal, open redirect, HQL, XPath, XXE, JNDI, NoSQL,
  SMTP, EL, reflection, file write, ReDoS, IDOR.
- **Per-vulnerability tag table** (`common/VulnTagTable`, the DongTai `TAINT_TAG_CHECKS` model)
  plus a value-level check (`core/SinkChecker`) for the sinks whose exploitability depends on
  the value's content: path traversal, SSRF, redirect, and — new in this version — XSS.
  A value re-encoded into another alphabet (URL/hex/base64/unicode-escape) is exempt at the
  sinks that judge content, and still reported at the sinks that do not.
- **Propagator rules** for application-level flows the JDK engine cannot see: argument → return
  value / another argument / field (`F:name`) / container, with a container/bean auto-flatten.
- **Cross-service taint** (`x-open-iast-taint`): a request entry reads the upstream summary and
  stamps its inputs, an outbound summary is published as a request attribute for the app's
  HTTP client to forward. Verified end to end: service B's argument is a local constant, the
  finding's source label is service A's parameter.
- **IDOR engine** (`idor/`): identity–resource correlation and a cheap "object fetched by a
  request-supplied id with no ownership check" signal, with an authorizer acting as the
  suppressing sanitiser.
- **Two report paths** (`collector/`): a JSONL file for offline use, or batches POSTed to the
  the console ingest API with the agent key (fingerprint de-duplicated server-side).
  Every line carries the entry route, client IP and the application call stack.
- **Triage layer** (`triage/`, optional plugin): heuristic judgement offline, or an LLM
  judgement through the generic `ai/` foundation; writes its verdicts alongside the findings.
- **Graph store** (`store/`): the execution subgraph (Trace / Flow / Provenance) with per-request
  GC, budget breaker and a codec for crossing a process boundary.
- **Runnable demo** (`modules/`, `run-demo.sh`): a deliberately vulnerable servlet app covering
  eight sink kinds, IDOR, a sanitiser, an authorizer and a cross-service hop. The script uses a
  base built from source when one is present and otherwise resolves the same version from Maven,
  so a fresh clone can run it.
- **217 unit tests** (`mvn clean install`, JUnit 5), of which the end-to-end ones weave real
  classes in-process through the base's testkit rather than simulating.
- **Documentation**: architecture and module map, rule-pack reference, deployment and switches,
  the capability audit against DongTai, the taint engine's coverage, the bench baseline,
  [CHANGELOG.md](CHANGELOG.md) and [KNOWN-ISSUES.md](KNOWN-ISSUES.md).

### Changed

- The base's coordinates are configurable (`weaver-girl.groupId` / `weaver-girl.version`); the
  default is JitPack's spelling of the same artifacts, so a clean checkout builds without a
  local base install.
- The demo script pins the product jar version, so a stale jar from a previous version is never
  staged next to the current one.

### Fixed

- Findings are read from the shared `TaintBridge` `SinkObserver`, not from a per-loader event
  publisher copy, so a product sink and a base sink report through the same path.
- Path traversal, SSRF and redirect fired on taint alone in the first cut; the value-level checks
  now require the attacker data to actually be where the vulnerability is (the `../` inside the
  tainted slice, the URL host inside the tainted slice, an absolute target).

### Known issues

See [KNOWN-ISSUES.md](KNOWN-ISSUES.md) for the current list.
