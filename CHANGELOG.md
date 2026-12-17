# Changelog

All notable changes to this project. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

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
  open-iast-console ingest API with the agent key (fingerprint de-duplicated server-side).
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
