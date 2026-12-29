# open-iast-java-agent

**English** | [简体中文](README.zh-CN.md)

An **IAST (Interactive Application Security Testing)** Java agent built on the
[Weaver-Girl](https://github.com/weaver-girl/weaver-girl) hook base. It follows every real
request and decides whether attacker data reaches a sink — SQL, command, template, file,
redirect, SSRF, deserialization and more — along the path it actually travels. Findings are
operable: rule id, severity, the tainted **slice**, the application call site, the request
route, the stack and a triage verdict.

> **This repository implements no interception.** Bytecode weaving, plugin lifecycle,
> class-loader isolation, the event bus and the taint engine all belong to Weaver-Girl. This
> product owns the other half of an IAST: the rules, the sources and sinks, finding grading and
> reporting. The split is Weaver-Girl's own
> ([positioning](https://github.com/weaver-girl/weaver-girl/blob/main/docs/positioning.md)), and
> it is why the product plugin compiles against `weaver-girl-api` and never against
> `weaver-girl-core`.

## Contents

- [Why Weaver-Girl](#why-weaver-girl)
- [What you get](#what-you-get)
- [Quick start](#quick-start)
- [Install a release](#install-a-release)
- [Deploy into a real application](#deploy-into-a-real-application)
- [Reading a finding](#reading-a-finding)
- [Documentation](#documentation)
- [Modules](#modules)
- [Verification and benchmarks](#verification-and-benchmarks)
- [Requirements](#requirements)
- [License](#license)

## Why Weaver-Girl

Weaver-Girl's positioning table halves an IAST:

| Half of an IAST | Owned by |
| --- | --- |
| Source/sink rules, findings, reporting policy | **this repository (the product half)** |
| Taint data flow, method/field/catch interception, event export | Weaver-Girl (the base) |

Every module here therefore compiles against `weaver-girl-api` (`provided` scope) only. The
distribution ships no `weaver-girl-agent.jar`; at run time the product's plugin jars are dropped
into the base's `plugins/` directory. When a new cut point is needed, the question is first
"can the base's registry/plugin mechanism express it?"; only if it cannot does the product use
the base's supported escape hatch, `PluginContext.registerTransformer`. Today no class in this
reactor holds a `ClassFileTransformer`: sink checks run before the body / at the call site
through the base's registry, `registerSinkSensor` / `registerCallSiteSensor`
(see [docs/architecture.md](docs/architecture.md)).

## What you get

### Taint propagation (the base's engine, reused)

The base's `taint=true` handles JDK-internal String, container, thread and process propagation.
On the 3516 measured cases of the taint-propagation bench (of 3527, 11 skipped: a platform boundary and
an intrinsic that cannot be woven safely) there are **zero real propagation gaps** and 7 known
false positives, all recorded trade-offs (re-verified 2026-12-15). The product only fills what the
base cannot see: application-level **propagator** rules (mappers, DTO copies, `Map.put`,
serialization boundaries, …).

### Detection capabilities

| Category | Details |
| --- | --- |
| **Injection sinks** | SQL, command execution, template, LDAP, XPath, HQL, NoSQL, EL, JNDI, reflection, SMTP |
| **Web sinks** | XSS, SSRF, open redirect, path traversal, file write, XXE, deserialization, ReDoS |
| **Sources** | HTTP parameter / header / cookie / URI / body (servlet and Spring MVC) |
| **Cross-service** | an `x-open-iast-taint` header carries the taint summary across an HTTP hop |
| **IDOR / access control** | identity-resource correlation + cross-request comparison, with a cheap "missing check" signal |
| **RASP** | a `block: true` rule reports a hit, then refuses the call (`Taint.setBlockThrows`) |
| **Sanitisers and tags** | an encoding sanitiser writes both the product tag and the base's `Taint.exemptFromSink`, so a correctly encoded value is not re-reported |
| **Triage** | heuristic (offline) or LLM judgement of exploitability / false-positive / remediation |

Rules are **data**: sources, sinks, sanitisers, propagators and IDOR authorizers are written in
YAML, loaded by `RulePackLoader` and mapped onto the base's interceptors. Only what a rule cannot
express (a sink with "before the call" semantics) is written as code, behind `sensor: true`.
Rule syntax is in [docs/rules.md](docs/rules.md).

### Reporting and the console

- **Offline JSONL**: one line per finding, `target/open-iast-findings.jsonl`.
- **Console**: batched POSTs to the console's agent ingest API, deduped by fingerprint.
  Each finding carries `entryRoute` (e.g. `GET /orders/42`), `clientIp` and the application
  stack, so it can be filed against a specific API.
- **The reporting channel**: the collector's request path only appends; a daemon thread posts
  batches under the console's batch limit from a buffer bounded in findings and bytes. Every
  POST carries the agent's self-description (host, app, versions, project), the console writes
  it onto the agent row, and a heartbeat keeps a traffic-free agent ONLINE. A 2xx is the
  console's promise — anything else is re-queued — and whatever a console outage refuses is
  spilled to disk at shutdown and delivered after the restart, with the drop count reported to
  the console's `dropped_total` when the buffer had to shed.
- **API mapping collection**: a passive reader of Spring MVC's `@RequestMapping` /
  `@GetMapping` annotations (ASM shaded under a private package) that feeds the console's
  "project → application → service → API" model.

## Quick start

```bash
mvn clean package          # build the product plugin and the demo
./run-demo.sh              # launch the demo under the Weaver-Girl agent (127.0.0.1:18080)
```

Then, in another terminal:

```bash
curl "http://127.0.0.1:18080/search?q=1'%20OR%20'1'='1"          # SQL injection
curl "http://127.0.0.1:18080/greet?name=%3Cscript%3Ealert(1)%3C/script%3E"  # XSS
curl "http://127.0.0.1:18080/exec?cmd=id"                            # command injection
curl "http://127.0.0.1:18080/file?name=../../../etc/passwd"          # path traversal
curl "http://127.0.0.1:18080/redirect?to=http://evil.example"        # open redirect
curl "http://127.0.0.1:18080/ssrf?url=http://169.254.169.254/"       # SSRF
curl "http://127.0.0.1:18080/order?id=42"                            # IDOR
cat target/open-iast-findings.jsonl
```

Each request produces a graded finding. Full deployment instructions:
[docs/getting-started.md](docs/getting-started.md).

## Install a release

Every `v0.x` tag becomes a GitHub Release with three product jars, the default rule pack, and
notes written from the CHANGELOG. The base is never re-packaged here — it comes from the
base's own Release, and the two versions must line up:

| What | Where it comes from | Version |
| --- | --- | --- |
| `weaver-girl-agent-*.jar` | [base Release](https://github.com/weaver-girl/weaver-girl/releases) | pinned in this repo's `.github/workflows/release.yml` `env` (`WEAVER_VERSION`, today `v1.2.0`) |
| `weaver-girl-plugin-servlet`, `-plugin-jdbc`, `-runtime-taint`, `-runtime-json-events`, `-runtime-management-api` | the base Release's `dist.zip`, `plugins/` directory | same base tag |
| `open-iast-agent`, `open-iast-collector`, `open-iast-triage` | this repo's newest Release | the tag itself (`0.1.0` today) |

The product jars state the base they need two ways. Their manifest does not carry it; the
`plugin.minimumAgentVersion` line in each jar's `META-INF/weaver-girl-plugin.properties` does
(`1.2.0` for 0.1.0), and `scripts/ci/deploy-check.sh` reads it: a jar whose declared base is
newer than the staged agent FAILs staging with both versions named, because the loader would
otherwise accept it and the pair would surface as a `NoSuchMethodError` at the first weave
(CLAUDE.md's classloader rules).

1. Download the base's `dist.zip` and unzip it. It holds the agent jar and a `plugins/`
   directory with the capability jars above.
2. Download this release's three `open-iast-*.jar` and `default-rules.yml`; put the three
   jars into that same `plugins/` directory.
3. Point the agent at the directory, the rule pack, and turn on JDK propagation:

   ```bash
   java -javaagent:weaver-girl-agent-1.2.0.jar=plugins=/path/to/plugins,config=/path/to/iast.yml,taint=true \
        -jar your-app.jar
   ```

   `taint=true` is not optional: without it the base does not weave String/process
   propagation, and the product's findings become best-effort.

Before launching, run the same check the release pipeline runs:

```bash
./scripts/ci/deploy-check.sh /path/to/plugins \
    --version 1.2.0 --agent-jar weaver-girl-agent-1.2.0.jar --product-version 0.1.0
```

It asserts the directory holds exactly the required jars (one version each), no product jar
carries a base internal or ByteBuddy copy, every product jar's SPI is complete, each product
jar's declared `plugin.minimumAgentVersion` is not newer than the staged agent, and the agent,
capabilities and product versions line up. The staging code itself is `run-spring-demo.sh`;
the release workflow drives it and then runs the check on the directory it produced, so the
path a user recreates by hand is the path the pipeline proved.

## Deploy into a real application

1. Put the Weaver-Girl agent and the capability jars you need into one `plugins/` directory.
2. Put the product's plugin jars there too:

   ```
   plugins/
     weaver-girl-plugin-servlet.jar        # opens the request taint scope, captures parameters
     weaver-girl-plugin-jdbc.jar           # SQL sink
     weaver-girl-runtime-taint.jar         # JDK string/container/process propagation
     open-iast-agent.jar                   # this product: rules + grading
     open-iast-collector.jar               # this product: JSONL / console reporting
     open-iast-triage.jar                  # optional: the triage layer
   ```

3. Launch the application:

   ```bash
   java -javaagent:weaver-girl-agent.jar=plugins=/path/to/plugins,taint=true \
        -Dweavergirl.plugin.open-iast.rulesPath=/path/to/rules.yml \
        -jar your-app.jar
   ```

`taint=true` is required: without it, JDK String/process taint propagation is not woven. With no
rule pack, the product still grades the base's built-in SQL, command and other sinks. The
repository ships one pack for real Spring MVC applications — [`config/default-rules.yml`](config/default-rules.yml)
adds an `xss` sink on Spring's body writer, `ssrf` sinks on `RestTemplate`, and an
`HtmlUtils.htmlEscape` sanitiser; point `rulesPath` at it or at your own pack. Its coverage and
boundaries are in [docs/rules.md](docs/rules.md#default-pack-vs-custom-pack).

## Reading a finding

```json
{
  "ruleId": "sql-injection",
  "severity": "CRITICAL",
  "sink": "sql",
  "source": "http.parameter:q",
  "argument": "SELECT id, name FROM users WHERE name = '1' OR '1'='1'",
  "start": 41,
  "end": 53,
  "className": "com.example.openiast.demo.Database",
  "methodName": "findUser",
  "line": 37,
  "entryRoute": "GET /search",
  "clientIp": "127.0.0.1",
  "stackTrace": "com.example.openiast.demo.Database.findUser(37)\ncom.example.openiast.demo.VulnerableServlet.service(40)",
  "traceId": "c1de871f7a0bf529aa1e2e30347fe960",
  "timestamp": 1796914604611
}
```

- `source` names where attacker data entered (`http.parameter:q`, `http.header:x`,
  `http.cookie:sid`, `http.uri`, or a product source label).
- `argument` is the value that reached the sink; `start`/`end` mark the tainted **slice** inside
  it — only the slice is reported, not the whole value.
- `className`/`methodName`/`line` are the **application** frame that reached the sink. Frames
  belonging to the JDK, the container and the base's own plugins are filtered, so for SQL the
  location is the method that built the statement, not the JDBC plugin's internal advice.
- `entryRoute`/`clientIp`/`stackTrace` tie the finding directly to one request and one API.

## Documentation

| Topic | File |
| --- | --- |
| Why the base is Weaver-Girl and how the split works | [docs/weaver-girl-integration.md](docs/weaver-girl-integration.md) |
| Module graph, finding path, the sensor registry and request routes | [docs/architecture.md](docs/architecture.md) |
| Plugin-open taint store, console-edited cut-points, agent pull + hot reload | [docs/plugin-hooks.md](docs/plugin-hooks.md) |
| Deploy, run, switches, how to read a finding | [docs/getting-started.md](docs/getting-started.md) |
| Rule pack format (sources, sinks, sanitisers, propagators, tags, grading) | [docs/rules.md](docs/rules.md) |
| The shipped default pack for Spring MVC (coverage, boundaries, how to verify) | [`config/default-rules.yml`](config/default-rules.yml), [docs/rules.md § Default pack vs custom pack](docs/rules.md#default-pack-vs-custom-pack) |
| Per-cut capability audit (every hook on Weaver-Girl) + DongTai gap analysis | [docs/capability-audit.md](docs/capability-audit.md) |
| Taint propagation engine: layers, coverage, remaining gaps | [docs/taint-engine.md](docs/taint-engine.md) |
| Deep dive: the two hard taint problems — amplification & deformation/breaks | [docs/taint-problems/](docs/taint-problems/README.md) |
| IDOR detection: identity-resource binding, value tracking, bench repo | [docs/idor.md](docs/idor.md) |
| Triage: the decision layer over plain taint (heuristic + LLM) | [docs/triage.md](docs/triage.md) |
| `ai`: the generic AI foundation (LLM client + JEV-style decision engine) | [docs/ai.md](docs/ai.md) |
| The base requirements this product raised (and their re-verification) | [docs/weaver-girl-requirements.md](docs/weaver-girl-requirements.md) |
| CI jobs, demo assertions and the Feishu card (secrets stay in Actions) | [docs/ci.md](docs/ci.md) |
| Agent → Console reporting chain: wire contract, measured readings, three calls | [docs/guides/2026-12-29-agent-to-console-chain.md](docs/guides/2026-12-29-agent-to-console-chain.md) |
| Full documentation index | [docs/README.md](docs/README.md) |
| Release history | [CHANGELOG.md](CHANGELOG.md) |
| What is known broken in this version, and why | [KNOWN-ISSUES.md](KNOWN-ISSUES.md) |
| The companion web console (ingest API + UI findings) | a separate repository, not yet public |

## Modules

| Module | What it is |
| --- | --- |
| `common` | Rule model, `Finding`, YAML rule loader, taint-tag/position models — plain Java |
| `iast-api` | `OpenIAST` facade other plugins call to tag/check |
| `ai` | Generic AI foundation: OpenAI-compatible `LlmClient` + JEV-style decision engine. No IAST knowledge |
| `idor` | The IDOR engine: identity-resource correlation (orthogonal to taint) |
| `store` | A reference-graph storage heap for taint: checkpoints, refcount, budget, sub-tree/merge/query |
| `taint-persistence` | Opt-in tier that encodes old shapes to a bounded disk area and reads them back (keeps a large request off the heap) |
| `core` | The `open-iast` WeaverPlugin: rules → interceptors, finding grading |
| `agent` | The packaged plugin jar (SPI + shaded SnakeYAML) |
| `collector` | Second plugin: JSONL exporter + console reporting + route collection (self-contained) |
| `triage` | Decision layer over `ai`: heuristic / LLM judgement |
| `modules` | The deliberately vulnerable demo application |
| `spring-demo` | A second demo target: Spring Boot servlet/controller routes under the same agent |

## Verification and benchmarks

The repository's own rule is that delivery must **actually run**, not merely compile:

- `mvn clean install` green (Java 8 bytecode, JUnit 5); `core`'s end-to-end tests weave real
  classes in-process through the base's `weaver-girl-testkit`, not a simulation. Use `mvn -o` only
  when the base is installed locally (see Requirements).
- `./run-demo.sh` plus the requests in `demo-smoke.sh` reproduces all 8 asserted sink kinds
  (`sql`, `xss`, `command-execution`, `path-traversal`, `ssrf`, `redirect`, `idor`, `template`)
  plus their rule ids and the cross-service flow, all written to `target/open-iast-findings.jsonl`;
  `/order-checked`, `/safe-greet` and a relative `/redirect` stay silent by design.

Both steps run automatically on every push and pull request:

- `.github/workflows/ci.yml` — the `构建与测试` job runs `mvn clean install` and folds the test
  counts into the notification; the `靶场端到端` job runs `scripts/ci/demo-smoke.sh`, which
  asserts the rule each remote route must raise and that the sanitised routes stay silent, and
  prints the whole findings file when an assertion fails. Both job conclusions are pushed to a
  Feishu chat with branch, commit, duration, test results, findings summary and a run link.
- The Feishu webhook and its signing secret live only in the repository's Actions secrets
  (`FEISHU_WEBHOOK_URL`, `FEISHU_WEBHOOK_SECRET`); neither the repo nor the workflow files
  contain them. Fork PRs get no secrets, so their notification is skipped. To try the script
  locally, `FEISHU_DRY_RUN=1` prints the card without sending it.

The engine itself is verified continuously by two separate benches (same organisation,
separate repositories, not in this repo):

- the taint-propagation bench — 3527 cases where coverage itself is the test; re-verified 2026-12-15
  at 3516 run / 11 skipped (a native boundary and a JIT flake, both documented), **zero real
  propagation gaps**, 7 known false positives (recorded trade-offs).
- the IDOR bench — the IDOR value-tracking and cross-request bench.

## Requirements

- JDK 8+ (the shipped bytecode targets Java 8; the base and this product run on the same JVMs).
- Maven 3.6+.
- The Weaver-Girl artifacts, resolved from JitPack under
  `com.github.weaver-girl.weaver-girl:*:v1.2.0` (the default in the root pom). A machine that
  installed the base from source overrides the coordinates with
  `-Dweaver-girl.groupId=io.github.cc11001100 -Dweaver-girl.version=1.2.0` and may then build
  offline with `mvn -o`.
- The Weaver-Girl agent and its capability jars at run time — this repository does not ship
  them; `run-demo.sh` uses a base built from source (`WEAVER_ROOT`) when one is present, and
  otherwise resolves the same version from Maven.

## Contributing, security and community

- [CONTRIBUTING.md](CONTRIBUTING.md) — build, test, branch policy and what a change must include.
- [SECURITY.md](SECURITY.md) — how to report a vulnerability privately; the CI secrets model.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Contributor Covenant 2.1.
- [docs/open-source-audit.md](docs/open-source-audit.md) — the pre-public audit of this repository.

## License

[MIT](LICENSE)
