# Contributing to open-iast-java-agent

This repository is an IAST **product** built on the Weaver-Girl hook base. The most important
rule of the project is the split described in [docs/weaver-girl-integration.md](docs/weaver-girl-integration.md):

- **Weaver-Girl owns the engine.** Bytecode weaving (ByteBuddy), plugin lifecycle, class-loader
  isolation, the event bus and the taint engine live in the base. This repository depends on
  `weaver-girl-api` (`provided` scope) and **never** implements its own `ClassFileTransformer`,
  `AgentBuilder` or shaded ByteBuddy.
- **This repository owns the product layer.** Rule/source/sink configuration, finding rule ids
  and severities, source/sink coverage, triage and reporting policy.

If a change you have in mind is something every base user would need (interception points,
export pipelines, isolation), open the discussion on the base. If it is something only this
product needs (a rule, a grading policy), it belongs here.

## Development setup

Requirements: **JDK 8+** (bytecode targets Java 8) and **Maven 3.6+**.

```bash
git clone https://github.com/open-iast/open-iast-java-agent.git
cd open-iast-java-agent
mvn clean install
```

The build resolves the Weaver-Girl artifacts from the coordinates pinned in the root `pom.xml`
(JitPack by default, release tag `v1.2.0`). To build against a base checkout instead:

```bash
mvn install \
  -Dweaver-girl.groupId=<your local group id> \
  -Dweaver-girl.version=<version installed locally>
```

Offline builds need the base already installed in `~/.m2`; pass `-o` and the same two
coordinates. `core` and `common` changes must go through a clean `mvn clean package`: an
incremental `install` can leave a stale shaded plugin jar, which then runs old bytecode and
produces the misleading "it did not take effect / class not found" failure mode.

### Run the demo

```bash
./run-demo.sh                 # http://127.0.0.1:18080
./scripts/ci/demo-smoke.sh    # the same demo, 14 route assertions, findings file diffed
```

`run-demo.sh` resolves the base from Maven by default. To use a source checkout, set `WEAVER_ROOT`
to a weaver-girl clone; there is no default path.

## What a change must include

- **Rules are data, not interceptor code.** A new source, sink or sanitiser should first be
  expressible as a rule in `config/*.yml` (all fields are documented in
  [docs/rules.md](docs/rules.md)). Only behaviour a rule cannot express (for example a sink that
  needs "before the call" semantics) is written as code, and then as a `sensor: true` interceptor.
- **Findings must reach the collector through `TaintBridge`'s `SinkObserver`.** Registering a
  listener on `InterceptorEventPublisher` misses `iast-finding` across class loaders. See
  [CLAUDE.md](CLAUDE.md) for the two class-loader rules.
- **Every plugin jar is self-contained.** Plugins cannot see each other's classes; share data
  through `weaver-girl-api` public types (`plugin.exports` + `PluginServices`) or carry it along.
- **Bytecode woven into application classes may call `Taint` only.** It cannot call this product's
  classes.
- **Tests.** JUnit 5. Behaviour that depends on weaving should use the base's
  `weaver-girl-testkit` (`PluginTestHarness`) so the test runs under a real agent rather than
  asserting on code that never gets woven.
- **Style.** Java 8 target (`<release>8</release>`). Comments explain *why*, not *what*; public
  API gets javadoc.
- **Docs.** Changes to behaviour, configuration or the base boundary update the relevant file
  under `docs/` and `CHANGELOG.md`.

## Branch and commit policy

- **Commit directly to `main`.** There are no long-lived feature branches; a change that needs
  backing out is reverted with `git revert`.
- Commit in focused units and use imperative subjects (`fix(collector): …`, `docs(rules): …`).
- Keep the tree buildable: `mvn clean install` must pass before you push.

## Verification before a change is complete

A change is complete when, on your machine:

1. `mvn clean install` is green, and
2. for anything that can affect detection, `./scripts/ci/demo-smoke.sh` is green — it builds, launches
   the demo under the agent and asserts the findings each route must (and must not) produce.

CI runs the same two steps plus a base-api contract gate; see [docs/ci.md](docs/ci.md).
A pull request that does not pass CI will not be merged.

## Reporting security issues

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). Be respectful and
constructive; reports and reviews are about the code and the evidence behind it.
