# open-iast-java-agent

An IAST (Interactive Application Security Testing) product built on the
[Weaver-Girl](https://github.com/weaver-girl/weaver-girl) hook base.

**This repository does not implement bytecode interception.** Weaver-Girl is the cut-in base:
it owns the ByteBuddy weaving, plugin lifecycle, class-loader isolation, the event bus and the
taint engine. This product owns the other half of an IAST — the rules, the sources and sinks,
the finding grading and the reporting. The division is Weaver-Girl's own
([docs/positioning.md](https://github.com/weaver-girl/weaver-girl/blob/main/docs/positioning.md)),
and it is the reason the product plugin depends on `weaver-girl-api` and nothing else:

> | IAST | Source/sink rules, findings, reporting policy | Taint data flow, method/field/catch interception, event export |

## What you get

- A single product plugin (`open-iast`) that ships in the Weaver-Girl `plugins/` directory.
- Declarative, YAML-driven rules: **sources**, **sinks**, **sanitisers**, and grading for the
  base's own sinks.
- Findings with rule id, severity, source label, sink, the tainted **slice** of the argument,
  the application call site, and trace/span ids.
- A deliberately vulnerable demo application that proves SQL injection, XSS, command injection,
  IDOR, path traversal, open redirect and SSRF end to end.

## Quick start

```bash
mvn clean package                 # builds the product plugin and the demo
./run-demo.sh                     # launches the demo under the Weaver-Girl agent
```

Then (in another terminal):

```bash
curl "http://127.0.0.1:18080/search?q=1' UNION SELECT * FROM users"
curl "http://127.0.0.1:18080/greet?name=<script>alert(1)</script>"
curl "http://127.0.0.1:18080/exec?cmd=whoami"
cat target/open-iast-findings.jsonl
```

Each request produces a graded finding. Full deployment instructions:
[docs/getting-started.md](docs/getting-started.md).

## Documentation

| Topic | File |
| --- | --- |
| Why the base is Weaver-Girl and how the split works | [docs/weaver-girl-integration.md](docs/weaver-girl-integration.md) |
| Module graph, finding path, the sensor transformer | [docs/architecture.md](docs/architecture.md) |
| Deploy, run, switches, how to read a finding | [docs/getting-started.md](docs/getting-started.md) |
| Rule pack format (sources, sinks, sanitisers, positions, grader) | [docs/rules.md](docs/rules.md) |
| Per-cut capability audit (every hook on Weaver-Girl) + DongTai gap analysis | [docs/capability-audit.md](docs/capability-audit.md) |
| Taint propagation engine: layers, coverage, remaining gaps | [docs/taint-engine.md](docs/taint-engine.md) |
| Deep dive: the two hard taint problems — amplification & deformation/breaks | [docs/taint-problems/](docs/taint-problems/README.md) |
| IDOR detection: taint semantics, value tracking, bench repo | [docs/idor.md](docs/idor.md) |
| Triage: the decision layer over plain taint (heuristic + LLM) | [docs/triage.md](docs/triage.md) |
| `ai`: the generic AI foundation (LLM client + JEV-style decision engine) | [docs/ai.md](docs/ai.md) |
| The web console: ingest API and the UI findings land in | [open-iast-console](https://github.com/open-iast/open-iast-console) |

## Modules

| Module | What it is |
| --- | --- |
| `common` | Rule model, `Finding`, YAML rule loader, taint-tag/position models — plain Java |
| `iast-api` | `OpenIAST` facade other plugins call to tag/check |
| `ai` | Generic AI foundation: OpenAI-compatible `LlmClient` + JEV-style decision engine (signal rules, LLM engine, fallback pipeline). No IAST knowledge — every AI feature builds on it |
| `idor` | The IDOR engine: identity-resource correlation (orthogonal to taint) |
| `core` | The `open-iast` WeaverPlugin: rules → interceptors, finding grading |
| `agent` | The packaged plugin jar (SPI + shaded ASM/SnakeYAML) |
| `collector` | Second plugin: JSONL exporter (self-contained) |
| `triage` | Decision layer over `ai`: heuristic / LLM judgement of exploitability + false-positive + remediation |
| `modules` | The vulnerable demo application |

## Requirements

- JDK 8+ (the shipped bytecode targets Java 8).
- The Weaver-Girl artifacts (`io.github.cc11001100:*:1.0.0-SNAPSHOT`) from JitPack or
  `./mvnw install` in the Weaver-Girl checkout.
- The Weaver-Girl agent and its capability jars at run time — this repository does not ship
  them; the deployment pins the base version.
