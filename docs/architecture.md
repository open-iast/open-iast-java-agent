# Architecture

This file is the map of the reactor. The decision behind it — Weaver-Girl is the base, this
repository is the IAST product — is in [`weaver-girl-integration.md`](weaver-girl-integration.md).

## Module dependency graph

```
                     weaver-girl-api (provided)
                              ▲
                              │ (compiled against; supplied by the agent at runtime)
   ┌──────────────┐   ┌───────┴──────┐   ┌───────────────┐
   │    common    │◀──│  open-iast-api │◀──│ open-iast-core │─────┐
   │ rule model,  │   │   OpenIAST     │   │  (the plugin)  │     │
   │ finding,     │   │   facade       │   │                │     │
   │ YAML loader  │   └───────────────┘   └───────┬────────┘     │
   └──────────────┘                               │              │
                                                  ▼              │
                                        ┌──────────────────┐    │
                                        │   open-iast-agent │    │  shaded into:
                                        │ (SPI + capabilities│    │  asm, snakeyaml
                                        │  + product classes)│    │
                                        └──────────────────┘    │
                                                                ▼
                                                     ┌────────────────────┐
                                                     │ open-iast-collector│
                                                     │ (self-contained:   │
                                                     │  weaver-girl-api   │
                                                     │  only)             │
                                                     └────────────────────┘
```

Rules of the graph:

- **Nothing depends on `weaver-girl-core`.** That is the base's engine; a product plugin only
  codes against `weaver-girl-api`. The base's own docs draw this line and so does this reactor.
- **`common` is plain Java.** No Weaver-Girl import: it is the rule/finding model a test or a
  tool can use without the agent.
- **`open-iast-core` is the main `WeaverPlugin`.** It turns rules into interceptor definitions
  and grades findings.
- **`open-iast-agent` is a packaging module.** It carries no logic; it shades the product
  classes, ASM and SnakeYAML into one jar with the SPI files.
- **`open-iast-collector` is a second, optional plugin.** It depends only on `weaver-girl-api`
  because a separate plugin jar cannot see the core plugin's classes at run time (each plugin
  gets its own class loader). It grades with a small table it carries.
- **`idor` is a domain module, not a plugin.** It carries the identity-resource model and the
  per-request value tracker; `core` wires its interceptors (see [idor.md](idor.md)).
- **`ai` is a plain library, not a plugin.** It has no IAST knowledge: an OpenAI-compatible
  `LlmClient` and a JEV-style decision engine (`Subject`/`SignalRuleEngine`/`LlmDecisionEngine`/
  `DecisionPipeline`/`CachingDecisionEngine`). Every AI feature builds on it (see [ai.md](ai.md)).
- **`triage` is a third, optional plugin.** It consumes `ai` (shaded into its jar) and supplies the
  IAST knowledge: mapping a finding to a `Subject`, the IAST signal rules and the system prompt
  (see [triage.md](triage.md)).

## What the core plugin does

The core plugin (`com.github.java.sec.openiast.core.OpenIastPlugin`) is the main runtime piece
(collector, triage and the IDOR engine are wired through it or beside it). In the base's
lifecycle:

1. **`init`** reads the rule pack (`rulesPath`) and the switch (`enabled`), builds the
   `FindingReporter`, publishes the product surface through `OpenIAST`, and registers a
   `TaintBridge.SinkObserver` to grade findings.
2. **`isEnabled`** returns `plugins.open-iast.enabled` (default `true`).
3. **`registerInterceptors`** maps each class-scoped rule to one `InterceptorDefinition`:
   - `SOURCE` → a `SourceInterceptor` that tags arguments or the return value;
   - `PROPAGATOR` → a `PropagatorInterceptor` that carries taint from source positions to return
     value / other arguments / fields / containers the base's JDK engine cannot follow;
   - `SINK` → a `SinkInterceptor` that asks the engine whether an argument is tainted;
   - `SANITIZER` → the base's `TaintSanitizerInterceptor` (and the tag-aware sanitizer) on the
     return value;
   - `IDOR` / `AUTHORIZER` → the IDOR engine's object-access and check interceptors.
   Rules that opt in with `sensor: true` also feed the sensor transformer.
4. **`destroy`** unregisters the observer and closes the transformer.

Everything the plugin tags or checks goes through the base's `Taint` API. The product never
implements propagation, scope, or sink emission — that is the engine's job.

## The finding path

```
sink (JDBC / command / product hook)
   │
   ▼
Taint.sink(kind, values)            (weaver-girl-api; bootstrap-shared TaintBridge)
   │
   ▼
TaintBridge.emitValue → observers
   │
   ├─▶ base's own TaintFindings → InterceptorEventPublisher → /events, exporters
   └─▶ product's BaseFindingListener → FindingReporter → FindingStore → collector file
```

### Why findings are read from `TaintBridge`, not the event bus

The base appends `TaintBridge`, `TaintPropagation` and `TaintConcat` to the **bootstrap**
loader so JDK advice and application code share one store. Everything else — the event
publisher included — is loaded per class loader, and a listener registered on one copy can
miss findings published by another. The first integration attempt registered a listener on
`InterceptorEventPublisher` and saw `request` and `trace` events but never `iast-finding`
events; registering a `TaintBridge.SinkObserver` fixed it. The bridge is the one object every
loader shares, so it is the correct seam for a product that reports findings.

## The sensor transformer (the only bytecode the product touches)

Some sinks must be checked **before** the call body runs (a response writer flushes, a URL
connects, a template evaluates). For those, a sink rule sets `sensor: true`, and the plugin
registers a `ClassFileTransformer` through the base's supported escape hatch
(`PluginContext.registerTransformer`, governed by `InstrumentationHandle`).

- It edits the class with **ASM**, which the distribution shades into the plugin jar.
- It prepends a single `Taint.sink(kind, value)` call — **only** the base's public API, never a
  product class, because the woven call runs in the application loader, which cannot see the
  plugin's classes (a product class there would `NoClassDefFoundError`).
- It adds no method and no branch, so retransform keeps the class's shape (the JVM refuses a
  retransform that adds members).
- It is idempotent (a re-run sees the `Taint.sink` call) and never throws.

The product carries no engine of its own: there is no `AgentBuilder`, no advice inlining, no
`InstanceInjectLogic`. The transformer is a plain edit of bytes the base already handed over.

## The rule model

A rule is data (see [`rules.md`](rules.md)): an id, a kind, a matcher, and a behaviour. The
loader (`RulePackLoader`) reads YAML; the plugin maps the rule to the interceptor. This is what
makes a rule pack shippable separately from the plugin — the audit called the missing rule
DSL out as the main product gap, and this is the answer to it.

| Kind | Matcher | Behaviour |
| --- | --- | --- |
| `SOURCE` | class + method | tag the arguments (`ARGUMENT`) or return value (`RETURN`) |
| `SINK` | class + method | check the named arguments; report a graded finding if tainted |
| `SANITIZER` | class + method | clear the return value's marks |

## Packaging boundary

The product's shipped jars are `open-iast-agent-*.jar` (the core plugin, with product classes
and shaded ASM/SnakeYAML) and `open-iast-collector-*.jar` (the exporter). They go in the
`plugins/` directory next to `weaver-girl-agent.jar`. The product does **not** ship the base
agent or the base's capability jars — the deployment pins the base version separately.
