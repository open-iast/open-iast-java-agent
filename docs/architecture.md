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
   Rules that opt in with `sensor: true` / `callSite: true` are also declared through the
   base's sensor registry (`SinkSensors`), which weaves the check into the body or the callers.
4. **`destroy`** unregisters the observer; the base withdraws the sensors it registered.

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

## Sink checks that run before the body (the base's sensor registry)

Some sinks must be checked **before** the call body runs (a response writer flushes, a URL
connects, a template evaluates). For those, a sink rule sets `sensor: true`, and the plugin
declares a `SinkSensor` through the base's registry
(`PluginContext.registerSinkSensor`) — no bytecode is written by this repository.

- The base weaves one `Taint.sink(kind, value)` call into the named method's own body, governed
  by its own retransform safety, class filters and lifecycle (`SinkSensors.sinkSensors`).
- `callSite: true` is the opposite side: `PluginContext.registerCallSiteSensor` weaves the check
  into the **callers** of a callee the product cannot touch (a `Runtime.exec`, a library's
  connect), because those arguments exist on the caller's stack and the callee's class is never
  rewritten.
- `block: true` raises either declaration to RASP: the hit is reported, then the call is refused.

`SinkSensors` is the only class that touches this surface; it builds the declarative
`SinkSite`/`CallSite` lists from the loaded rules and hands them to the base.

The base gaps that once blocked these flags (`VerifyError` from a call-site plan, a sensor not
woven for an already-loaded class, name-regex pointcuts never planned) are fixed and re-verified:
the demo's `template-callsite` rule is enabled and reports from the caller, and every sink class
already loaded at registration time is still checked. See
[`weaver-girl-requirements.md`](weaver-girl-requirements.md) for the per-issue evidence.

The product carries no engine of its own: there is no `AgentBuilder`, no advice inlining, no
`ClassFileTransformer` in this reactor.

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

## The graph store (the taint engine's heap)

`store/` decouples the engine's cost from how often data is propagated. A value is a pointer to one
immutable `Cell` (length + shared source bitset + an `Op` + child refs); propagation adds one O(1)
cell, cells are structurally de-duplicated per request scope, and slices are reconstructed only at
a sink by replaying the Op chain. A small GC keeps a long request from growing the graph without
bound: weak index + reference count + mark checkpoint (cycles included) + generation/budget.
`GraphCodec` moves a sub-graph across a process boundary.

Above the cells sit the execution-unit types:

- `Trace` — one interface call's subgraph: the piece of the running program's graph this request
  carved out. It owns the `Flow`s that hit a sink.
- `Flow` — one source→sink sub-link: sink kind, sources, and the deformation path (`Provenance`).

`core/StoreEngine` binds the upper engine to this store: `CrossServiceInterceptor` opens a `Trace`
at the servlet entry, `SourceInterceptor`/`PropagatorInterceptor`/`SinkInterceptor` record
source/derivation/sink, `BaseFindingListener` folds the base's own sinks (jdbc SQL, command) in, and
`StoreEngine.end()` writes the trace's flows to `target/open-iast-flows.jsonl`. Deeper design notes
are under [`taint-problems/`](taint-problems/README.md).

## Verification benches (outside this repo, under the open-iast org dir)

- `../open-iast-idor-bench` — IDOR shapes, asserting the identity/resource correlation.
- `../open-iast-taint-bench` — taint-propagation shapes (12 endpoints: direct/method/bean/
  container/format/split/trim/thread/amplify/encode + two controls), with `verify.sh` asserting
  hit/miss per shape. Use it to catch propagation regressions the demo's seven sinks would miss.
