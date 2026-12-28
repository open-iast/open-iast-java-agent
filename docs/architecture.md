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
a sink by replaying the Op chain. It is a **graph, not a tree**: a cell has two children (`a`/`b`),
a shape has fields/elements, and structural interning shares sub-graphs across values (two equal
shapes are one cell). A shape's field/element names are a compact `NameTable` — interned name ids
plus child pointers in two arrays (~8 B of index per field, not a `Map` node per field) — and the
shared empty tables keep a plain string cell at two array references. A small GC keeps a long request from growing the graph without
bound: weak index + reference count + mark checkpoint (cycles included) + generation/budget.
`GraphCodec` moves a sub-graph across a process boundary.

**Measured boundaries** (2026-12-17, Corretto 21, a 32-core shared machine; the shapes and the
harness are in `store/src/test/.../BoundaryTest` and the session's probes):

- **Write**: 0.6–2 µs per (tag + append) on one thread, 0.25–0.5 µs per write at 4–16 concurrent
  request threads (3.9 M writes/s at 16 threads). Marginal cost stays flat as the scope grows
  (1.0–2.1 µs at 10k/50k/200k tracked values); a repeat write to a known value is ~25 ns
  (structural de-dupe hits the pool index).
- **Read**: `cellOf` 5–8 ns at 200k values; cached expansion ~39 ns; first expansion of a deep
  chain ~5–7 ms (bounded by the 64-slice cap). The per-write high-water stat asks
  `CellPool.size()`, which is now an O(1) counter (it used to scan the weak reference list —
  O(n) per write).
- **Depth**: `Expander` recurses one frame per chain level; the depth cap is 4096, and the whole
  value folds past it. A caller that has already used part of its stack (a framework dispatch)
  used to make that recursion throw `StackOverflowError`; `Expander.expandGuarded` now absorbs
  it and folds to the whole-value mark (sources kept, exact offsets ceded). The other deep walks
  (`Store.restore`, `GraphCodec`) use explicit stacks (measured: a 50k-chain snapshot and a
  20k-chain export overflowed a recursive form).
- **Wide shapes**: a bean written field by field is O(1) amortised per field (the compact name
  table appends into shared spare capacity; only the structural-key comparison is hash-first).
  Measured 1.7 µs/field at 8k fields; 20k fields completes. Structure edges are not
  reference-counted — the checkpoint's mark-sweep is what reclaims shapes (a structural cycle
  is collected, and `CellPool`'s live counter no longer double-decrements a released cell).
- **Memory**: ~27 B per tracked value (down from ~117 B after the compact index/root refactor:
  the value index is an open-addressed identity table, the root set is a per-cell flag, and the
  pool holds cells strongly so a scope is one allocation alive at a time), ~300 B per structured
  field cell, and ~10 KB per
  *distinct* `Flow` (each eagerly captures sources + provenance). A value's content is never
  copied: a 10 MB string is one cell (length only). The value cap (`store.maxTrackedValues`,
  default 2^18) is the hard ceiling (≈31 MB); the cell pool is released at `closeScope`.
  Pressure behaviour (measured): 1,000,000 tagged values under `-Xmx64m` completes with the cap
  on (33 MB used) and OOMs with the cap raised — the cap is the graceful-degradation switch.
- **GC**: the per-request collector is on by default (`store.checkpointBudget`, 64k cells): when
  the graph passes the budget one mark-and-sweep runs, with an exponential back-off while a
  checkpoint frees nothing (a fully live graph re-marking itself every few thousand writes would
  be a quadratic tax: measured 168 ms for 30k live shapes at a 20k budget, 253 ms for 60k).
  The sweep reclaims cells, **not** the value index: `marks` is a strong `IdentityHashMap`, so a
  value stays marked until the scope closes (`closeScope` drops it all, measured 200k values →
  23 MB during a request, 2 MB after).
- **Concurrency**: every request thread has its own scope (no shared mutable state in the store
  itself); `StoreEngine` keeps a per-thread trace stack, so a nested dispatch (forward/include) no
  longer resets the outer request's scope (the inner `end()` restores the outer trace and only the
  outermost `end()` closes the scope). The one store-side cost: `CellPool.size()` used to scan
  the weak list on **every write** (the high-water stat); it is now an O(1) counter.
- **Disk**: `store/` itself has no file I/O. Disk is a separate module, `taint-persistence/` (`open-iast-taint-persistence`): an opt-in taint-data persistence tier that, past a high-water mark, encodes a
  request's old shapes with `GraphCodec` into a data file and detaches (or forgets) them —
  measured: 131k tracked values moved to disk freed 16 MB of live heap in 714 ms at a 16 MB disk
  cost. It enforces the disk rules itself: one bounded directory, file rotation at
  `store.persistFileBytes`, an oldest-first eviction once all data files pass
  `store.persistTotalBytes`, a `store.persistReadBackTtlMs` on restore (a stale slice is dropped, not
  decoded), orphan sweep at startup, and a delete-the-area `close()`. A read-back is the
  path: the graph is decoded into the current scope and the same slices expand (a request that
  reports after its response can re-materialise). It is wired at sink boundaries
  (`StoreEngine.tickPersistence()`) and is a no-op without `store.persistDir`.

Above the cells sit the execution-unit types:

- `Trace` — one interface call's subgraph: the piece of the running program's graph this request
  carved out. It owns the `Flow`s that hit a sink.
- `Flow` — one source→sink sub-link: sink kind, sources, and the deformation path (`Provenance`).

`core/StoreEngine` binds the upper engine to this store: `CrossServiceInterceptor` opens a `Trace`
at the servlet entry, `SourceInterceptor`/`PropagatorInterceptor`/`SinkInterceptor` record
source/derivation/sink, `BaseFindingListener` folds the base's own sinks (jdbc SQL, command) in, and
`StoreEngine.end()` writes the trace's flows to `target/open-iast-flows.jsonl`. Deeper design notes
are under [`taint-problems/`](taint-problems/README.md).

## The small-value tier (Redis' rule, applied to taint)

A `Cell` costs ~200 B: id, length, source set, tags, logical value, op, two children, two name
tables, a name-table pointer, three GC counters. For a 4-character string that is **five times the
size of the `String` it describes** — the same problem Redis solves by giving short values a
cheap encoding. Measured: 60,000 short tagged values cost 370–410 B each as cells.

The store therefore has **two tiers**, chosen by shape, not by a cron:

| Tier | Holds | Cost | When used |
|---|---|---|---|
| inline (`SmallMark`, `MAX_LENGTH` = 16) | one source over the whole text, packed in a `long` (source id + length) | **~56 B/value** (measured) | a `tag` of a short text that has exactly one source, no tags, no children, no structure |
| mid leaf (`LongKeyTable`, `MID_MAX_LENGTH` = 64K) | one shared leaf `Cell` per `(source, length)`, keyed by a primitive long so no boxing | one cell amortised over every value of that shape | a `tag` of a text from 17 chars to 64K that is shape-free and single-source |
| graph (`Cell`) | op chain, tags, structure, several sources | ~200 B/cell | every deformation, every tag applied to a tagged value, a second source, any structure, or a text over 64K |

**The boundaries are continuous** (`TierBoundaryTest`): at lengths 1, 15, 16, 17, 64, 1024,
65535, 65536 and 65537 the same `tag` answers the same whole-value slice, and a second source unions
to two slices on every tier. An empty text keeps its taint but has no slice to point at.

The inline tier is **promoted on demand**: `cellOf`, `valueOf`, `tagValues`, `writeField`,
`ranges` and `provenance` all answer from the packed long without promoting; the first call that
needs a real shape promotes it once, and the promoted cell carries exactly what the packed mark
said (one source over the whole text), so every later read agrees. A second source on an inline
value promotes it and unions through the graph.

Both tiers share one identity table each, one value cap, one checkpoint, one snapshot: no long
chain means a short tag never grows a graph — exactly the request shape that would otherwise pay a
cell for every two-character parameter.
## Long string-morph chains (the classic IAST hot path)

One logical string deformed many times (`acc = acc + q`, `substring`, `toUpperCase`, `trim`,
`replace`, `format`, ...) is the highest-frequency shape an IAST engine meets. The store answers
three questions about it, and each has a measured answer (2026-12-19):

- **Is it still traced?** Yes, for 100 mixed steps: every step keeps `isTainted`, the final value
  carries the source's slices, and `provenance` walks the whole path (114 steps: KEEP -> APPEND ->
  SUBSET -> CASE -> TRIM -> REPLACE -> FORMAT -> ...). Two fixes got it there:
  - `Provenance` follows the **carrier** of each op (APPEND/CONCAT: `b`, the appended input;
    otherwise `a`), not a blind `a` — the old form reported "KEEP -> TRIM" (2 steps) because the
    tagged data sits in the append's `b`.
  - `Expander`'s TRIM maps `[from,to)` of the result to `[from+left, to+left)` of the source
    clipped to the retained tail; it used to borrow CASE's window and lost the source's prefix
    whenever `left > 0` (the first trim of a tagged value reported no slices and the rest of the
    chain was clean).
- **What does it cost in memory?** The **shape graph**, not the text. Two mechanisms:
  - The value index holds **weak keys**: a value the application drops is collectable; the cell
    graph stays strong (a sink can expand a slice it already recorded). The checkpoint sweeps
    cleared keys. Before this, 50k morphs pinned 1.2 GB (the sum of every intermediate text); now
    the same run leaves **15 MB**.
  - A **repeated append of the same part** (`acc = acc + q` in a loop) collapses to one `REPEAT`
    node: 100 iterations = 4 cells and a 2-hop carrier path, and expansion returns the same
    slices.
- **How far can it go?** 50,000 morphs: 0.64 s build (12.8 µs/morph), 19.5 ms first expansion,
  provenance capped at 256 steps by its budget, 15.4 MB heap. `provenance` keeps the NEWEST 256
  steps (the sink end), which is what a report shows.

Regression: `StringMorphChainTest` (3 cases: 100 mixed morphs keep taint/slices/provenance; a 20k
chain does not pin its intermediate texts; the repeat loop collapses and still expands).

## Verification benches (outside this repo, under the open-iast org dir)

- `../open-iast-idor-bench` — IDOR shapes, asserting the identity/resource correlation.
- `../open-iast-taint-bench` — taint-propagation shapes (12 endpoints: direct/method/bean/
  container/format/split/trim/thread/amplify/encode + two controls), with `verify.sh` asserting
  hit/miss per shape. Use it to catch propagation regressions the demo's seven sinks would miss.
