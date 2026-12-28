# Known issues — 0.0.1

Each entry states what fails, how to recognise it, and what has to happen before it is fixed.
Nothing here is a silent failure: the symptom is observable in a finding, a log line or a crash
file.

## 1. Product-sink findings can carry `line: -1`

> **Status 2026-12-28:** the base's published caller resolution (`v1.2.0`, #9) plus the product's
> resolver in `core/CallSiteTracker` supply `className`/`methodName`/`line` from the woven advice.
> The product still tolerates `-1` when a frame genuinely has no line (a synthetic or a loader that
> cannot see the class), so the field stays optional — see the note below for when `-1` is still
> possible.

**What.** A finding produced by a product sink (the demo's `xss` and `idor`) names the right
class and method but a line of `-1`. Findings from the base's own sinks (`sql`,
`command-execution`) carry the real line (the demo shows `Database.findUser:37`).

**Why.** The call site is the first non-engine frame on the stack at emit time. For a product
sink that frame is the method the rule named (`ResponseWriterBean.write`), and when the value
reaches it through a **sensor** (woven as a call into the method body) or through the IDOR
interceptor, the frame is not a real Java frame with a line table entry — reflection reports
`-1`. `stackTrace` in the same finding shows the application caller with a real line (`…service(47)`),
so the route is locatable; only the top frame's line is missing.

**Before fixing.** Emit the call site from the `MethodInvocation`'s caller when one is available
(the base passes it), and fall back to the stack scan only for base-emitted sinks. Needs a base
API check first (not all interceptor shapes carry a caller).

## 2. The base's native hook layer can SIGSEGV at startup on a busy machine

**What.** `java -javaagent:weaver-girl-agent-1.2.0.jar` occasionally dies with
`SIGSEGV (0xb) at pc=0x…10a0`, `_thread_in_native`, in an unrelated Java frame (seen in
`EventFD.set` from the Jetty acceptor, in `VMManagementImpl.getVersion0` during `main`, and in
the SIGTERM handler). `hs_err_pid*.log` is written next to the process. The same build started
6/6 times cleanly in a quiet A/B run; the crashes clustered while a second agent session was
building and crashing in the same workspace.

**Why.** The base extracts its JNI bridge to
`$TMPDIR/weaver-girl-native-<sha256>-libweaver_native_hook-linux-x86_64.so` and `System.load`s
it. The name is content-addressed (the base already fixed a fixed-path race), but every JVM in
the workspace maps the **same** file. A crash inside any `_thread_in_native` frame with
`si_addr 0x10a0` matches the base's own documented failure mode for a library file being
rewritten or unmapped under a loaded JVM. It is a base issue, not a product one — the product
needs no native layer.

**Workaround.** One of:
- give each run a private temp dir: `java -Djava.io.tmpdir=/tmp/iast-$RANDOM …`;
- start with the ByteBuddy engine (`-Dweavergirl.weave.engine=agent` — no native layer is
  installed on that path, verified in a 3/3 A/B run);
- tolerate it and let the supervisor restart: crashes happen at startup, never mid-request.

**Before fixing.** File it against weaver-girl (the native bridge should `link` a per-process
private copy, e.g. copy-on-extract to an anonymous name, or fall back when the file's inode
changed since load). The product side needs nothing.

## 3. A bare thread's taint is not carried back

**What.** A value tagged on a worker thread started with `new Thread` (no `Taint.wrap`) is
visible in that thread but not in the request thread that spawned it; the bench records this as
two "false positives" because the bench expected a correct engine to drop the value entirely.

**Why.** The base's scope is thread-local by design. `Taint.wrap` and the executor advice cover
thread pools, schedulers and `CompletableFuture`; a raw `new Thread` has no hook to install.

**Before fixing.** Either document `Taint.wrap` at every raw-thread hand-off (current guidance),
or add a base hook on `Thread.start`. The second is a base change.

## 4. Cross-message-queue and cross-persistence taint are not implemented

**What.** A value written to Kafka/RocketMQ and read by another consumer, or written to a file
or cache and read back later, loses its taint. The in-memory identity model does not cross a
non-memory boundary.

**Why.** By design for this version: the engine follows references and values in this process,
plus the HTTP hop via the product's header. A message header or a stored envelope needs a
producer/consumer hook and a serialization format.

**Before fixing.** Reuse the `InterServiceTaint` encoding on a message header (the
`docs/taint-engine.md` coverage table lists this as the next carrier).

## 5. Bench: 11 cases out of 3527 are not measured

**What.** 10 `df-gzipDecompressed-*` cases are skipped (rewriting `Deflater.init`, a native
intrinsic, SIGSEGVs under C1 — the base blacklists the constructor), and one
`ck-reflect-arraySetGetReflect` is a JIT flake when the array-store weaver touches a method that
calls the `Array.get` intrinsic. 3516 cases run.

**Why.** Platform boundaries, documented in
[`docs/taint-problems/12-native-asm-jdk-hooks.md`](docs/taint-problems/12-native-asm-jdk-hooks.md)
§3. Neither is a propagation gap: the first is a bytecode-rewrite safety limit, the second is
non-deterministic JIT behaviour.

**Before fixing.** The gzip-decompression direction needs a native hook on `Inflater.init` (the
base's native layer exists; it has to be shown safe there first).

## 6. The bench has 7 known false positives

**What.** Of the 3516 measured cases, 7 report where the bench expected silence, all recorded
trade-offs:

- `async-raw-thread-unwrapped`, `async-callback` — the engine keeps a tainted object across a
  bare thread, which is *stronger* than the bench's "a correct engine drops it" expectation
  (see issue 3);
- `serde-part-clean` — whole-object re-marking after deserialization, minus element-level
  alignment (the element-level case itself now passes);
- `al-int-clean`, `ck-chain-copy-props-clean` — same-value conflation in the primitive/char
  registries (no identity for numbers or chars);
- `cf-loop-exit-before`, `pr-clean-prefix-read` — precision probes where the engine's
  conservative choice is to keep the mark.

**Before fixing.** The registry cases need identity-aware registration (a base change); the
probe cases are judgement calls, not defects.

## 7. Only the demo rule pack ships

**What.** `config/demo-rules.yml` is written against the demo's own classes. For a real
application the user must author a rule pack; without one the product still grades the base's
SQL and command sinks but detects no product sink (XSS, SSRF, redirect, …).

**Why.** Pointcuts that guess a framework's package names produce false matches. Sources and
sinks that the base's plugins already cover (servlet parameter capture, JDBC, the JDK process
advice) need no rule.

**Before fixing.** Ship a layered default pack for Spring MVC (controller parameter sources,
`ResponseWriter`/`sendRedirect`/`URL` sinks) once it has been validated against a real
application, not a guess.

## 8. The base's taint shadow is unbounded per request (the one growth the product cannot cap)

**What.** The base's `TaintBridge` keeps a per-scope `IdentityHashMap` per kind of mark —
`marks` (values), `interned`, `numbers`, `decimals`, `derived`, `derivedDecimals`, `vias` — and
has **no entry cap and no eviction**. It is released only when the servlet plugin closes the scope.
Measured on this machine (a `Taint.openScope(); for … Taint.tag(v, "http.parameter:q");` loop):
300,000 tagged values cost **+119 MB**; 1,000,000 values exhaust a 256 MB heap. Two cost layers
add to it: every tagged numeric-looking string is also parsed and registered in `numbers`
(`registerParsedValues`), and the first tainted slice of `Taint.sink` renders the value with
`String.valueOf` before the product's observer sees it — so a sink fed a large object materialises
its text at its full length.

**Why.** The base own its bounded shadow for slices (`MAX_RANGES_PER_VALUE=64`,
`MAX_REPORTED_PER_SCOPE=4096` which clears itself), not for values: "a value was tagged" is the
fact IAST needs, so dropping it silently would be a detection change, which is the base's call.

**Mitigation in place.** The product's own store now caps what it tracks (`store.maxTrackedValues`,
default 2^18 ≈ 31 MB at the measured ~117 B/value) and stops taking new values past it (see
`Store.DEFAULT_MAX_TRACKED_VALUES`). The base's shadow is still the larger term for a single
pathological long request (a batch job under the agent). The request boundary is the servlet
scope; a raw `new Thread`/long job has none (see issue 3).

**Before fixing.** A base change: a per-scope value cap with the same "refuse new, keep known"
semantics, or a generation sweep, reported once. Until then, cap the request, not the JVM:
`-Xmx` must absorb the base's shadow for the largest request the batch can issue.

**Cross-thread cost.** `Taint.captureContext()` deep-copies every scope's `marks` for a
cross-thread hand-off: measured 34.6 ms at 10k marked values, 82.4 ms at 100k, **1.9 s at 300k**
(super-linear because each entry re-runs the numeric pre-scan). A request that hands a
taint-heavy value to a pool thread pays this on the request thread.

## 9. The base's deferred call-site capture: published since v1.2.0, and adopted by this product

> **Status 2026-12-28: the version-pinning half is resolved.** `v1.2.0` (tag `6c3b5553`) publishes
> the lazy capture (`MethodInvocation#requestCallerCapture` / `setCallerResolver` /
> `MethodInvocation$CallerResolver#resolve`; all three are in `v1.2.0-published.txt` and the CI api
> gate covers them). The product pins `v1.2.0`, so a JitPack-built agent no longer dies with
> `NoSuchMethodError: setCallerResolver`. `core/CallSiteTracker.installResolver()` is called from
> `OpenIastPlugin` startup and replaces the base's resolver with the product's "first frame outside
> the engine, the base and this product" rule, so product-sink findings now name the application
> caller. The remainder below — that there is still no *faster* stack read — is unchanged and stays
> open as a performance note, not a blocker.


**What.** Re-reading every branch, tag and published artifact of the base found **no new
thread-stack utility**: the only stack reads are `new Throwable().getStackTrace()` inside the
base and the product. What exists, unpublished in the base's working tree, is **lazy call-site
capture** (`MethodInvocation.requestCallerCapture`, `CallerResolver`), whose first read still
walks the full throwable stack. Measured here: Throwable full 1.1–1.5 µs, `StackWalker` top-5
0.94–1.07 µs, `StackWalker` first caller class 0.80–0.93 µs — **StackWalker is not faster**, so
swapping the API buys ~0–15%, and early termination buys nothing (the cost is entering the walk).
The product's presenters (`CollectorPlugin.callerFrame` + `stackTrace`, `BaseFindingListener`)
each walk once per finding and cost **≈1.57 µs per finding** with the prefix scan.

**Version-pinning consequence (history).** At the `v1.1.0` tag the lazy capture was unpublished:
a source-built base carried it, the JitPack `v1.1.0` jar did not, so launching the JitPack-built
agent against this product failed at startup with `NoSuchMethodError: setCallerResolver`. That is
now closed: `v1.2.0` publishes the API, and the product pins it (above). The lesson stands — two
coordinates spelling the same version number were not the same API, which is why
`scripts/ci/base-api.sh` and the CI gate exist rather than a comment asking people to remember.

**Still open (not a blocker).** The capture still walks the full stack on first read; `StackWalker`
measured no faster than `Throwable` here, so a *faster* helper is a future optimisation, not a
missing capability. The product reads the woven advice's caller (via `CallSiteTracker`) instead of
running a second stack scan — that part of the original "before fixing" is done.

## 10. The graph store (store/) records flows only on the servlet thread, and a nested dispatch resets its scope

> **Status 2026-12-27: the worker-thread half is fixed; the nested-dispatch half is fixed too.**
> `core/StoreEngine` now hands a request's `Trace` to a worker through the base's inherited scope
> id (`TaintBridge.inheritedScopeId()`): a sink on a pool thread or a bare `new Thread` lands on
> the submitting request's trace, a worker borrows a store scope of its own and its `Flow`/`Trace`
> records through the source table of the scope that recorded it (`Trace.sink` reads
> `Store.currentSources()`), and the hand-off is withdrawn when the request ends. A nested
> (forward/include) dispatch pushes the outer trace instead of closing the store scope; only the
> outermost `end()` closes it. Covered by `core/WorkerThreadFlowTest` (4 cases) and
> `core/NestedDispatchTest` (2 cases). **What is still not wired** is a "task finished" callback
> for the borrowed scope: a worker's own scope is reclaimed on its next event or when the request's
> base scope disappears, because the base offers no hook at the end of a `Runnable`. Kept below
> for the design record.

**What.** `store/` is a separate module (22 classes, 3475 lines, 72 tests, **no base dependency in
compile scope**) that keeps the per-request execution subgraph. It is wired into the runtime by
`core/StoreEngine`, one class, which opens a `Trace` in `CrossServiceInterceptor` (servlet entry)
and records source/derivation/sink in `SourceInterceptor`/`PropagatorInterceptor`/`SinkInterceptor`.
Two coverage gaps follow from that wiring:

- **A worker thread records no flow.** `Store`'s scope and `StoreEngine`'s `Trace` are both
  thread-locals. A sink reached on a pool thread (an `@Async` service, a scheduled job) finds no
  trace there (`StoreEngine.onSink` returns immediately). Measured: a `new Thread` in a request
  sees `Store.trace() == null` and `Store.hasScope() == false`; the request thread still records
  its own flows. `Store.snapshot()/restore()` exist for a hand-off but nothing in the runtime
  calls them. **Findings are unaffected** (they come from the base's `TaintBridge` observer, which
  is thread-local to the taint scope the base carried); only the graph/trace view misses them.
- **A nested dispatch (forward/include) drops the outer request's store state.** The base's taint
  scope nests, but `StoreEngine.end()` unconditionally runs `releaseScopeRoots()` + `closeScope()`
  when the *inner* servlet returns. Measured: after an inner `begin/end` on the same thread,
  `Store.hasScope()` stays true only because the next write re-opens a fresh scope — values marked
  before the forward no longer resolve inside the outer request. Findings still fire (base state
  nests); the trace's flows after the forward lose their source annotations.

**Why.** One `Trace` per thread per request was the simplest correct shape for the flat case; the
comment on `StoreEngine.trace` records that it was already fixed once for concurrent requests
(3317 of 47816 traces carried another request's flows when the trace was one shared field).

**Before fixing.** A stack of traces per thread (begin pushes, end pops, only the innermost close
closes the store scope) and a `Store.snapshot()` hand-off at the executor boundary — the store's
API already has the snapshot; only the runtime has to use it.

**Operational note.** `store.flowFile` writes one line per request with the **raw sink argument's
source labels and the deformation path** (no argument text, only `sources[]`+`path`), and the
file is not rotated: a long-running deployment should point it at a rotated path or leave it
unset. The file is an evidence trail, not a production report (findings go to
`CollectorPlugin`, which is the sanitised path).

## 11. Store limits, in one place (measured 2026-12-17)

The graph store itself degrades by **capping**, never by writing to disk: there is no file I/O in
`store/`. The ceilings an operator should know:

| Dimension | Ceiling | What happens at it |
|---|---|---|
| Values per request | `store.maxTrackedValues`, or derived from `memory.tierFraction` (15% of the JVM's max heap, floor 32 MB) when unset | new values stop being tracked, one stderr line, known values keep updating |
| The base's own marks | `TaintBridge.setMaxMarksPerScope` (the product sets it from the same budget) | new values stop being marked at the base, one line, known marks keep updating |
| Cells per request | `store.checkpointBudget` (default 64k) | one mark-and-sweep runs, backing off while it frees nothing |
| Deformation depth | 4096 (`Store` `maxDepth`) + stack guard | value folds to a whole-value mark (sources kept, offsets ceded) |
| Slices per value | 64 (`TaintGraph.MAX_SLICES`) | merged to the widest spans (tainted-ness unchanged) |
| Expanded-slice cache | 4096 entries (LRU) | oldest evicted |
| Flow report steps | 256 (`Store.provenance`) | newest steps kept (the sink end of the path) |

**Memory-pressure behaviour** (measured 2026-12-17):

- A request that tags **1,000,000 distinct values** under a **64 MB heap** completes when the cap
  is on (default cap → 293 ms, 33 MB used, 262k tracked) and dies with `OutOfMemoryError` when the
  cap is raised to 1,000,000 (the growth the cap exists to prevent). The cap is a *graceful
  degradation* switch, not an optimisation.
- A **value's size is not copied**: a 10 MB string costs one cell (length recorded, content never
  copied — measured +4.5 MB for the string object itself, and `PressureBehaviorTest` pins a 2 MB
  string at ≤4 live cells). A bean with 2,000 fields = 2,000 field cells ≈ 298 B each; a map with
  2,000 elements ≈ 275 B each.
- A 200k-value request at a 2,000 cap creates **zero temp files** (the store has no file-write path at
  all; the growth exits are fold and cap, never disk).

Two facts that are not ceilings but matter:

- The **value index** (`marks`) is a strong `IdentityHashMap`; the checkpoint reclaims cells, not
  marks. A request's marks live until `closeScope` (normally at the servlet exit). Measured: 200k
  values → 23 MB during the request, 2 MB after close; the same on a 300k-value request with a
  64k checkpoint budget → 29 MB.
- **Flow** entries are eagerly materialised (sources + provenance at the sink), ~10 KB per
  distinct flow at scale; a request that produces hundreds of thousands of *distinct* flows is
  bounded in practice by the value cap, but the flow list itself has no explicit cap.

## 12. Store data structure: a graph with compact shapes; taint data persisted to disk by its own module

**Is it a graph or a tree?** It is a directed **graph**: every value points at one `Cell`; a cell
has two children (`a`, `b`) for deformations (append/subset/...), and a holder cell has
`fields`/`elements` for bean/container shapes. Structural interning shares sub-graphs (two shapes
with the same op, children, sources and tags are the same `Cell`), so it is a DAG, not a tree.

**What was compressed (2026-12-18, measured):**

| Piece | Before | After |
|---|---|---|
| shape field/element index | `LinkedHashMap` node + key ref per field (~40–48 B overhead) | `NameTable`: interned 4-B name ids + child pointers in two arrays (~8 B index per field, measured 158 B/field including the cell/string) |
| plain-string cell | two `Collections.emptyMap` wrappers per cell | two shared `NameTable.EMPTY_*` references |
| single-source union | two `TreeMap`s + a chain per union | one field test + one `SourceSet` node (the common `literal + tagged value` shape) |

**The persistence module (`taint-persistence`, `open-iast-taint-persistence`).** A separate module because
disk has its own management surface: bounded directory, segment rotation, oldest-first eviction
inside a total byte budget, TTL on restore, orphan sweep at startup, `close()` deletes the area.
Wiring: `StoreEngine.tickPersistence()` at sink boundaries, opt-in via `store.persistDir` (plus
`store.persistHighWater` / `persistLowWater` / `persistFileBytes` / `persistTotalBytes` / `persistReadBackTtlMs`).
Two modes: `persist(value)` keeps a weak-identity read-back row, `persistAndRelease(value)`
writes the bytes and forgets the store's last reference (the mode that actually frees a
live request; the read-back index's per-value row can outweigh the freed cell for small shapes).
Measured: 131k tracked values → 16 MB heap freed / 714 ms / 16 MB of disk; a single read-back
1.9 ms, and the read-back slices equal the slices from before persistence (`TaintPersistenceTest`).

## 13. Extreme-input audit (2026-12-19): four real defects found and fixed

The store was run against 26 adversarial shapes (deep chains, wide fan-in, random graphs, table
churn/removal storms, a 30 MB value under a 96 MB heap, 30k nested scopes, structural cycles,
persistence round trips, nulls, cap boundaries). Four cases failed and each was a defect, not a
bench artifact:

1. **`NameTable` wrote a bean field in O(n) with O(n) garbage.** Each `with` copied BOTH arrays
   (and the incremental hash walked them), so a field-by-field bean was O(n^2): 20k fields
   OOM'd a 1 GB JVM at ~71 µs/field. Fixed by making the arrays append-only across successor
   tables: a readable prefix never changes, so later tables append into spare capacity and an
   earlier table reads only its own `[0, size)`. Now ~1.7 µs/field at 8k fields (measured).
2. **The pool counted every field/element edge on intern and released them on cleanup**, which
   put the same O(fields) walk on the write path once more. Structure edges are no longer
   reference-counted; reachability through fields/elements is the checkpoint's job (measured
   19 µs/field at 4k fields before, 1.7 µs after).
3. **Recursive walks overflowed:** `Store.restore` (snapshot of a 50k chain) and
   `GraphCodec.encode` (export of a 20k chain) both died with `StackOverflowError`. Both now use
   explicit stacks; `ExtremeStabilityTest` pins the shapes.
4. **`CellPool.liveCount` could go negative.** A ref-count release removed the cell from the
   index but left it in `tracked`; the next checkpoint dropped it from `tracked` and decremented
   again (observed `live=-3` after a structural-cycle request). The checkpoint now decrements
   only when it actually removes an index entry.

`ExtremeStabilityTest` (15 cases) locks all of the above; the probe suite that found them ran
the same shapes at 3–10x the test sizes under a 1–4 GB heap.

### Wave 4 (same day): the deep walks decided a request's cleanup by the caller's stack

Two more walks still recursed one frame per chain level: `CellPool.unref` (the release path) and
`CellPool.mark` (the checkpoint's mark phase). Both "worked" on a 1 MB thread at the 262k cap,
which is the wrong safety margin: the depth a request can release was decided by the stack of
<em>whatever frame happened to call release</em> — a small pool thread, an agent framework's
thread, or an even deeper structure. Both are now explicit-stack loops; measured at the 262k cap
on 256 KB and 128 KB caller stacks for checkpoint / release / snapshot restore / graph export
(`ExtremeStabilityTest.everyDeepWalkRunsOnATwoHundredFiftySixKilobyteStack`). Also verified in
wave 4: a structural cycle expands and is reclaimed, an observer that tags inside a sink dispatch
is safe, and 500 request cycles (5k values each) leave the heap at 1.4 MB.

## 14. Long string-morph chains: three defects, one compression, one memory multiplier

The single highest-frequency IAST shape is one value deformed many times. An audit (2026-12-19)
against 100 mixed steps found and fixed three defects and one memory multiplier:

1. **TRIM's expander borrowed CASE's window.** `expandInto` mapped a trim's result window onto
   `[from+left, min(to+left, aLen-right))` — where `aLen`'s clip dropped the source's prefix
   whenever `left > 0`. Measured: the first `padded.trim()` of a tagged value reported **zero
   slices**, and every later morph of that chain was clean. Fixed to map exactly onto the source's
   retained tail (`[from+left, to+left)`, clipped at `aLen-right`).
2. **Provenance followed `a` only.** An APPEND of "clean prefix + tagged value" carries the taint
   in `b`, so the path stopped at the first prefix concatenation: a 100-morph chain reported
   "KEEP -> TRIM" (2 steps). Now it follows the op's carrier (APPEND/CONCAT: `b`; otherwise `a`)
   and the same chain reports all 114 steps.
3. **`IdentityTable` lost entries after its first resize in weak mode.** `grow()` reinserted by
   the *slot* object's hash (a `WeakReference`'s own hash, unrelated to the referent), so
   after 101 chained values **65 were unfindable**. Reinsertion now uses the key's identity.
4. **The value index pinned every intermediate text.** Identity keys are strong, so a 50k-char
   morph chain held 50k intermediate strings: measured heap ≈ the sum of all intermediate lengths
   (1.2 GB at 50k). The index now holds **weak** keys (the cell graph stays strong; the checkpoint
   sweeps cleared entries), so the same run leaves 15 MB.

Also collapsed: a repeated append of the same part (`acc = acc + q` in a loop) becomes one
`REPEAT` node — 100 iterations at 4 cells, expansion unchanged.

## 15. The small-value tier (and the cost it exposed)

A `Cell` is ~200 B; a 4-character `String` is ~40 B. Short tagged values therefore cost five times
their own text (measured 370–410 B/value at 60k values). The store now has the Redis-style tier
split — `SmallMark` packs a short, single-source, untagged value into one `long` (~56 B/value) and
promotes to a cell on the first read that needs a shape. Every read API answers from the packed
mark without promoting; the values count, the cap, the checkpoint and the snapshot cover both
tiers. Measured: 20,000 short values 1.02 MB vs 7.7 MB as cells, and a 50k-chain morph run is
unchanged (15.3 MB), because long values stay on the graph tier.

Two defects the tier's tests caught: a repeated `tag` with the SAME source had to be a no-op (it
used to overwrite the packed mark), and a second, different source had to promote-and-union (it
used to overwrite as well, silently dropping the first source).
