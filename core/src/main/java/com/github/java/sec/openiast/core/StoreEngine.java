package com.github.java.sec.openiast.core;

import com.github.java.sec.openiast.store.Cell;
import com.github.java.sec.openiast.store.Flow;
import com.github.java.sec.openiast.store.GraphStats;
import com.github.java.sec.openiast.store.Op;
import com.github.java.sec.openiast.store.Provenance;
import com.github.java.sec.openiast.store.Store;
import com.github.java.sec.openiast.store.Trace;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.util.ArrayList;
import java.util.List;

/**
 * The adapter between the upper taint engine and the lower graph store.
 *
 * <p>The running program is a huge graph; an interface call carves an execution subgraph out of
 * it. This adapter owns that subgraph's {@link Trace}: source rules record origins, propagators
 * record derivations, sinks record flows; all of it lands in the store's cells, and the trace's
 * flows are handed back at request end for reporting.
 *
 * <p>It lives in the plugin's loader where the store classes are visible. Hooks that run inside
 * the base's bootstrap-shared seam must catch only JDK types and call this engine from the
 * application thread (the interceptors do that), never reach the store classes directly from
 * bootstrap code.
 */
final class StoreEngine {

  private static volatile StoreEngine CURRENT;

  static StoreEngine current() {
    return CURRENT;
  }

  private final boolean enabled;
  private final int checkpointBudget;
  /** The disk persistence layer, or null when the deployment did not opt in. */
  private volatile com.github.java.sec.openiast.persistence.TaintPersistence persistence;
  /** The memory budget (null in tests and embedders that did not set one). */
  private volatile com.github.java.sec.openiast.core.MemoryBudget budget;
  /** Whether the last evaluation put the tier in shrink mode (hysteresis latch). */
  private volatile boolean shrunk;
  /** The value cap a scope applies; 0 means the store's default (see {@code Store#setValueCap}). */
  private final int valueCap;
  /** Optional JSONL of traces/flows: evidence of the store->report hand-off. */
  private final File flowFile;

  /**
   * Everything this engine records for one thread: its trace, the nested-dispatch depth, and the
   * base scope ids that decide when a lazy or explicit trace is stale.
   *
   * <p>The store's scope is per thread ({@code Store.CURRENT}), so the trace bound to it must be
   * too. As one shared instance field, two concurrent requests overwrote each other: request A's
   * {@code begin()} replaced the trace B was recording into, A's {@code end()} closed B's trace
   * and wrote B's flows under A's name, and whichever request finished second closed a scope that
   * was no longer its own. Measured on the taint bench under concurrent load: 3316 of 47816 traces
   * carried flows from two different requests. A per-thread value keeps {@code begin}/{@code end}
   * pairs to their own request.
   *
   * <p>A thread's state is per ENGINE INSTANCE, not a process-wide shared value. Tests (and an
   * embedder that re-installs) run several engines on one thread one after another, and the store
   * scope is process-wide: with shared thread-locals the second instance read the first instance's
   * trace (and its base-scope id) and rolled it up as "stale", so {@code onSource} on the new
   * instance's own request silently tagged nothing (measured on CI and with
   * {@code -Dsurefire.runOrder=alphabetical}: {@code StoreEngineTest} and
   * {@code NestedDispatchTest} both failed only in that order). Per-instance state means an engine
   * only ever sees its own frames; the shared base scope is discovered through
   * {@code TaintBridge}, not through a stale product thread-local.
   */
  private final ThreadLocal<ThreadState> state =
      new ThreadLocal<ThreadState>() {
        @Override
        protected ThreadState initialValue() {
          return new ThreadState();
        }
      };

  /** A thread's recording state for one engine instance. */
  private static final class ThreadState {
    /** The trace of the request running on this thread, or null. */
    Trace trace;
    /**
     * The outer requests' traces while a nested dispatch is running (a forward/include begins a
     * second pair on the same thread). Its depth IS the begin/end nesting depth; the top element
     * is restored when the inner request ends.
     */
    final java.util.ArrayDeque<Object> outer = new java.util.ArrayDeque<Object>();
    /** The base scope id the current lazy trace was opened under (null for an explicit trace). */
    Long traceScope;
    /** The base scope id an explicit {@code begin()} frame was opened under. */
    Long explicitScope;
    /** Whether this thread's store scope was borrowed, and for which base scope id. */
    boolean borrowed;
    Long borrowedFor;
    /** The base scope id this thread's hand-off currently names, so it is published once. */
    Long handedOff;
  }

  StoreEngine(boolean enabled, int checkpointBudget, File flowFile) {
    this(enabled, checkpointBudget, 0, flowFile);
  }

  StoreEngine(boolean enabled, int checkpointBudget, int valueCap, File flowFile) {
    this.enabled = enabled;
    this.checkpointBudget = checkpointBudget;
    this.valueCap = valueCap;
    this.flowFile = flowFile;
  }

  /**
   * The one observer this class ever registers on the base's propagation seam.
   *
   * <p>Static, not per engine, and forwarding to {@link #CURRENT} at event time. A per-engine
   * observer could not be detached reliably: {@code CURRENT} points at whichever engine installed
   * last, so an engine that installed earlier has no handle left and its observer stays on the
   * bridge forever (measured as a test-order failure: a second install left the first observer
   * registered with nothing to remove it). One instance plus a {@code CURRENT} lookup makes
   * install idempotent and uninstall complete.
   */
  private static final com.github.cc11001100.weavergirl.api.taint.TaintBridge.PropagationObserver
      OBSERVER =
          new com.github.cc11001100.weavergirl.api.taint.TaintBridge.PropagationObserver() {
            @Override
            public void onPropagation(
                com.github.cc11001100.weavergirl.api.taint.TaintBridge.OpKind op,
                Object from,
                Object result,
                int a,
                int b) {
              StoreEngine engine = StoreEngine.current();
              if (engine != null) {
                engine.onPropagation(op, from, result, a, b);
              }
            }
          };

  /** Whether {@link #OBSERVER} is currently registered on the seam (guards a double add/remove). */
  private static volatile boolean seamRegistered;

  void install() {
    CURRENT = this;
    if (!enabled || seamRegistered) {
      return;
    }
    try {
      com.github.cc11001100.weavergirl.api.taint.TaintBridge.removePropagationObserver(OBSERVER);
      com.github.cc11001100.weavergirl.api.taint.TaintBridge.addPropagationObserver(OBSERVER);
      seamRegistered = true;
    } catch (Throwable absentSeam) {
      // An older base without the seam: the store still records source and sink, just not the
      // intermediate steps.
    }
  }

  /** Attach the memory budget the tick consults. */
  void budget(com.github.java.sec.openiast.core.MemoryBudget budget) {
    this.budget = budget;
  }

  /** Attach (or replace) the disk persistence layer. */
  void persistence(com.github.java.sec.openiast.persistence.TaintPersistence persistence) {
    this.persistence = persistence;
  }

  /**
   * One persistence maintenance tick. The persistence layer watches the tracked-value count and
   * moves values to disk past its high-water mark; this is the ONE call site the request path
   * needs.
   *
   * @return how many values were persisted to disk this tick
   */
  int tickPersistence() {
    com.github.java.sec.openiast.persistence.TaintPersistence p = persistence;
    if (p == null) {
      return 0;
    }
    try {
      return p.tick();
    } catch (Throwable ignored) {
      // A disk failure is not a request failure: the store has its own cap and checkpoint.
      return 0;
    }
  }

  /**
   * The emergency shrink, evaluated at a request boundary.
   *
   * <p>When the used heap passes the budget's shrink line, the agent stops feeding the request's
   * graph: the marked roots are dropped and the pool is checkpointed, which frees the taint tier's
   * shapes immediately (detection for the rest of this request degrades to the base engine's own
   * shadow). It resumes below the resume line, so the latch does not flap.
   *
   * @return true when this tick ran the shrink
   */
  boolean tickShrink() {
    com.github.java.sec.openiast.core.MemoryBudget b = budget;
    if (b == null) {
      return false;
    }
    boolean next = b.nextShrunk(shrunk);
    shrunk = next;
    if (!next) {
      return false;
    }
    try {
      Store.releaseScopeRoots();
      Store.checkpoint();
    } catch (Throwable ignored) {
      // Never fail the request over the shrink.
    }
    return true;
  }

  /** A stack element meaning "the frame being remembered had no trace of its own". */
  private static final Object NO_TRACE = new Object();

  /**
   * The request's trace as this thread sees it: the thread's own trace, else the hand-off the
   * submitting thread left for this thread's base scope.
   *
   * <p>A worker executes a request's task without the request's thread-locals. The base carries
   * its own taint scope across the boundary ({@code Taint.wrap} around a JDK executor task and a
   * bare {@code new Thread}), but the store's trace is a product thread-local the base knows
   * nothing about. The hand-off is the missing half: the submitting thread records its trace under
   * the id of the base scope it was serving, and the worker finds its own scope id in that table.
   * Nothing per task has to be wrapped, so an application that submits work through a path the
   * base does not weave still lands on the right trace.
   */
  private Trace requestTrace() {
    Trace own = state.get().trace;
    if (own != null) {
      publishHandOff(own);
      return own;
    }
    try {
      if (!com.github.cc11001100.weavergirl.api.taint.Taint.hasScope()) {
        return null;
      }
      // (a) The scope this thread runs under was RESTORED from the submitting request's capture
      //     (Taint.wrap), so its "source id" names the request it came from — that is the key.
      long sourceId = com.github.cc11001100.weavergirl.api.taint.TaintBridge.inheritedScopeId();
      Trace shared = sourceId == 0L ? null : handedOffTrace(sourceId);
      if (shared != null) {
        borrowScope(sourceId);
        return shared;
      }
      // (b) A request thread that never went through begin() opens its trace lazily; the hand-off
      //     is registered at that moment so a worker spawned later still finds it.
      long scopeId = com.github.cc11001100.weavergirl.api.taint.TaintBridge.currentScopeId();
      if (state.get().borrowed) {
        reapBorrowedScope(); // a borrowed scope is dead the moment its request is not found
      }
      return scopeId == 0L ? null : handedOffTrace(scopeId);
    } catch (Throwable absentApi) {
      return null;
    }
  }

  /**
   * Gives a worker thread a store scope of its own for the request it inherited.
   *
   * <p>The store's scope is a product thread-local with no hand-off of its own, so a worker that
   * records a flow has no marks to resolve unless it opens one. Opening a FRESH scope (rather than
   * copying the request's graph) is deliberate: the request scope is live on another thread and
   * mutating it from here would corrupt it, and a deep copy of a request's whole derivation graph
   * per task is a cost a busy executor would pay on every submitted job. The worker's flow
   * therefore starts at the worker's own first step (values it touches are mirrored from the base's
   * own marks through the seam), while the request's earlier chain stays in the request's trace
   * exactly where it was recorded.
   */
  private void borrowScope(long sourceId) {
    ThreadState ts = state.get();
    Long forId = ts.borrowedFor;
    if (forId != null && forId.longValue() == sourceId) {
      return; // already borrowed for this request
    }
    reapBorrowedScope();
    if (!Store.hasScope()) {
      Store.openScope();
    }
    ts.borrowed = true;
    ts.borrowedFor = Long.valueOf(sourceId);
  }

  /** Closes a worker's borrowed store scope once its base scope is gone. */
  private void reapBorrowedScope() {
    ThreadState ts = state.get();
    if (!ts.borrowed) {
      return;
    }
    ts.borrowed = false;
    ts.borrowedFor = null;
    if (Store.hasScope()) {
      try {
        Store.releaseScopeRoots();
        Store.closeScope();
      } catch (Throwable ignored) {
        // closing a scope never fails a task
      }
    }
  }

  /**
   * Publishes this thread's own trace under its current base scope id, once per scope id.
   *
   * <p>Called on every request event rather than only in {@code begin()}: an explicit
   * {@code begin()} usually runs BEFORE the framework opens the base scope (the product's
   * interceptor fires around the servlet call the base's own plugin opens the scope in), so at
   * begin() there is no id to name yet. The first event after the scope exists publishes the
   * hand-off, which is what lets a worker spawned later that same request find the trace.
   */
  private void publishHandOff(Trace own) {
    try {
      if (own == null || state.get().borrowed
          || !com.github.cc11001100.weavergirl.api.taint.Taint.hasScope()) {
        return; // no trace, a worker recording into someone else's, or no request scope
      }
      long id = com.github.cc11001100.weavergirl.api.taint.TaintBridge.currentScopeId();
      if (id == 0L) {
        return;
      }
      Long last = state.get().handedOff;
      if (last != null && last.longValue() == id) {
        return;
      }
      handOff(id, own);
      state.get().handedOff = Long.valueOf(id);
    } catch (Throwable absentApi) {
      // an older base: no id, no hand-off
    }
  }

  /**
   * Request traces by the base scope id they were opened under, for a worker thread that inherited
   * that scope but not this class's thread-local.
   *
   * <p>Deliberately weak in BOTH directions: the scope-id key never pins a request (an id is a
   * long), and a value is only a reference — the trace's real owner is the request thread. A
   * request whose thread died, or whose trace was already reported, can therefore never be kept
   * alive by this table, which is what keeps a long-running deployment's worker hand-off from
   * becoming a leak.
   */
  private static final java.util.Map<Long, java.lang.ref.WeakReference<Trace>> handedOffTraces =
      new java.util.concurrent.ConcurrentHashMap<Long, java.lang.ref.WeakReference<Trace>>();

  /** Remember which trace a base scope is being recorded into, so its workers can find it. */
  private static void handOff(long scopeId, Trace opened) {
    if (scopeId == 0L || opened == null) {
      return;
    }
    handedOffTraces.put(Long.valueOf(scopeId), new java.lang.ref.WeakReference<Trace>(opened));
  }

  /** Forget a scope's hand-off: its request ended (or its trace was reported stale). */
  private static void withdraw(long scopeId) {
    if (scopeId != 0L) {
      handedOffTraces.remove(Long.valueOf(scopeId));
    }
  }

  static void uninstall() {
    // The chain slot is per-thread state of this engine; it dies with the engine.
    com.github.java.sec.openiast.api.PropagationChain.reset();
    if (seamRegistered) {
      try {
        com.github.cc11001100.weavergirl.api.taint.TaintBridge.removePropagationObserver(OBSERVER);
      } catch (Throwable absentSeam) {
        // an older base without the seam has nothing to detach
      }
      seamRegistered = false;
    }
    if (CURRENT != null && CURRENT.persistence != null) {
      CURRENT.persistence.close();
      CURRENT.persistence = null;
    }
    CURRENT = null;
  }

  boolean enabled() {
    return enabled;
  }

  /** Open the execution subgraph for the current request. */
  void begin(String name) {
    if (!enabled) {
      return;
    }
    java.util.ArrayDeque<Object> outerStack = state.get().outer;
    boolean nested = !outerStack.isEmpty();
    // Always remember what this frame replaced: end() restores it. A nested dispatch then keeps
    // the outer request's store scope open (its cells stay resolvable).
    Trace previous = state.get().trace;
    outerStack.push(previous == null ? NO_TRACE : previous);
    if (nested && Store.hasScope()) {
      state.get().trace = Store.beginTrace(name);
      return;
    }
    // A worker that already borrowed a scope for this request must keep it: begin() on a pool
    // thread would otherwise replace the scope mid-task and its earlier steps would be lost.
    if (!state.get().borrowed) {
      if (!Store.hasScope()) {
        Store.openScope();
      }
      if (checkpointBudget > 0) {
        Store.setCheckpointPolicy(checkpointBudget);
      }
      // Always set, even at 0: begin() may run against a scope the base opened, and an unbounded
      // store inside a long request is the one growth this component must never allow.
      Store.setValueCap(valueCap);
    }
    Trace opened = Store.beginTrace(name);
    state.get().trace = opened;
    // An explicit frame owns its report, so its base scope id is kept for end() to withdraw the
    // hand-off with. It is NOT written to traceScope: that one means "a lazily opened trace", and
    // is what gates the incremental flush an explicit pair must not get (see flushRequest).
    Long id = baseScopeIdLong();
    state.get().explicitScope = id;
    if (id != null) {
      handOff(id.longValue(), opened);
      state.get().handedOff = id;
    }
  }

  /**
   * The base's current scope id as a boxed value, or null when there is no scope (or an older base).
   *
   * @see #baseScopeId()
   */
  private static Long baseScopeIdLong() {
    long id = baseScopeId();
    return id == 0L ? null : Long.valueOf(id);
  }

  /**
   * The base's current scope id, or 0 when there is no scope (or an older base without the API).
   *
   * <p>The default for {@code valueCap} matters here: a request must not be able to grow the store
   * unbounded, so every entry point that opens one sets a cap.
   */
  private static long baseScopeId() {
    try {
      if (!com.github.cc11001100.weavergirl.api.taint.Taint.hasScope()) {
        return 0L;
      }
      return com.github.cc11001100.weavergirl.api.taint.TaintBridge.currentScopeId();
    } catch (Throwable absentApi) {
      return 0L;
    }
  }

  /** The text length of a value, or 0 when it is not a CharSequence. */
  private static int lengthOf(Object value) {
    return value instanceof CharSequence ? ((CharSequence) value).length() : 0;
  }

  /**
   * Whether the seam's RESULT is a slot container rather than a value read out of one.
   *
   * <p>The base emits a single {@code CONTAINER} kind for both {@code castore}/{@code toCharArray}
   * (a value going in) and {@code new String(char[])}/{@code array[i]} (a value coming out), so
   * the direction has to be read off the shape: a char[]/String[] is a container, a String is the
   * value. No collection reaches this seam today, so only the array shapes are classified.
   */
  private static boolean isContainer(Object value) {
    return value != null && value.getClass().isArray();
  }

  /**
   * Whether a seam parent carries base taint, in either of the base's two marking schemes.
   *
   * <p>A boxed primitive written into a container slot is marked in the base's NUMBER registry,
   * not in the value's own marks: {@code Taint.isTainted(Character/Integer)} answers false for a
   * character that came straight out of request text (the woven {@code charAt} registers the
   * character by its VALUE — there is no object to key a mark on). A castore advice passes the
   * element (a char) as this seam's {@code from}, so without the second check every container
   * WRITE step was dropped here (measured: path {@code KEEP -> CONTAINER_READ} for a char[] whose
   * every slot was written from the parameter).
   */
  private static boolean isTaintedParent(Object from) {
    return com.github.cc11001100.weavergirl.api.taint.Taint.isTainted(from)
        || com.github.cc11001100.weavergirl.api.taint.TaintPropagation.isTaintedNumber(from);
  }

  /**
   * The source labels the base holds for a value, whichever scheme marked it.
   *
   * <p>Both callers (this seam's mirror and any other reader of a parent's origin) need the labels
   * as strings; the number registry stores them as ranges, so it is walked here rather than at
   * each call site.
   */
  private static java.util.List<String> baseSources(Object value) {
    if (com.github.cc11001100.weavergirl.api.taint.TaintPropagation.isTaintedNumber(value)) {
      java.util.ArrayList<com.github.cc11001100.weavergirl.api.taint.TaintBridge.Range> ranges =
          com.github.cc11001100.weavergirl.api.taint.TaintPropagation.numberRanges(value);
      java.util.ArrayList<String> out = new java.util.ArrayList<String>();
      if (ranges != null) {
        for (com.github.cc11001100.weavergirl.api.taint.TaintBridge.Range range : ranges) {
          if (range.source != null && !out.contains(range.source)) {
            out.add(range.source);
          }
        }
      }
      return out;
    }
    return com.github.cc11001100.weavergirl.api.taint.Taint.sources(value);
  }

  /**
   * The trace for this thread, opening one on first use when the base has a request scope open.
   *
   * <p>The store's trace used to be opened only by the cross-service interceptor, so an ordinary
   * servlet request never had one: every {@code onPropagation} and {@code onSink} on it returned
   * immediately, and the flows that did get written were the cross-service ones alone. A thread
   * with a base scope is exactly a request being served (the servlet plugin opens it at entry), and
   * the first source tag is the request's first interesting moment, so the trace starts there.
   *
   * <p>Nothing closes a lazy trace at request end (the product has no request-exit hook), so the
   * trace records the base scope id it was opened under. When the same pool thread serves the next
   * request, its base scope id has changed: the previous trace is rolled up and reported then, so
   * no request's graph is kept alive between requests.
   *
   * <p>No base scope means no request: a pool worker between requests or startup traffic must not
   * grow the store, so this returns null and the caller drops the event.
   */
  private Trace traceForRequest() {
    if (!com.github.cc11001100.weavergirl.api.taint.Taint.hasScope()) {
      // No request scope: whatever trace this thread still holds belongs to a request that ended.
      // Rolling it up here keeps the pool thread from carrying a finished request's graph into
      // the next one (measured: a qtp thread kept refilling the store's cap with dead shapes).
      // Only a lazy trace is torn down here: an explicit begin()/end() pair (cross-service) owns
      // its own lifecycle and must survive between its calls.
      reapBorrowedScope();
      Trace current = state.get().trace;
      if (current != null && state.get().traceScope != null) {
        rollUpStaleTrace();
      }
      return current;
    }
    // Own trace, or the request's trace this thread inherited (borrowing its own store scope then).
    Trace found = requestTrace();
    if (found != null) {
      // A lazily opened trace remembers the base scope it was opened under. When this pooled
      // thread serves a NEW request, that scope is gone: rolling the old graph up here keeps a
      // finished request's shapes from filling the store's cap under the next one.
      Long openedUnder = state.get().traceScope;
      if (found == state.get().trace && openedUnder != null
          && scopeId() != 0L && openedUnder.longValue() != scopeId()) {
        rollUpStaleTrace();
      } else {
        return found;
      }
    }
    try {
      long scopeId = scopeId();
      if (scopeId == 0L) {
        return null;
      }
      if (!state.get().borrowed) {
        if (!Store.hasScope()) {
          Store.openScope();
        }
        Store.setValueCap(valueCap);
      }
      Trace opened = Store.beginTrace("request");
      state.get().trace = opened;
      state.get().traceScope = Long.valueOf(scopeId);
      // This thread now serves a request of its own; a chain slot left by the previous request
      // on this pooled thread must not answer for the next one.
      com.github.java.sec.openiast.api.PropagationChain.reset();
      if (!state.get().borrowed) {
        handOff(scopeId, opened);
        state.get().handedOff = Long.valueOf(scopeId);
      }
      return opened;
    } catch (Throwable ignored) {
      return null;
    }
  }

  /** The base's innermost scope id, or 0 when there is none (or an older base). */
  private static long scopeId() {
    return baseScopeId();
  }

  /** The trace the submitting thread recorded for {@code scopeId}, or null once it has died. */
  private static Trace handedOffTrace(long scopeId) {
    if (scopeId == 0L) {
      return null;
    }
    java.lang.ref.WeakReference<Trace> ref = handedOffTraces.get(Long.valueOf(scopeId));
    return ref == null ? null : ref.get();
  }

  /**
   * The base scope id an explicit {@code begin()} frame was opened under (null when none is open).
   *
   * <p>Kept apart from {@link #traceScope} on purpose: {@code traceScope} means "a lazily opened
   * trace", and it is also the switch that lets {@link #flushRequest} write incrementally. An
   * explicit frame reports once at {@code end()}, so it must not light that switch; but it still
   * has to withdraw its hand-off at the same end().
   */
  /** Rolls up the trace of a previous request still open on this thread, reporting its flows. */
  private void rollUpStaleTrace() {
    ThreadState ts = state.get();
    Trace stale = ts.trace;
    com.github.java.sec.openiast.api.PropagationChain.reset();
    ts.trace = null;
    Long staleScope = ts.traceScope;
    ts.traceScope = null;
    Long staleExplicit = ts.explicitScope;
    ts.explicitScope = null;
    if (staleScope != null) {
      // Its request ended without an exit hook; the hand-off must go with it or a worker of that
      // request would still resolve the reported trace.
      withdraw(staleScope.longValue());
    } else if (staleExplicit != null) {
      withdraw(staleExplicit.longValue());
    }
    if (stale == null) {
      return;
    }
    try {
      List<Flow> flows = stale.flows();
      report(stale, flows);
      Store.endTrace(stale);
    } catch (Throwable ignored) {
      // reporting a stale trace must never break a request
    }
  }

  /** A source rule tagged {@code value}. */
  void onSource(Object value, String label) {
    Trace current = traceForRequest();
    if (current == null || value == null) {
      return;
    }
    try {
      current.source(value, label);
    } catch (Throwable ignored) {
      // recording never breaks the source hook
    }
  }

  /** A propagator carried taint from {@code from} to {@code to}. */
  void onPropagate(Object from, Object to) {
    if (requestTrace() == null || from == null || to == null) {
      return;
    }
    try {
      Cell fromCell = Store.cellOf(from);
      if (fromCell != null) {
        Store.op(to, Op.keep(), fromCell, null);
      }
    } catch (Throwable ignored) {
      // recording never breaks the propagator
    }
  }

  /**
   * The base's propagation events, recorded as the store's own operator.
   *
   * <p>Before this seam existed the store only saw a source and a sink: every flow it reported was
   * one hop ({@code OpKind.KEEP}) between them, so a request that morphed a value a thousand times
   * produced a flow whose path was a single node. The base now reports each step of the chain, and
   * this maps it onto the store operator with the same geometry, so the derivation DAG is the
   * application's actual edit history.
   *
   * <p><b>Only a thread with an open trace records.</b> The observer is process-wide and its
   * events also arrive from startup traffic and pool workers that have no request trace; mapping
   * those would fill the store with nodes no request graph reaches (and grow past its cap on work
   * nobody asked about). A thread whose trace is open is exactly a request being served.
   *
   * <p>A {@code from} the store never tagged is mirrored first, from the base's own sources (the
   * same repair {@link #onSink} does). The two engines keep their own marks: the base's
   * {@code Taint.tag} on a source value does not create a store cell, and a product that only
   * listens on this seam would otherwise find every chain's first step anchored to nothing.
   */
  void onPropagation(
      com.github.cc11001100.weavergirl.api.taint.TaintBridge.OpKind op,
      Object from,
      Object result,
      int a,
      int b) {
    if (result == null) {
      return;
    }
    // Only a step whose parent already carries a base mark is interesting: everything else (class
    // names being concatenated at startup, log formatting, framework plumbing) is noise, and
    // opening a trace for it would keep a request's graph far past the request. This check also
    // means the trace is opened on the FIRST meaningful step of a request, not on a startup string.
    if (from == null) {
      // A multi-part derivation (format/join): record it only when a trace is already open for
      // this request (the thread's own, or the one its submitting thread handed off), since
      // there is no parent to test against.
      if (requestTrace() == null) {
        return;
      }
    } else if (!isTaintedParent(from)) {
      return;
    }
    Trace lazy = traceForRequest();
    if (lazy == null) {
      return;
    }
    if (from != null && Store.cellOf(from) == null) {
      // Mirror the base's marks onto the store so the step has a parent to attach to.
      try {
        java.util.List<String> sources = baseSources(from);
        for (String source : sources) {
          if (Store.cellOf(from) == null) {
            Store.tag(from, source);
          }
        }
      } catch (Throwable ignored) {
        // a failed mirror leaves from unanchored; the op below then attaches nothing
      }
    }
    try {
      switch (op) {
        case SUBSET:
          Store.subset(from, result, a, b);
          break;
        case TRIM:
          Store.trim(from, result, a, b);
          break;
        case APPEND:
          // The base's APPEND means "the result is the receiver with text appended" (concat builds
          // it from several parts, of which `from` is the value-carrying one). The store's
          // Op.concat(oldLength) is exactly that geometry; Store.append(old, result, appended,
          // offset) would need the appended text as its own tracked value, which the seam does not
          // carry, and passing `from` there produced a cell with no source (measured: APPEND,
          // sources=[]).
          Store.op(result, Op.concat(lengthOf(from)), Store.cellOf(from), null);
          break;
        case REPEAT:
          Store.op(result, Op.repeat(b, a, 0), Store.cellOf(from), null);
          break;
        case CASE:
          Store.caseChange(from, result);
          break;
        case FORMAT:
          Store.format(result, from);
          break;
        case DECODE:
          Store.decode(from, result);
          break;
        case ENCODE:
          Store.encode(from, result, "encoded");
          break;
        case INSERT:
          Store.insert(from, result, a, 0, null);
          break;
        case DELETE:
          Store.delete(from, result, a, b);
          break;
        case REPLACE:
          Store.replace(from, result, a, b, 0, null);
          break;
        case SPLIT:
          if (result instanceof Object[]) {
            Object[] pieces = (Object[]) result;
            for (Object piece : pieces) {
              Store.op(piece, Op.split(), Store.cellOf(from), null);
            }
          }
          break;
        case CONTAINER:
          // One seam kind covers both directions. A char[]/String[] has no length in the store
          // (lengthOf only knows CharSequence), so a slot write cannot be given geometry anyway;
          // the read back out is a String and gets the same whole-value inheritance. Which
          // direction this was is decided from the RESULT's shape: a container out of a value is
          // a write, a value out of a container is a read.
          if (isContainer(result)) {
            Cell previous = Store.cellOf(result);
            // One WRITE STEP per (container, source), not per slot. A container is filled slot by
            // slot — one seam event per castore — and a 10 KB char[] would otherwise grow a node
            // per character (~3.7 MB for one request), while an array has no geometry in the store
            // (lengthOf knows CharSequence only), so every one of those nodes would carry the same
            // answer. Covering a source once is the same bounded amplification the base applies to
            // a repeated append (REPEAT): the path answers "this value went into a container" without
            // growing with the text. A source not yet covered still gets its own step.
            java.util.List<String> parentSources = Store.sources(from);
            if (!parentSources.isEmpty() && previous != null
                && Store.sources(result).containsAll(parentSources)) {
              break;
            }
            // Chaining onto the container's existing cell keeps every step it ever took, oldest
            // first; a fresh cell per write would keep only the last one.
            if (previous != null && Store.cellOf(from) != null) {
              Store.op(result, Op.containerWrite(), previous, Store.cellOf(from));
            } else {
              Store.op(result, Op.containerWrite(), Store.cellOf(from), null);
            }
          } else {
            Store.op(result, Op.containerRead(), Store.cellOf(from), null);
          }
          break;
        case KEEP:
        default:
          Store.op(result, Op.keep(), Store.cellOf(from), null);
          break;
      }
    } catch (Throwable ignored) {
      // recording never breaks a propagation step the application already completed
    }
  }

  /** A sink rule saw a tainted value; a Flow is appended in O(1). */
  Flow onSink(String sinkKind, Object value) {
    Trace current = traceForRequest();
    if (current == null || value == null) {
      return null;
    }
    try {
      // The taint may have been applied by the base engine (Taint.tag), which the store does not
      // mirror. Materialise a store cell for the value from the base's current sources so the
      // trace can record it as a flow.
      if (Store.cellOf(value) == null) {
        java.util.List<String> sources = com.github.cc11001100.weavergirl.api.taint.Taint.sources(value);
        for (String source : sources) {
          Store.tag(value, source);
        }
      }
      return current.sink(sinkKind, value);
    } catch (Throwable ignored) {
      return null;
    }
  }

  /**
   * A sink the BASE engine fired (jdbc SQL, command execution): only the source label and the
   * rendered argument reach this point, not the original object. Materialise a store cell for the
   * argument tagged with that source and record the flow, so built-in sinks join the execution
   * subgraph alongside the product's own.
   */
  void onBaseFinding(String sourceLabel, String sinkKind, String argument, int start, int end) {
    Trace current = traceForRequest();
    if (current == null || argument == null || sourceLabel == null) {
      return;
    }
    try {
      // The base renders the argument as a fresh string; tag it with its source so the flow has
      // provenance, then record the sink. (The precise slice start/end is kept in the base finding;
      // the store flow carries source + sink + path, which is what the report needs.)
      if (Store.cellOf(argument) == null) {
        Store.tag(argument, sourceLabel);
      }
      Flow flow = current.sink(sinkKind, argument);
      // Publish the chain the flow just captured, keyed by the very tuple the base hands every
      // observer. The collector plugin runs next in this same emit and reads it, so the URL it
      // ships carries the same path the flow file wrote — one computation, two consumers. A hit
      // the trace already knew (the product's own sink reported it first through onSink) publishes
      // too: same provenance, and the collector still needs it. A hit with no flow at all clears
      // the slot, so an earlier emit's chain cannot answer for this one.
      com.github.java.sec.openiast.api.PropagationChain.record(
          sinkKind,
          sourceLabel,
          start,
          end,
          flow == null ? null : Provenance.format(flow.provenance()));
      // The base's own sinks (jdbc SQL, command execution) reach this point on the request thread;
      // flush here too so a request whose only sinks are the base's still writes its flows.
      flushRequest();
    } catch (Throwable ignored) {
      // recording never breaks the base finding path
    }
  }

  /**
   * Reports the flows recorded so far on this thread and drains them from the trace.
   *
   * <p>A request has no exit hook in this product, so its lazy trace is reported incrementally: a
   * sink that just fired is a natural boundary, and reporting there means the graph of a request
   * that never reaches another sink is still written. Draining makes the incremental report and the
   * final {@link #end()} disjoint, so nothing is written twice.
   */
  void flushRequest() {
    Trace current = requestTrace();
    if (current == null) {
      return;
    }
    // An explicit begin()/end() pair owns its report: it drains and reports at end(), so an
    // incremental flush in the middle would split one request's flows across two writes (measured:
    // a base-sink test got zero flows because the flush had already drained them).
    if (state.get().traceScope == null) {
      return;
    }
    try {
      List<Flow> drained = current.drainFlows();
      if (!drained.isEmpty()) {
        report(current, drained);
      }
    } catch (Throwable ignored) {
      // reporting is best effort; the request is already served
    }
  }

  /** Close the subgraph and return the flows it captured, youngest last. */
  List<Flow> end() {
    List<Flow> flows = new ArrayList<Flow>();
    Trace current = state.get().trace;
    state.get().trace = null;
    // Which base scope this frame was opened under: the lazy trace's (traceScope) or an explicit
    // begin()'s (explicitScope). Either way it is what has to stop naming this trace afterwards.
    Long closingScope = state.get().traceScope;
    Long explicit = state.get().explicitScope;
    if (current != null) {
      // drainFlows, not flows(): an incremental flush may already have written the earlier ones.
      flows.addAll(current.drainFlows());
      Store.endTrace(current);
      state.get().traceScope = null;
      state.get().explicitScope = null;
      if (closingScope != null) {
        // The request is over: a worker thread that inherited its base scope must not resolve to
        // this (now reported) trace, so the hand-off is withdrawn with it.
        withdraw(closingScope.longValue());
      } else if (explicit != null) {
        withdraw(explicit.longValue());
      }
      report(current, flows);
    }
    // A forward/include dispatches a second begin()/end() pair on the same thread while the outer
    // request is still running (the base's own taint scope nests for exactly this reason). Closing
    // the store scope at the INNER end would reset the outer request's shapes; only the outermost
    // end closes it, and the inner end restores the trace the outer request was recording into.
    java.util.ArrayDeque<Object> outerStack = state.get().outer;
    if (!outerStack.isEmpty()) {
      Object previous = outerStack.pop();
      if (!outerStack.isEmpty()) {
        // An INNER end: the dispatcher's lazy trace thread-locals belong to that frame and go with
        // it, but the OUTER request is still running and its hand-off must keep naming the outer
        // trace — withdrawing here would strand every worker the outer request spawns afterwards.
        if (previous == NO_TRACE) {
          state.get().trace = null;
        } else {
          state.get().trace = (Trace) previous;
          publishHandOff((Trace) previous);
        }
        state.get().traceScope = null;
        state.get().explicitScope = null;
        return flows;
      }
      if (previous == NO_TRACE) {
        state.get().trace = null;
      } else {
        state.get().trace = (Trace) previous;
      }
    }
    // The per-thread state stays with its engine instance (it holds no store data — only the
    // trace references just cleared and an empty deque), so it is not removed here: a later
    // request on this thread reuses the same record rather than allocating a new one.
    // The chain slot belongs to the request that just closed: the next request on this thread
    // must not read it.
    com.github.java.sec.openiast.api.PropagationChain.reset();
    try {
      Store.releaseScopeRoots();
      Store.closeScope();
    } catch (Throwable ignored) {
      // no scope was opened: nothing to release
    }
    return flows;
  }

  /** Append one JSON line per trace with its flows: the store-to-report hand-off, observable. */
  private void report(Trace trace, List<Flow> flows) {
    if (flowFile == null || flows.isEmpty()) {
      return;
    }
    // The request's identity, so a reader can join this line to the finding the collector wrote
    // for the same hit. Best effort: a worker or a request outside a span has neither id, and the
    // line still carries sink/source/path.
    String traceId = null;
    String spanId = null;
    try {
      com.github.cc11001100.weavergirl.api.tracing.SpanContext span =
          com.github.cc11001100.weavergirl.api.tracing.Tracer.getCurrentSpan();
      if (span != null) {
        traceId = span.getTraceId();
        spanId = span.getSpanId();
      }
    } catch (Throwable ignored) {
      // an older base without tracing: the flow line stays trace-id-free
    }
    try (Writer w = new BufferedWriter(new OutputStreamWriter(
        new FileOutputStream(flowFile, true), "UTF-8"))) {
      StringBuilder line = new StringBuilder();
      line.append("{\"trace\":\"").append(esc(trace.name())).append("\",");
      if (traceId != null) {
        line.append("\"traceId\":\"").append(esc(traceId)).append("\",");
      }
      if (spanId != null) {
        line.append("\"spanId\":\"").append(esc(spanId)).append("\",");
      }
      line.append("\"flows\":[");
      for (int i = 0; i < flows.size(); i++) {
        Flow f = flows.get(i);
        if (i > 0) {
          line.append(',');
        }
        line.append("{\"sink\":\"").append(esc(f.sinkKind())).append("\",\"sources\":[");
        List<String> src = f.sources();
        for (int j = 0; j < src.size(); j++) {
          if (j > 0) {
            line.append(',');
          }
          line.append('"').append(esc(src.get(j))).append('"');
        }
        line.append("],\"path\":\"").append(esc(Provenance.format(f.provenance()))).append("\"}");
      }
      line.append("]}");
      w.write(line.toString());
      w.write("\n");
    } catch (Throwable ignored) {
      // reporting must never break the request
    }
  }

  private static String esc(String s) {
    if (s == null) {
      return "";
    }
    return s.replace("\\", "\\\\").replace("\"", "\\\"");
  }

  GraphStats stats() {
    Trace current = requestTrace();
    return current == null ? new GraphStats(0, 0, 0, 0, 0) : current.subgraphStats();
  }

  Trace trace() {
    return requestTrace();
  }

  /**
   * The trace this thread records into, including one inherited from its submitting request.
   *
   * <p>Exposed for a worker that wants to attach work to the request explicitly; the runtime path
   * already finds it through {@link #requestTrace()} at every sink, so no application code has to
   * call this.
   */
  Trace traceForThread() {
    return requestTrace();
  }
}
