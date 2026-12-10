package com.github.java.sec.openiast.core;

import com.github.java.sec.openiast.store.Cell;
import com.github.java.sec.openiast.store.Flow;
import com.github.java.sec.openiast.store.GraphStats;
import com.github.java.sec.openiast.store.Op;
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
  /** Optional JSONL of traces/flows: evidence of the store->report hand-off. */
  private final File flowFile;

  /**
   * The trace of the request running on <em>this</em> thread.
   *
   * <p>The store's scope is per thread ({@code Store.CURRENT}), so the trace bound to it must be
   * too. As one shared instance field, two concurrent requests overwrote each other: request A's
   * {@code begin()} replaced the trace B was recording into, A's {@code end()} closed B's trace
   * and wrote B's flows under A's name, and whichever request finished second closed a scope that
   * was no longer its own. Measured on the taint bench under concurrent load: 3316 of 47816 traces
   * carried flows from two different requests. A per-thread value keeps {@code begin}/{@code end}
   * pairs to their own request.
   */
  private final ThreadLocal<Trace> trace = new ThreadLocal<Trace>();

  StoreEngine(boolean enabled, int checkpointBudget, File flowFile) {
    this.enabled = enabled;
    this.checkpointBudget = checkpointBudget;
    this.flowFile = flowFile;
  }

  void install() {
    CURRENT = this;
  }

  static void uninstall() {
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
    if (!Store.hasScope()) {
      Store.openScope();
    }
    if (checkpointBudget > 0) {
      Store.setCheckpointPolicy(checkpointBudget);
    }
    trace.set(Store.beginTrace(name));
  }

  /** A source rule tagged {@code value}. */
  void onSource(Object value, String label) {
    Trace current = trace.get();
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
    if (trace.get() == null || from == null || to == null) {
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

  /** A sink rule saw a tainted value; a Flow is appended in O(1). */
  Flow onSink(String sinkKind, Object value) {
    Trace current = trace.get();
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
    Trace current = trace.get();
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
      current.sink(sinkKind, argument);
    } catch (Throwable ignored) {
      // recording never breaks the base finding path
    }
  }

  /** Close the subgraph and return the flows it captured, youngest last. */
  List<Flow> end() {
    List<Flow> flows = new ArrayList<Flow>();
    Trace current = trace.get();
    trace.remove();
    if (current != null) {
      flows.addAll(current.flows());
      Store.endTrace(current);
      report(current, flows);
    }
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
    try (Writer w = new BufferedWriter(new OutputStreamWriter(
        new FileOutputStream(flowFile, true), "UTF-8"))) {
      StringBuilder line = new StringBuilder();
      line.append("{\"trace\":\"").append(esc(trace.name())).append("\",\"flows\":[");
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
        line.append("],\"path\":\"").append(esc(com.github.java.sec.openiast.store.Provenance.format(f.provenance()))).append("\"}");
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
    Trace current = trace.get();
    return current == null ? new GraphStats(0, 0, 0, 0, 0) : current.subgraphStats();
  }

  Trace trace() {
    return trace.get();
  }
}
