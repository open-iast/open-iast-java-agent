package com.github.java.sec.openiast.store;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * One execution subgraph: everything taint-wise that happened during one interface call (an HTTP
 * request, a job, a callback). The engine treats the running program as a huge directed graph; a
 * trace is the piece of it that this call carved out — its values, their shapes, and the flows from
 * source to sink.
 *
 * <p>A trace is a named handle onto the current {@link Store}'s scope, not a second store; it
 * shares the scope's cells, sources and roots, and adds only: an id, request metadata, the list of
 * {@link Flow}s that hit a sink, and observability (node/edge/root counts). It can checkpoint its
 * own subgraph and export it via {@link GraphCodec}.
 */
public final class Trace {

  private final long id;
  private final String name;
  private final long startMs;
  private final List<Flow> flows = new ArrayList<Flow>();
  private volatile boolean ended;
  private Store.Scope scope;
  /** Retained after close so flows' lazy slices/labels still resolve. */
  private final SourceTable sourceTable;

  Trace(long id, String name, Store.Scope scope) {
    this.id = id;
    this.name = name == null ? "trace-" + id : name;
    this.startMs = System.currentTimeMillis();
    this.scope = scope;
    this.sourceTable = scope == null ? new SourceTable() : scope.sources;
  }

  public long id() {
    return id;
  }

  public String name() {
    return name;
  }

  public long startMs() {
    return startMs;
  }

  public long endMs() {
    return ended ? endTime : System.currentTimeMillis();
  }

  private long endTime;

  public boolean ended() {
    return ended;
  }

  SourceTable sources() {
    return sourceTable;
  }

  int maxDepth() {
    return scope == null ? 4096 : scope.maxDepth;
  }

  /** Record a source value in this execution; the value becomes a root and a flow origin. */
  public Cell source(Object value, String label) {
    Cell cell = Store.tag(value, label);
    return cell;
  }

  /**
   * Record that a value reached a sink: a {@link Flow} is appended in O(1). The slices/provenance
   * are computed later, only if a report asks.
   */
  public Flow sink(String sinkKind, Object value) {
    Cell cell = Store.cellOf(value);
    if (cell == null || !cell.isTainted()) {
      return null; // a value with no source is not a flow from source to sink
    }
    // One flow per (sink kind, source set, value): a product sink and the base listener both
    // observe the same hit, and a loop hitting the same sink is one vulnerability, not N.
    java.util.List<String> sources = cell.labels(sourceTable);
    for (Flow existing : flows) {
      if (existing.cell() == cell && existing.sinkKind().equals(sinkKind)
          && existing.sources().equals(sources)) {
        return existing;
      }
    }
    Flow flow = new Flow(sinkKind, cell, System.currentTimeMillis(), this);
    flows.add(flow);
    return flow;
  }

  /** The flows recorded so far, oldest first. */
  public List<Flow> flows() {
    return Collections.unmodifiableList(new ArrayList<Flow>(flows));
  }

  /**
   * Takes every flow recorded so far and clears the list, oldest first.
   *
   * <p>A request reports its flows as it reaches sinks and the tail again when the request ends;
   * draining makes those two writers disjoint, so a sink already reported is never written twice
   * and the trace does not have to be closed before a partial report. The dedupe in {@link
   * #sink} still applies to the flows that remain.
   */
  public List<Flow> drainFlows() {
    if (flows.isEmpty()) {
      return java.util.Collections.emptyList();
    }
    List<Flow> drained = new ArrayList<Flow>(flows);
    flows.clear();
    return drained;
  }

  /** Flows that hit a given sink kind. */
  public List<Flow> flowsFor(String sinkKind) {
    List<Flow> out = new ArrayList<Flow>();
    for (Flow f : flows) {
      if (sinkKind == null ? f.sinkKind() == null : sinkKind.equals(f.sinkKind())) {
        out.add(f);
      }
    }
    return out;
  }

  /** Node/edge/root counts of this subgraph (a snapshot; no full traversal for counts we track). */
  public GraphStats subgraphStats() {
    return Store.graphStats();
  }

  /** Run a GC checkpoint over this subgraph (reclaims what this trace's roots cannot reach). */
  public int checkpoint() {
    return Store.checkpoint();
  }

  /** Serialize this execution subgraph from a value's cell, for a cross-process hand-off. */
  public byte[] export(Object value) {
    Cell cell = Store.cellOf(value);
    return cell == null ? new byte[0] : GraphCodec.encode(cell, sources());
  }

  /** Close the trace: record its end time; it stays readable. The scope life is owned by Store. */
  void close() {
    this.endTime = System.currentTimeMillis();
    this.ended = true;
    this.scope = null;
  }

  @Override
  public String toString() {
    return "Trace{" + name + ", flows=" + flows.size() + "}";
  }
}
