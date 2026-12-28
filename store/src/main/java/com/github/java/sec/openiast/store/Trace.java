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
  /**
   * Every flow this trace ever recorded, drained or not, keyed by {@code (cell, sink kind,
   * sources)}.
   *
   * <p>{@link #drainFlows()} empties {@link #flows} for the reporter, but deduplication must not
   * depend on what has not been written yet: a value that hit a sink, was flushed, and then hits
   * the same sink again in the same request (the product's interceptor and the base listener both
   * observe one hit, with a flush in between) is one flow. Measured on the demo: the xss flow was
   * written twice for one {@code /greet} request. The map is what the pending list cannot be —
   * it is the request's whole sink history, and it dies with the trace.
   */
  private final java.util.Map<FlowKey, Flow> recorded =
      new java.util.LinkedHashMap<FlowKey, Flow>();
  /**
   * The most sink hits one trace remembers for deduplication. The base's own set caps at 4096 per
   * request; matching it bounds what a pathological request can retain after its flows are
   * drained, and a repeat beyond the cap only means one extra report, never a lost one.
   */
  private static final int MAX_RECORDED_KEYS = 4096;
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
    // Bind the flow to the source table of the scope that RECORDED it, not blindly to this trace's
    // scope. A worker thread that inherited a request (Taint.wrap) writes its cells into a store
    // scope of its own; the ids inside those cells are that scope's, and rendering them through the
    // request's table would name another source or none at all. On the request thread the two are
    // the same table object, so this is a no-op there.
    SourceTable table = Store.currentSources();
    if (table == null) {
      table = sourceTable;
    }
    // One flow per (sink kind, source set, value): a product sink and the base listener both
    // observe the same hit, and a loop hitting the same sink is one vulnerability, not N.
    java.util.List<String> sources = cell.labels(table);
    FlowKey key = new FlowKey(cell, sinkKind, sources);
    Flow known = recorded.get(key);
    if (known != null) {
      return known;
    }
    Flow flow = new Flow(sinkKind, cell, System.currentTimeMillis(), this, table);
    recorded.put(key, flow);
    if (recorded.size() > MAX_RECORDED_KEYS) {
      // A very long request must not grow its sink history without limit; the oldest entries are
      // the ones least likely to repeat, and dropping them only risks one duplicate line.
      java.util.Iterator<FlowKey> it = recorded.keySet().iterator();
      if (it.hasNext()) {
        it.next();
        it.remove();
      }
    }
    flows.add(flow);
    return flow;
  }

  /** Identity of one sink hit: the cell, the sink kind, and the source set it carried. */
  private static final class FlowKey {
    private final Cell cell;
    private final String sinkKind;
    private final java.util.List<String> sources;
    private final int hash;

    FlowKey(Cell cell, String sinkKind, java.util.List<String> sources) {
      this.cell = cell;
      this.sinkKind = sinkKind;
      this.sources = sources;
      int h = System.identityHashCode(cell);
      h = h * 31 + (sinkKind == null ? 0 : sinkKind.hashCode());
      h = h * 31 + sources.hashCode();
      this.hash = h;
    }

    @Override
    public int hashCode() {
      return hash;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof FlowKey)) {
        return false;
      }
      FlowKey that = (FlowKey) other;
      return cell == that.cell
          && (sinkKind == null ? that.sinkKind == null : sinkKind.equals(that.sinkKind))
          && sources.equals(that.sources);
    }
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
