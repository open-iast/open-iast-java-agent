package com.github.java.sec.openiast.store;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * One taint flow inside an execution subgraph: a source-bearing shape reached a sink. It is the
 * "sub-link" a {@link Trace} collects — the unit a report talks about ("this request's q flowed to
 * a SQL sink through append+trim").
 *
 * <p>It holds the sink kind and the cell; sources, provenance and slices are derived lazily so a
 * flow costs almost nothing to record at the moment of the sink (a mark is hit many times).
 */
public final class Flow {

  private final String sinkKind;
  private final Cell cell;
  private final long atMs;
  private final Trace trace;
  /**
   * The source table the flow's cell was recorded under, captured at the sink.
   *
   * <p>Deliberately NOT always the trace's own table: a worker thread that inherited a request
   * records into a store scope of its own, so its cells' label ids belong to that scope's table.
   * The flow keeps the table that can render them, which is what keeps a cross-thread flow's
   * source labels correct after the worker's scope is gone.
   */
  private final SourceTable table;
  /** Source labels captured at the moment of the sink, so a flow survives the trace's close. */
  private final java.util.List<String> capturedSources;
  /** Provenance captured at the moment of the sink (cheap: a pointer + lazy list). */
  private final java.util.List<Provenance.Step> capturedProvenance;

  Flow(String sinkKind, Cell cell, long atMs, Trace trace) {
    this(sinkKind, cell, atMs, trace, trace == null ? null : trace.sources());
  }

  Flow(String sinkKind, Cell cell, long atMs, Trace trace, SourceTable table) {
    this.sinkKind = sinkKind;
    this.cell = cell;
    this.atMs = atMs;
    this.trace = trace;
    this.table = table == null ? (trace == null ? new SourceTable() : trace.sources()) : table;
    this.capturedSources = cell == null
        ? java.util.Collections.<String>emptyList()
        : java.util.Collections.unmodifiableList(cell.labels(this.table));
    this.capturedProvenance = cell == null
        ? java.util.Collections.<Provenance.Step>emptyList()
        : java.util.Collections.unmodifiableList(Provenance.of(cell, this.table, 256));
  }

  public String sinkKind() {
    return sinkKind;
  }

  public Cell cell() {
    return cell;
  }

  public long atMs() {
    return atMs;
  }

  public Trace trace() {
    return trace;
  }

  /** The source labels this flow carried, in order. */
  public List<String> sources() {
    return capturedSources;
  }

  /** The deformation path from the source to the sink (oldest input first). */
  public List<Provenance.Step> provenance() {
    return capturedProvenance;
  }

  /** The slices at the sink, computed on demand. */
  public List<Range> ranges() {
    if (cell == null) {
      return Collections.emptyList();
    }
    return Expander.expand(cell, table, trace == null ? 4096 : trace.maxDepth(),
        TaintGraph.MAX_SLICES);
  }

  /** A one-line rendering: {@code q -> sql via APPEND->TRIM}. */
  public String summary() {
    List<String> src = sources();
    String path = Provenance.format(provenance());
    return (src.isEmpty() ? "?" : String.join(",", src)) + " -> " + sinkKind
        + (path.isEmpty() ? "" : " via " + path);
  }

  @Override
  public String toString() {
    return "Flow{" + summary() + "}";
  }
}
