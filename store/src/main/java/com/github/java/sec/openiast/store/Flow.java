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
  /** Source labels captured at the moment of the sink, so a flow survives the trace's close. */
  private final java.util.List<String> capturedSources;
  /** Provenance captured at the moment of the sink (cheap: a pointer + lazy list). */
  private final java.util.List<Provenance.Step> capturedProvenance;

  Flow(String sinkKind, Cell cell, long atMs, Trace trace) {
    this.sinkKind = sinkKind;
    this.cell = cell;
    this.atMs = atMs;
    this.trace = trace;
    this.capturedSources = cell == null ? java.util.Collections.<String>emptyList()
        : java.util.Collections.unmodifiableList(cell.labels(trace.sources()));
    this.capturedProvenance = cell == null ? java.util.Collections.<Provenance.Step>emptyList()
        : java.util.Collections.unmodifiableList(Provenance.of(cell, trace.sources(), 256));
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
    if (cell == null || trace == null) {
      return Collections.emptyList();
    }
    return Expander.expand(cell, trace.sources(), trace.maxDepth(), TaintGraph.MAX_SLICES);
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
