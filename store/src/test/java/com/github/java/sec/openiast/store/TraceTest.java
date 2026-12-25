package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** An execution subgraph: one interface call, several taint flows from source to sink. */
class TraceTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  @Test
  void oneExecutionWithTwoFlowsIsOneSubgraph() {
    Trace trace = Store.beginTrace("GET /search");
    // Two request inputs in this one execution.
    String q = "1 OR 1=1";
    trace.source(q, "http.parameter:q");
    String name = "<script>";
    trace.source(name, "http.parameter:name");

    // q -> a SQL statement -> SQL sink.
    String sql = "SELECT * FROM t WHERE id = " + q;
    Store.append(q, sql, q, "SELECT * FROM t WHERE id = ".length());
    trace.sink("sql", sql);

    // name -> a response text -> XSS sink.
    String page = "hello, " + name;
    Store.append(name, page, name, "hello, ".length());
    trace.sink("xss", page);

    assertEquals(2, trace.flows().size());
    assertEquals(1, trace.flowsFor("sql").size());
    assertEquals(1, trace.flowsFor("xss").size());

    Flow sqlFlow = trace.flowsFor("sql").get(0);
    assertTrue(sqlFlow.summary().contains("http.parameter:q"), sqlFlow.summary());
    assertTrue(sqlFlow.summary().contains("sql"), sqlFlow.summary());
    assertFalse(sqlFlow.ranges().isEmpty());
    Store.endTrace(trace);
  }

  @Test
  void sinkRecordingIsCheapAndProvenanceIsLazy() {
    Trace trace = Store.beginTrace("t");
    String q = "x";
    trace.source(q, "q");
    long t0 = System.nanoTime();
    for (int i = 0; i < 5000; i++) {
      trace.sink("sql", q); // many hits of the same value (a loop calling a sink)
    }
    long t1 = System.nanoTime();
    double perOp = (t1 - t0) / 1e6 / 5000.0;
    System.out.printf("[perf] sink record %.3f ms/call%n", perOp);
    assertTrue(perOp < 0.05, "sink recording is O(1), was " + perOp + "ms");
    // One flow per (sink, source set, value): a loop hitting the same sink is one vulnerability.
    assertEquals(1, trace.flows().size(), "repeated hits of one value+source collapse to one flow");
    Store.endTrace(trace);
  }

  @Test
  void theSubgraphCanBeExportedAndReplayed() {
    Trace trace = Store.beginTrace("export");
    String prefix = "id=";
    String q = "abc";
    trace.source(q, "q");
    String full = prefix + q;
    Store.append(prefix, full, q, prefix.length());
    byte[] payload = trace.export(full);
    assertTrue(payload.length > 0);

    Store.closeScope();
    Store.openScope();
    GraphCodec.Graph g = GraphCodec.decode(payload);
    assertNotNull(g.root);
    List<Range> ranges = Expander.expand(g.root, g.table, 4096, TaintGraph.MAX_SLICES);
    assertEquals("[3,6)", render(ranges));
  }

  @Test
  void endTraceCloseLeavesTheFlowsReadable() {
    Trace trace = Store.beginTrace("close");
    String q = "v";
    trace.source(q, "q");
    trace.sink("sql", q);
    Store.endTrace(trace);
    assertTrue(trace.ended());
    assertNotNull(trace.endMs());
    assertEquals(1, trace.flows().size());
    assertNull(Store.trace(), "no trace is recording after end");
  }

  @Test
  void aRepeatAfterAFlushIsStillOneFlow() {
    // The demo's xss path: the product's sink interceptor records the hit, flushes the pending
    // flows to disk, and then the base listener records the same hit. Deduplication must know the
    // request's whole sink history, not only what has not been reported yet — measured before the
    // fix as the /greet flow written twice for one request.
    Trace trace = Store.beginTrace("GET /greet");
    String name = "<script>";
    trace.source(name, "http.parameter:name");
    String page = "hello, " + name;
    Store.append(name, page, name, "hello, ".length());
    trace.sink("xss", page);
    List<Flow> first = trace.drainFlows();
    assertEquals(1, first.size(), "first writer takes the flow");
    assertTrue(trace.flows().isEmpty(), "the pending list is drained");
    Flow repeat = trace.sink("xss", page);
    assertEquals(first.get(0), repeat, "the second observer's hit is the same flow");
    assertTrue(trace.flows().isEmpty(), "a duplicate is not re-queued for a second write");
    Store.endTrace(trace);
  }

  @Test
  void twoTracesInOneScopeAreIsolated() {
    Trace a = Store.beginTrace("a");
    String q = "q";
    a.source(q, "q");
    a.sink("sql", q);
    Store.endTrace(a);
    Trace b = Store.beginTrace("b");
    String w = "w";
    b.source(w, "w");
    b.sink("xss", w);
    Store.endTrace(b);
    assertEquals(1, a.flows().size());
    assertEquals(1, b.flows().size());
    assertEquals("sql", a.flows().get(0).sinkKind());
    assertEquals("xss", b.flows().get(0).sinkKind());
  }

  private static String render(List<Range> rs) {
    StringBuilder out = new StringBuilder();
    for (Range r : rs) {
      out.append('[').append(r.getStart()).append(',').append(r.getEnd()).append(')');
    }
    return out.toString();
  }
}
