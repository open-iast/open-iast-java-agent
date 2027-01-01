package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.java.sec.openiast.store.Flow;
import com.github.java.sec.openiast.store.Store;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Upper engine <-> lower store: a request is a Trace; source/propagate/sink feed it. */
class StoreEngineTest {

  private StoreEngine engine;

  @BeforeEach
  void setUp() {
    engine = new StoreEngine(true, 0, null);
    engine.install();
  }

  @AfterEach
  void tearDown() {
    StoreEngine.uninstall();
    engine.end();
  }

  @Test
  void sourceToSinkProducesAFlow() {
    engine.begin("GET /search");
    String q = "1 OR 1=1";
    engine.onSource(q, "http.parameter:q");
    String sql = "SELECT * FROM t WHERE id = " + q;
    Store.append(q, sql, q, "SELECT * FROM t WHERE id = ".length());
    engine.onSink("sql", sql);

    List<Flow> flows = engine.end();
    assertEquals(1, flows.size());
    assertEquals("sql", flows.get(0).sinkKind());
    assertTrue(flows.get(0).sources().contains("http.parameter:q"));
    assertFalse(flows.get(0).ranges().isEmpty());
  }

  @Test
  void propagateRecordsTheDerivation() {
    engine.begin("t");
    String q = "x";
    engine.onSource(q, "q");
    String dto = new String(q);
    engine.onPropagate(q, dto);
    engine.onSink("template", dto);
    assertEquals(1, engine.end().size());
  }

  @Test
  void noSourceMeansNoFlow() {
    engine.begin("clean");
    engine.onSink("sql", "safe");
    assertTrue(engine.end().isEmpty());
  }

  @Test
  void twoFlowsPerRequest() {
    engine.begin("m");
    String a = "a";
    engine.onSource(a, "http.parameter:a");
    String s1 = "id=" + a;
    Store.append(a, s1, a, 3);
    engine.onSink("sql", s1);
    String b = "b";
    engine.onSource(b, "http.parameter:b");
    String s2 = "hi " + b;
    Store.append(b, s2, b, 3);
    engine.onSink("xss", s2);
    assertEquals(2, engine.end().size());
  }

  @Test
  void endClosesTheScope() {
    engine.begin("t");
    engine.onSource("v", "q");
    engine.end();
    assertFalse(Store.hasScope());
  }

  @Test
  void flowsAreReportedToAFile() throws Exception {
    java.io.File f = java.io.File.createTempFile("flows", ".jsonl");
    f.deleteOnExit();
    StoreEngine e = new StoreEngine(true, 0, f);
    e.install();
    e.begin("GET /greet");
    String name = "<script>";
    e.onSource(name, "http.parameter:name");
    String page = "hello, " + name;
    Store.append(name, page, name, "hello, ".length());
    e.onSink("xss", page);
    e.end();
    String content = new String(java.nio.file.Files.readAllBytes(f.toPath()), "UTF-8");
    assertTrue(content.contains("\"sink\":\"xss\""), content);
    assertTrue(content.contains("http.parameter:name"), content);
  }

  @Test
  void theFlowFileCarriesTheSameChainTheSeamPublishes() throws Exception {
    java.io.File f = java.io.File.createTempFile("chain", ".jsonl");
    f.deleteOnExit();
    StoreEngine e = new StoreEngine(true, 0, f);
    e.install();
    e.begin("GET /greet");
    String name = "<script>";
    e.onSource(name, "http.parameter:name");
    String head = "<h1>";
    String page = head + name + "</h1>";
    // Record the real deformation the collector will ship: `name` was appended into `page` at the
    // head's offset, so the flow's chain is KEEP -> APPEND rather than a bare KEEP.
    Store.append(name, page, name, head.length());
    e.onSink("xss", page);
    // The base's emit hands every observer one tuple per tainted slice; drive the same entry.
    e.onBaseFinding("http.parameter:name", "xss", page, head.length(), head.length() + name.length());
    String seamed = com.github.java.sec.openiast.api.PropagationChain.pathFor(
        "xss", "http.parameter:name", head.length(), head.length() + name.length());
    e.end();
    String content = new String(java.nio.file.Files.readAllBytes(f.toPath()), "UTF-8");
    // The flow file's "path" and the seam must be one string: they come from one computation.
    assertNotNull(seamed, content);
    assertTrue(content.contains("\"path\":\"" + seamed + "\""), content);
  }

  @Test
  void aBaseSinkJoinsTheSubgraph() {
    engine.begin("GET /search");
    // The base jdbc sink: only the rendered argument and its source label reach this point.
    engine.onBaseFinding("http.parameter:q", "sql", "SELECT * FROM t WHERE id = '1'", 0, 32);
    List<Flow> flows = engine.end();
    assertEquals(1, flows.size());
    assertEquals("sql", flows.get(0).sinkKind());
    assertTrue(flows.get(0).sources().contains("http.parameter:q"));
  }

  @Test
  void theRecordedFlowAlsoPublishesItsChain() {
    engine.begin("GET /search");
    String argument = "SELECT * FROM t WHERE id = '1'";
    engine.onBaseFinding("http.parameter:q", "sql", argument, 0, argument.length());
    // The collector plugin reads the chain off this exact slice in the same emit; the value it gets
    // must be the one the flow file writes, or the console would show a path the local report
    // contradicts. Read before end(): the slot belongs to this request and is dropped when it closes.
    String seamed = com.github.java.sec.openiast.api.PropagationChain.pathFor(
        "sql", "http.parameter:q", 0, argument.length());
    List<Flow> flows = engine.end();
    assertEquals(1, flows.size());
    assertEquals(
        com.github.java.sec.openiast.store.Provenance.format(flows.get(0).provenance()), seamed);
    assertEquals("KEEP", seamed);
  }

  @Test
  void aChainDoesNotOutliveTheRequestThatRecordedIt() {
    engine.begin("one");
    String argument = "SELECT * FROM t WHERE id = '1'";
    engine.onBaseFinding("http.parameter:q", "sql", argument, 0, argument.length());
    engine.end();
    // Same pooled thread, next request: a chain left in the slot would name a source this request
    // never had.
    org.junit.jupiter.api.Assertions.assertNull(
        com.github.java.sec.openiast.api.PropagationChain.pathFor(
            "sql", "http.parameter:q", 0, argument.length()));
  }

  @Test
  void traceIsObservable() {
    engine.begin("t");
    assertNotNull(engine.trace());
    assertNotNull(engine.stats());
    engine.end();
  }

  /**
   * Two requests on two threads must not share a trace. Each records its own flows, and each
   * {@code end()} closes only its own subgraph: before the trace became per-thread, the second
   * {@code begin()} overwrote the first's trace and the second {@code end()} wrote both requests'
   * flows under one name (measured: 3316 of 47816 bench traces carried a foreign request's flows).
   */
  @Test
  void concurrentRequestsKeepTheirOwnTrace() throws Exception {
    java.io.File f = java.io.File.createTempFile("concurrent-flows", ".jsonl");
    f.deleteOnExit();
    final StoreEngine shared = new StoreEngine(true, 0, f);
    shared.install();

    final int requests = 4;
    final int perRequest = 400;
    final java.util.List<String> written = java.util.Collections.synchronizedList(
        new java.util.ArrayList<String>());
    final java.util.concurrent.CountDownLatch ready =
        new java.util.concurrent.CountDownLatch(requests);
    final java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
    Thread[] workers = new Thread[requests];
    for (int i = 0; i < requests; i++) {
      final int id = i;
      workers[i] = new Thread(new Runnable() {
        @Override
        public void run() {
          try {
            shared.begin("GET /request-" + id);
            ready.countDown();
            go.await();
            // Interleave: every request keeps tagging and sinking for a while, so a shared
            // trace would collect another thread's values.
            for (int n = 0; n < perRequest; n++) {
              String value = "value-" + n;
              shared.onSource(value, "http.parameter:q" + id);
              shared.onSink("sql", value);
              Thread.sleep(0, 20000);
            }
            List<Flow> flows = shared.end();
            for (Flow flow : flows) {
              written.add("request-" + id + " -> " + flow.sources());
            }
          } catch (Throwable t) {
            written.add("request-" + id + " FAILED: " + t);
          }
        }
      }, "request-" + id);
      workers[i].start();
    }
    ready.await();
    go.countDown();
    for (Thread worker : workers) {
      worker.join(30000);
    }

    // Every trace line names one request, and that line only carries that request's labels.
    String content = new String(java.nio.file.Files.readAllBytes(f.toPath()), "UTF-8");
    for (String line : content.split("\n")) {
      if (line.trim().isEmpty()) {
        continue;
      }
      String requestName = null;
      for (int id = 0; id < requests; id++) {
        if (line.contains("\"trace\":\"GET /request-" + id + "\"")) {
          requestName = "" + id;
        }
      }
      assertNotNull(requestName, "every trace names exactly one request: " + line);
      for (int other = 0; other < requests; other++) {
        if (other != Integer.parseInt(requestName)) {
          assertFalse(line.contains("q" + other + "\""),
              "trace of request " + requestName + " carries request " + other + "'s source: "
                  + line);
        }
      }
    }
    // And no request ended with another's scope: each reported a non-empty set of its own flows.
    for (int id = 0; id < requests; id++) {
      boolean sawOwn = false;
      for (String note : written) {
        if (note.startsWith("request-" + id + " ->") && note.contains("q" + id)) {
          sawOwn = true;
        }
      }
      assertTrue(sawOwn, "request " + id + " reported its own flows: " + written);
      assertFalse(content.contains("FAILED"), content);
    }
  }
}
