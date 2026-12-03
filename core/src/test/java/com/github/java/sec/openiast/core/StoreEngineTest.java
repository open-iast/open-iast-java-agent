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
  void traceIsObservable() {
    engine.begin("t");
    assertNotNull(engine.trace());
    assertNotNull(engine.stats());
    engine.end();
  }
}
