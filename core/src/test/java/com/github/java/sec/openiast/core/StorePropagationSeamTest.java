package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.cc11001100.weavergirl.api.taint.TaintBridge;
import com.github.cc11001100.weavergirl.api.taint.TaintPropagation;
import com.github.java.sec.openiast.store.Flow;
import com.github.java.sec.openiast.store.Store;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The propagation seam: the base's per-step events become the store's operators, so a flow's
 * provenance is the application's actual edit chain rather than a single KEEP hop.
 */
class StorePropagationSeamTest {

  private StoreEngine engine;

  @BeforeEach
  void setUp() {
    engine = new StoreEngine(true, 0, null);
    engine.install();
    assertTrue(
        TaintBridge.hasPropagationObservers(),
        "install() must register the engine on the base's propagation seam");
  }

  @AfterEach
  void tearDown() {
    StoreEngine.uninstall();
    assertFalse(
        TaintBridge.hasPropagationObservers(), "uninstall() must detach the seam again");
  }

  @Test
  void aDeformationChainShowsTheWholePathAtTheSink() {
    engine.begin("GET /search");
    String q = new String("1 OR 1=1");
    // Both engines must know the source: the base's tag is what a woven source advice writes, and
    // onSource mirrors it into the store's trace.
    Taint.openScope();
    Taint.tag(q, "http.parameter:q");
    engine.onSource(q, "http.parameter:q");

    // Two real deformation steps, each driven through the base helper exactly as a woven advice
    // drives it. A substring followed by a concat is the shape "the request value becomes a SQL
    // statement", which is the one whose path was previously a single KEEP.
    String sub = new String(q);
    TaintPropagation.propagateSubstring(sub, q, 0, q.length());
    String sql = "SELECT * FROM t WHERE id = '" + sub + "'";
    TaintPropagation.propagateConcat(sql, "SELECT * FROM t WHERE id = '", sub, "'");

    assertTrue(Store.cellOf(sql).isTainted(), "the statement's cell carries the source");
    engine.onSink("sql", sql);
    List<Flow> flows = engine.end();
    Taint.closeScope();

    assertEquals(1, flows.size(), "one flow");
    String path = com.github.java.sec.openiast.store.Provenance.format(flows.get(0).provenance());
    assertNotNull(path);
    assertFalse(path.isEmpty(), "the path is recorded");
    assertTrue(
        path.contains("CONCAT") || path.contains("APPEND"),
        "the path names the concatenation step, not a bare KEEP: " + path);
  }

  @Test
  void aStepFromAnUntrackedValueIsNotReported() {
    engine.begin("t");
    // No onSource for "clean": the seam must not invent a store node for a value the store never
    // tagged, and must not throw doing it.
    String from = "clean value";
    String result = new String(from);
    engine.onPropagation(TaintBridge.OpKind.SUBSET, from, result, 0, 5);
    engine.end();
  }

  @Test
  void noOpenTraceMeansNoRecording() {
    // A propagation outside a request (startup traffic, a pool worker with no trace): the seam
    // must drop it rather than grow the store for work no request graph reaches.
    String from = new String("x");
    String result = new String(from);
    int before = Store.graphStats().liveCells();
    engine.onPropagation(TaintBridge.OpKind.APPEND, from, result, 0, 0);
    assertEquals(before, Store.graphStats().liveCells(), "nothing was recorded without a trace");
  }
}
