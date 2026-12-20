package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The store's stress boundaries: what happens at the deep/wide/large end, and whether a report
 * path can fail a request instead of degrading.
 */
class BoundaryTest {

  @BeforeEach
  void open() {
    Store.openScope();
    Store.setValueCap(0);
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  /**
   * The recursion in {@code Expander} is deep (one frame per chain level). A request thread whose
   * stack is already partly used must still get slices, not a StackOverflowError.
   */
  @Test
  void expansionFromADeepCallerDegradesToWholeValueInsteadOfThrowing() {
    String q = "abc";
    Store.tag(q, "http.parameter:q");
    String cur = q;
    for (int i = 0; i < 20000; i++) {
      String next = cur + "x";
      Store.append(cur, next, "x", cur.length());
      cur = next;
    }
    final String sink = cur;
    // Burn most of the stack, the way a framework dispatch does, then ask for the slices.
    try {
      deeply(0, sink);
    } catch (Throwable t) {
      assertEquals("deepFn", t.getMessage(), "the expansion must not be what throws: " + t);
    }
  }

  private static void deeply(int k, String sink) {
    if (k < 400) {
      deeply(k + 1, sink);
      return;
    }
    java.util.List<Range> slices = Store.ranges(sink); // must not throw even at the edge
    assertNotNull(slices);
    assertTrue(slices.size() >= 1 && slices.size() <= TaintGraph.MAX_SLICES, "slices=" + slices.size());
  }

  @Test
  void theCellPoolCountIsO1() {
    // A write's high-water stat asks CellPool.size(); it must not scan the weak list per write.
    for (int i = 0; i < 100000; i++) {
      Store.tag("v" + i, "p" + (i & 63));
    }
    long t = System.nanoTime();
    for (int i = 0; i < 100000; i++) {
      Store.graphStats();
    }
    double perOp = (System.nanoTime() - t) / 1e6 / 100000.0;
    assertTrue(perOp < 0.005, "graphStats stays sub-5µs at 100k cells, was " + perOp + "ms");
  }

  @Test
  void closeScopeDropsTheLeakProbeSoAPooledThreadStartsClean() {
    for (int i = 0; i < 50000; i++) {
      Store.tag("v" + i, "p");
    }
    assertTrue(Store.aliveCells() >= 1, "the pool holds this request's shapes");
    assertTrue(Store.trackedValues() >= 50000, "every value was tracked");
    Store.closeScope();
    Store.openScope();
    assertEquals(0, Store.aliveCells(), "the next request starts with an empty pool");
  }

  @Test
  void provenanceKeepsTheNewestSteps() {
    String cur = "a";
    Store.tag(cur, "p");
    for (int i = 0; i < 400; i++) {
      String next = cur + "x";
      Store.append(cur, next, "x", cur.length());
      cur = next;
    }
    java.util.List<Provenance.Step> steps = Store.provenance(cur);
    assertEquals(256, steps.size(), "the budget is 256 steps (Store.provenance)");
    // Oldest-first: the window is the newest 256 steps, so it ends at depth 0 (the sink's own op)
    // and starts at depth 255 — not at the source 400 levels down.
    assertEquals(0, steps.get(steps.size() - 1).getDepth(), "most recent step is the sink's own");
    assertEquals(255, steps.get(0).getDepth(), "oldest kept step is one budget back");
  }
}
