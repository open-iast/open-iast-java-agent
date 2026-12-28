package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.store.Flow;
import com.github.java.sec.openiast.store.Store;
import com.github.java.sec.openiast.store.Trace;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** A forward/include dispatches a second begin/end on one thread: the outer request must survive it. */
class NestedDispatchTest {

  private StoreEngine engine;

  @BeforeEach
  void setUp() {
    engine = new StoreEngine(true, 0, null);
    engine.install();
  }

  @AfterEach
  void tearDown() {
    StoreEngine.uninstall();
    Store.closeScope();
  }

  @Test
  void theInnerEndDoesNotCloseTheOuterRequestsScope() {
    engine.begin("outer");
    String q = "q";
    engine.onSource(q, "http.parameter:q");
    String sql = "SELECT " + q;
    Store.append(q, sql, q, 7);
    engine.onSink("sql", sql);

    // A nested dispatch begins and ends while the outer one is still running.
    engine.begin("inner");
    String user = "attacker";
    engine.onSource(user, "http.parameter:inner:user");
    engine.onSink("xss", user);
    List<Flow> innerFlows = engine.end();
    assertEquals(1, innerFlows.size());

    // The outer request continues: its earlier value must STILL resolve in the same scope.
    assertTrue(Store.hasScope(), "the inner end must not close the outer request's scope");
    String page = "hello " + q;   // built from the value the outer request marked before the forward
    Store.append(q, page, q, 6);
    engine.onSink("xss", page);

    List<Flow> outerFlows = engine.end();
    assertFalse(outerFlows.isEmpty(), "the outer request's flows survive the nested dispatch");
    assertEquals(true, outerFlows.stream().anyMatch(f -> f.sinkKind().equals("sql")),
        "the pre-forward flow is still recorded: " + outerFlows);
  }

  /**
   * A worker the OUTER request spawns after the inner dispatch ends must still find the outer
   * trace: the inner end() restores the outer trace, and the outer request is still running, so
   * withdrawing its hand-off at the inner end would strand every worker it spawns afterwards.
   */
  @Test
  void theInnerEndKeepsTheOuterRequestsHandOff() throws Exception {
    engine.begin("outer");
    Taint.openScope();
    String q = new String("zzz");
    engine.onSource(q, "http.parameter:q");

    engine.begin("inner");
    String inner = new String("inner-value");
    engine.onSource(inner, "http.parameter:inner");
    engine.onSink("xss", inner);
    engine.end();

    final java.util.concurrent.atomic.AtomicReference<Trace> workerTrace =
        new java.util.concurrent.atomic.AtomicReference<Trace>();
    Thread worker =
        new Thread(
            Taint.wrap(
                new Runnable() {
                  @Override
                  public void run() {
                    workerTrace.set(engine.traceForThread());
                  }
                }),
            "post-dispatch-worker");
    worker.start();
    worker.join();

    assertNotNull(workerTrace.get(), "the outer request's worker still resolves its trace");
    engine.end();
    Taint.closeScope();
  }
}
