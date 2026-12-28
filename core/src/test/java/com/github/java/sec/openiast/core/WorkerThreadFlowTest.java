package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.cc11001100.weavergirl.api.taint.Taint;
import com.github.java.sec.openiast.store.Flow;
import com.github.java.sec.openiast.store.Store;
import com.github.java.sec.openiast.store.Trace;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * A sink reached on a worker thread that runs a request's work belongs to that request's trace.
 *
 * <p>The store's scope and the engine's trace are thread-locals, so a pool thread that executes a
 * submitted task starts with neither. The base already carries its own taint scope across that
 * boundary ({@code Taint.wrap} around JDK executor tasks and around a bare {@code new Thread}), and
 * the base's sink observer fires on the worker all the same — it is the store's graph view that
 * went blind: {@code onSink} found no trace and recorded nothing (KNOWN-ISSUES #10).
 *
 * <p>The worker is started with {@code Taint.wrap}, exactly as the base wraps a submitted task, so
 * these tests isolate the store's half of the hand-off rather than re-proving the base's. No agent
 * is attached here, so the worker tags the sink value itself (the marking the base's own string
 * advice would have produced on a real concat).
 */
class WorkerThreadFlowTest {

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
    Taint.closeScope();
  }

  @Test
  void aSinkOnAPoolThreadIsOnTheRequestsTrace() throws Exception {
    engine.begin("GET /async");
    Taint.openScope();
    String name = new String("1' OR '1'='1");
    Taint.tag(name, "http.parameter:name");
    engine.onSource(name, "http.parameter:name");

    final AtomicReference<Trace> workerTrace = new AtomicReference<Trace>();
    final AtomicReference<List<Flow>> workerFlows = new AtomicReference<List<Flow>>();
    ExecutorService pool = Executors.newSingleThreadExecutor();
    try {
      pool.submit(
              Taint.wrap(
                  new Runnable() {
                    @Override
                    public void run() {
                      workerTrace.set(engine.traceForThread());
                      String sql = "SELECT id FROM users WHERE name = '" + name + "'";
                      Taint.tag(sql, "http.parameter:name");
                      engine.onSink("sql", sql);
                      // The flow the worker recorded, read on the worker: a shared trace answers
                      // here immediately, a per-thread one would have it on no reachable object.
                      workerFlows.set(workerTrace.get() == null
                          ? new ArrayList<Flow>()
                          : workerTrace.get().flowsFor("sql"));
                    }
                  }))
          .get(10, TimeUnit.SECONDS);

      assertNotNull(workerTrace.get(), "the pool thread resolved a trace, not null");
      assertFalse(workerFlows.get().isEmpty(), "the worker's sink is recorded on its trace");
    } finally {
      pool.shutdownNow();
    }

    List<Flow> flows = engine.end();
    Taint.closeScope();

    assertTrue(hasSink(flows, "sql"), "the request's end() reports the worker's flow: " + flows);
    assertEquals(
        "http.parameter:name",
        sourceOf(flows, "sql"),
        "the worker's flow keeps the source label its own scope recorded it under");
  }

  @Test
  void aBareNewThreadSubmissionIsAlsoOnTheRequestsTrace() throws Exception {
    engine.begin("GET /thread");
    Taint.openScope();
    final String user = new String("admin'--");
    Taint.tag(user, "http.parameter:user");
    engine.onSource(user, "http.parameter:user");

    final AtomicReference<Trace> workerTrace = new AtomicReference<Trace>();
    final CountDownLatch done = new CountDownLatch(1);
    Thread worker =
        new Thread(
            Taint.wrap(
                new Runnable() {
                  @Override
                  public void run() {
                    try {
                      workerTrace.set(engine.traceForThread());
                      String sql = "SELECT * FROM users WHERE user = '" + user + "'";
                      Taint.tag(sql, "http.parameter:user");
                      engine.onSink("sql", sql);
                    } finally {
                      done.countDown();
                    }
                  }
                }),
            "raw-thread");
    worker.start();
    assertTrue(done.await(10, TimeUnit.SECONDS), "the raw thread finished");
    worker.join();

    assertNotNull(workerTrace.get(), "the raw thread resolved the request's trace");

    List<Flow> flows = engine.end();
    Taint.closeScope();

    assertTrue(hasSink(flows, "sql"), "the raw thread's sink is reported at end(): " + flows);
    assertFalse(Store.hasScope(), "the request closed its own store scope");
  }

  @Test
  void aWorkerThatOutlivesItsRequestDoesNotHoldTheTrace() throws Exception {
    engine.begin("GET /late");
    Taint.openScope();
    String q = new String("'" + "x");
    Taint.tag(q, "http.parameter:q");
    engine.onSource(q, "http.parameter:q");

    final CountDownLatch saw = new CountDownLatch(1);
    final CountDownLatch go = new CountDownLatch(1);
    final AtomicReference<Trace> adopted = new AtomicReference<Trace>();
    Thread worker =
        new Thread(
            Taint.wrap(
                new Runnable() {
                  @Override
                  public void run() {
                    try {
                      adopted.set(engine.traceForThread());
                      saw.countDown();
                      // Keep the inherited scope alive while the request ends and releases its own.
                      go.await(10, TimeUnit.SECONDS);
                      String sql = "SELECT * FROM t WHERE q = '" + q + "'";
                      Taint.tag(sql, "http.parameter:q");
                      engine.onSink("sql", sql);
                    } catch (Throwable ignored) {
                      // the test's own timing, not the product's
                    }
                  }
                }),
            "late-worker");
    worker.start();
    assertTrue(saw.await(10, TimeUnit.SECONDS), "the worker adopted the trace");
    assertNotNull(adopted.get(), "before the request ends the worker shares its trace");

    engine.end();
    Taint.closeScope();
    go.countDown();
    worker.join();

    // After the request is over the hand-off is withdrawn: the next request's scope id must not
    // resolve to a trace that has already been reported (that would resurrect a dead request's
    // graph in a later one, the exact leak the stale-trace roll-up exists to prevent).
    Taint.openScope();
    try {
      assertNull(engine.traceForThread(), "a closed request's trace is not reachable afterwards");
    } finally {
      Taint.closeScope();
      Store.closeScope();
    }

    // A late worker's own sink is recorded into the trace its request already reported, so it
    // lands nowhere: the flow never shows up in a later request. That is the price of the weak
    // hand-off, and the alternative (keeping a reported trace alive) is the leak.
    assertTrue(adopted.get().ended(), "the reported trace was closed");
  }

  @Test
  void aReusedPoolThreadDoesNotCarryThePreviousRequestsShapes() throws Exception {
    ExecutorService pool = Executors.newSingleThreadExecutor();
    try {
      // Request one: a worker borrows a store scope and records a value.
      engine.begin("GET /one");
      Taint.openScope();
      String q = new String("aaaaaaaaaaaaaaaa");
      Taint.tag(q, "http.parameter:q");
      engine.onSource(q, "http.parameter:q");
      final AtomicReference<String> seenOnSecondTask = new AtomicReference<String>();
      pool.submit(
              Taint.wrap(
                  new Runnable() {
                    @Override
                    public void run() {
                      engine.traceForThread();
                      String sql = "SELECT 1 FROM t WHERE q = '" + q + "'";
                      Taint.tag(sql, "http.parameter:q");
                      engine.onSink("sql", sql);
                    }
                  }))
          .get(10, TimeUnit.SECONDS);
      engine.end();
      Taint.closeScope();

      // Request two, on the SAME pool thread: its first act reads the borrowed scope's state
      // before anything else touches it. The previous request's shapes must all be gone.
      engine.begin("GET /two");
      Taint.openScope();
      String r = new String("bbbbbbbbbbbbbbbb");
      Taint.tag(r, "http.parameter:r");
      engine.onSource(r, "http.parameter:r");
      pool.submit(
              Taint.wrap(
                  new Runnable() {
                    @Override
                    public void run() {
                      // Adopt request two first: this is where a stale borrowed scope is replaced.
                      engine.traceForThread();
                      seenOnSecondTask.set(Store.hasScope() + "/" + Store.trackedValues());
                      String sql = "SELECT 2 FROM t WHERE r = '" + r + "'";
                      Taint.tag(sql, "http.parameter:r");
                      engine.onSink("sql", sql);
                    }
                  }))
          .get(10, TimeUnit.SECONDS);
      List<Flow> flows = engine.end();
      Taint.closeScope();

      String seen = seenOnSecondTask.get();
      assertEquals("true/0", seen, "the reused thread started request two with an empty scope");
      assertTrue(hasSink(flows, "sql"), "request two's own worker flow is reported: " + flows);
    } finally {
      pool.shutdownNow();
    }
  }

  private static boolean hasSink(List<Flow> flows, String sink) {
    for (Flow flow : flows) {
      if (sink.equals(flow.sinkKind())) {
        return true;
      }
    }
    return false;
  }

  private static String sourceOf(List<Flow> flows, String sink) {
    for (Flow flow : flows) {
      if (sink.equals(flow.sinkKind())) {
        return flow.sources().isEmpty() ? null : flow.sources().get(0);
      }
    }
    return null;
  }
}
