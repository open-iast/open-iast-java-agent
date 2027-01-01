package com.github.java.sec.openiast.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * The hand-off is an exact match on the tuple the base passes every observer. The tests below pin
 * the two failure modes that would ship a wrong chain: a slot answering for a hit it did not
 * record, and a slot surviving the request that wrote it.
 */
class PropagationChainTest {

  @AfterEach
  void clear() {
    PropagationChain.reset();
  }

  @Test
  void readsBackTheChainRecordedForTheSameHit() {
    PropagationChain.record("sql", "http:q", 0, 12, "KEEP -> TRIM -> CONCAT");
    assertEquals("KEEP -> TRIM -> CONCAT", PropagationChain.pathFor("sql", "http:q", 0, 12));
  }

  @Test
  void aDifferentHitDoesNotAnswerForTheRecordedOne() {
    PropagationChain.record("sql", "http:q", 0, 12, "KEEP");
    assertNull(PropagationChain.pathFor("sql", "http:q", 0, 13), "end differs");
    assertNull(PropagationChain.pathFor("sql", "http:q", 1, 12), "start differs");
    assertNull(PropagationChain.pathFor("xss", "http:q", 0, 12), "sink kind differs");
    assertNull(PropagationChain.pathFor("sql", "http:name", 0, 12), "source differs");
  }

  @Test
  void aNullChainClearsTheSlotAndAnEmptyOneIsARealAnswer() {
    PropagationChain.record("sql", "http:q", 0, 12, "KEEP");
    PropagationChain.record("sql", "http:q", 0, 12, null);
    assertNull(PropagationChain.pathFor("sql", "http:q", 0, 12), "null means nothing to publish");
    // Empty is what the flow file writes for a source that reached a sink with no edit in between;
    // clearing it would turn a recorded hit into a missing one.
    PropagationChain.record("sql", "http:q", 0, 12, "");
    assertEquals("", PropagationChain.pathFor("sql", "http:q", 0, 12));
  }

  @Test
  void resetLeavesNothingForTheNextRequestOnTheSameThread() {
    PropagationChain.record("sql", "http:q", 0, 12, "KEEP -> TRIM");
    PropagationChain.reset();
    assertNull(PropagationChain.pathFor("sql", "http:q", 0, 12));
  }

  @Test
  void aThreadWithNoRecordReadsNull() throws InterruptedException {
    // The slot is per-thread, so a record on the test thread must not leak into a worker. The
    // value is captured rather than asserted in the worker: a failure thrown there would not fail
    // the test.
    PropagationChain.record("sql", "http:q", 0, 12, "KEEP");
    java.util.concurrent.atomic.AtomicReference<String> seen = new java.util.concurrent.atomic.AtomicReference<>();
    Thread worker = new Thread(() -> seen.set(PropagationChain.pathFor("sql", "http:q", 0, 12)));
    worker.start();
    worker.join();
    assertNull(seen.get());
    assertEquals("KEEP", PropagationChain.pathFor("sql", "http:q", 0, 12));
  }
}
