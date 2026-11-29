package com.github.java.sec.openiast.ai;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.github.java.sec.openiast.ai.decision.CachingDecisionEngine;
import com.github.java.sec.openiast.ai.decision.Decision;
import com.github.java.sec.openiast.ai.decision.DecisionEngine;
import com.github.java.sec.openiast.ai.decision.Subject;
import com.github.java.sec.openiast.ai.decision.Verdict;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/** The cache in front of a decision engine: identical subjects cost one judgement. */
class CachingDecisionEngineTest {

  /** Counts calls and always confirms, so a cache hit is observable as a missing call. */
  private static final class CountingEngine implements DecisionEngine {
    final AtomicInteger calls = new AtomicInteger();

    @Override
    public String name() {
      return "counting";
    }

    @Override
    public boolean available() {
      return true;
    }

    @Override
    public Decision evaluate(Subject s) {
      calls.incrementAndGet();
      return new Decision(s.getId(), Verdict.CONFIRMED, 0.9, true, "why", "fix", name());
    }
  }

  private static Subject subject(String payload) {
    return Subject.builder()
        .id("f1")
        .category("sqlish")
        .description("a value at a sink")
        .payload(payload)
        .build();
  }

  @Test
  void anIdenticalSubjectIsJudgedOnce() throws Exception {
    CountingEngine delegate = new CountingEngine();
    CachingDecisionEngine cache = new CachingDecisionEngine(delegate, 16, 60_000);
    Decision first = cache.evaluate(subject("' OR 1=1"));
    Decision second = cache.evaluate(subject("' OR 1=1"));
    assertEquals(1, delegate.calls.get());
    assertEquals(Verdict.CONFIRMED, second.getVerdict());
    assertEquals(first.getEngine(), second.getEngine());
  }

  @Test
  void differentPayloadsAreDifferentSubjects() throws Exception {
    CountingEngine delegate = new CountingEngine();
    CachingDecisionEngine cache = new CachingDecisionEngine(delegate, 16, 60_000);
    cache.evaluate(subject("' OR 1=1"));
    cache.evaluate(subject("123"));
    assertEquals(2, delegate.calls.get());
  }

  @Test
  void anExpiredEntryIsJudgedAgain() throws Exception {
    CountingEngine delegate = new CountingEngine();
    CachingDecisionEngine cache = new CachingDecisionEngine(delegate, 16, 1);
    cache.evaluate(subject("x"));
    Thread.sleep(5);
    cache.evaluate(subject("x"));
    assertEquals(2, delegate.calls.get());
  }

  @Test
  void theCacheKeepsTheDelegateNameAndAvailability() {
    CachingDecisionEngine cache = new CachingDecisionEngine(new CountingEngine(), 4, 1000);
    assertEquals("counting", cache.name());
    assertEquals(true, cache.available());
  }
}
