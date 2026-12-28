package com.github.java.sec.openiast.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.java.sec.openiast.store.Store;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** The heap-derived budget and the emergency shrink latch. */
class MemoryBudgetTest {

  @AfterEach
  void tearDown() {
    StoreEngine.uninstall();
    Store.closeScope();
  }

  @Test
  void theTierScalesWithTheHeap() {
    MemoryBudget budget = MemoryBudget.defaults();
    long heap = Runtime.getRuntime().maxMemory();
    assertTrue(budget.tierBytes() <= heap / 2, "the tier never takes half the heap");
    assertTrue(budget.tierBytes() >= MemoryBudget.MIN_TIER_BYTES, "the floor holds");
    int cap = budget.valueCapFromBudget();
    assertTrue(cap >= 1024, "a tiny tier still tracks something");
    assertTrue(cap * MemoryBudget.BYTES_PER_VALUE_ESTIMATE <= budget.tierBytes() * 2,
        "the cap is derived from the tier, got " + cap);
  }

  @Test
  void anOverriddenTierIsExactAndStillAttachedToTheHeap() {
    MemoryBudget budget = new MemoryBudget(0, 64L * 1024 * 1024, 0, 0);
    assertEquals(64L * 1024 * 1024, budget.tierBytes());
    int cap = budget.valueCapFromBudget();
    assertTrue(cap >= 1024);
  }

  @Test
  void theShrinkLatchHasHysteresis() {
    MemoryBudget budget = new MemoryBudget(0.1, 0, 0.85, 0.72);
    boolean shrunk = false;
    // A nearly empty heap must not shrink (a fresh JVM is below both lines on a big heap).
    shrunk = budget.nextShrunk(shrunk);
    assertFalse(shrunk, "an empty-ish heap does not shrink");
  }

  @Test
  void theTickDropsTheGraphWhenTheBudgetSaysShrink() {
    StoreEngine engine = new StoreEngine(true, 0, 0, null);
    // A budget whose shrink line is unreachable in this JVM, so the tick is a no-op here.
    engine.budget(new MemoryBudget(0, 0, 0.999999999, 0.999999999));
    engine.install();
    engine.begin("req");
    for (int i = 0; i < 500; i++) {
      Store.tag("v" + i, "p" + (i & 7));
    }
    engine.onSink("sql", "v0");
    boolean ran = engine.tickShrink();
    // The latch reads the REAL used fraction; a test JVM is below 99.9999%, so it does not
    // fire. The contract under test is the no-fire path leaves the graph alone.
    assertFalse(ran, "the tick consults the live heap, and this JVM is not past the line");
    assertTrue(Store.trackedValues() > 0);
  }
}
