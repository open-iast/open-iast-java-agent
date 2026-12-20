package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The value cap: a request that touches more distinct values than the cap must keep working, and
 * keep following the values it already knew, instead of growing without bound.
 */
class ValueCapTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  @Test
  void valuesBeyondTheCapAreNotTracked() {
    Store.setValueCap(64);
    String known = "known";
    Store.tag(known, "p1");
    int before = Store.trackedValues();
    for (int i = 0; i < 4000; i++) {
      Store.tag("v" + i, "p" + (i & 31));
    }
    // The value index stopped near the cap instead of taking four thousand more entries.
    assertTrue(Store.trackedValues() <= 64 + 8,
        "tracked values stay near the cap, was " + Store.trackedValues()
            + " (before the flood: " + before + ")");
    // A value known before the cap still resolves its shape and its taint.
    assertNotNull(Store.cellOf(known), "a known value still resolves past the cap");
    assertTrue(Store.isTainted(known));
  }

  @Test
  void aNormalRequestIsFarBelowTheDefaultCap() {
    Store.setValueCap(0); // 0 means the default, never unbounded
    for (int i = 0; i < 20000; i++) {
      Store.tag("real" + i, "p" + (i & 7));
    }
    assertTrue(Store.trackedValues() >= 20000,
        "a normal request's values are all tracked, was " + Store.trackedValues());
    assertTrue(Store.trackedValues() < Store.DEFAULT_MAX_TRACKED_VALUES);
  }
}
