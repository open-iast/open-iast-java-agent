package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The intern pool's quick bucket is not pruned when a cell is released; a hit is confirmed against
 * the id-indexed liveness table instead. This pins the property that matters: a bucket entry that
 * outlived its cell must never be handed back, or two values would silently share a freed shape.
 */
class QuickBucketLivenessTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  @Test
  void aReleasedShapeIsNotHandedBackFromTheBucket() {
    // Build a shape, intern it (filled the bucket), then drop every root and checkpoint so the
    // pool releases it. A later value of the SAME shape must get a NEW cell, not the dead one.
    String base = new String("abc");
    Store.tag(base, "q");
    String part = new String("def");
    Store.tag(part, "p");
    String derived = new String("abcdef");
    Cell first = Store.append(base, derived, part, base.length());
    assertTrue(first.refCount >= 0);

    Store.release(derived);
    Store.release(base);
    Store.checkpoint();

    // Same shape again: a fresh cell, distinct from the released one.
    String base2 = new String("abc");
    Store.tag(base2, "q");
    String part2 = new String("def");
    Store.tag(part2, "p");
    String derived2 = new String("abcdef");
    Cell second = Store.append(base2, derived2, part2, base2.length());
    assertNotSame(first, second, "a released cell came back from the quick bucket");
    assertEquals(6, Store.cellOf(derived2).length, "the new shape still expands correctly");
    List<Range> rs = Store.rangesOf(Store.cellOf(derived2));
    assertEquals(2, rs.size(), "ancestor + appended source: " + rs);
  }

  @Test
  void aClosedScopeDoesNotHandBackItsCellsToTheNextScope() {
    Store.openScope();
    String v = new String("xyz");
    Store.tag(v, "q");
    Cell cell = Store.cellOf(v);
    Store.closeScope();

    Store.openScope();   // a NEW scope: a completely fresh pool
    String w = new String("xyz");
    Store.tag(w, "q");
    Cell fresh = Store.cellOf(w);
    assertNotSame(cell, fresh, "a closed scope's cell leaked into the next scope");
    Store.closeScope();
  }
}
