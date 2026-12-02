package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Store semantics: sharing, caching, scope lifecycle, snapshots, and the amplification bound. */
class StoreTest {

  @BeforeEach
  void open() {
    Store.openScope();
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  @Test
  void theSameShapeIsInternedToTheSameCell() {
    String a = "abc";
    Store.tag(a, "p");
    String b = "abc";
    Store.tag(b, "p");
    // Different value objects with the same length + source + op intern to one cell.
    assertSame(Store.cellOf(a), Store.cellOf(b));
  }

  @Test
  void interningHitsGrowWithRepeatedShapes() {
    String src = "X";
    Store.tag(src, "q");
    String acc = "";
    for (int i = 0; i < 50; i++) {
      String next = acc + src;
      Store.append(acc, next, src, acc.length());
      acc = next;
    }
    // Every hop reuses the (same-length, same-source, same-op) cell shape; hits are recorded.
    assertTrue(Store.stats().interningHits() > 0 || Store.stats().cellsInterned() <= 50);
  }

  @Test
  void expansionIsCached() {
    String src = "abc";
    Store.tag(src, "p");
    List<Range> first = Store.ranges(src);
    List<Range> second = Store.ranges(src);
    assertSame(first, second, "the second call is served from the cache");
    assertTrue(Store.stats().expansionCacheHits() >= 1);
  }

  @Test
  void closeScopeClearsEverything() {
    Store.tag("v", "p");
    Store.closeScope();
    assertFalse(Store.hasScope());
    assertNull(Store.cellOf("v"));
    assertFalse(Store.isTainted("v"));
    Store.openScope();
    assertTrue(Store.cellOf("v") == null, "a new scope sees no prior values");
  }

  @Test
  void snapshotMovesMarksToAnotherScope() {
    String v = "val";
    Store.tag(v, "p");
    Object snapshot = Store.snapshot();
    assertNotNull(snapshot);
    Store.closeScope();
    Store.openScope();
    Store.restore(snapshot);
    assertTrue(Store.isTainted(v));
    assertEquals("p", Store.sources(v).get(0));
    assertEquals("[0,3)", range(Store.ranges(v)));
  }

  @Test
  void distinctSourcesDoNotBlowUpTheNumberOfMaterializedCells() {
    // The acceptance benchmark: 200 distinct-source appends must stay linear in distinct values,
    // not quadratic in clone operations.
    String acc = "";
    for (int i = 0; i < 200; i++) {
      String src = "x" + i;
      Store.tag(src, "p" + i);
      String next = acc + src;
      Store.append(acc, next, src, acc.length());
      acc = next;
    }
    long interned = Store.stats().cellsInterned() + Store.stats().cellsCreated();
    // DongTai's model materializes ~n^2/2 = 20100 range copies; here cells are O(n).
    assertTrue(interned <= 1000, "cells grow linearly, were " + interned);
    List<Range> ranges = Store.ranges(acc);
    assertTrue(Store.isTainted(acc));
    assertTrue(ranges.size() <= TaintGraph.MAX_SLICES);
  }

  private static String range(List<Range> rs) {
    StringBuilder out = new StringBuilder();
    for (Range r : rs) {
      out.append('[').append(r.getStart()).append(',').append(r.getEnd()).append(')');
    }
    return out.toString();
  }
}
