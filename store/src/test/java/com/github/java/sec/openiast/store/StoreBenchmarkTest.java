package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The acceptance benchmark: a value assembled from many distinct source parts must keep the number
 * of materialized cells linear in the parts (DongTai's model clones the whole range list each hop,
 * which is quadratic). Run as a test so the property is enforced, not just measured once.
 */
class StoreBenchmarkTest {

  private static final int PARTS = 200;

  /** DongTai-style step for distinct sources: clone every range, add one; different sources never
   *  merge, so the list grows to n and each hop copies it (the quadratic cost). */
  private static List<int[]> dongtaiStep(List<int[]> old, int offset, int len) {
    List<int[]> t = new ArrayList<int[]>(old.size() + 1);
    for (int[] r : old) {
      t.add(new int[] {r[0], r[1]});
    }
    t.add(new int[] {offset, offset + len});
    for (int i = t.size() - 1; i >= 0; i--) {
      int[] a = t.get(i);
      for (int j = t.size() - 1; j >= 0; j--) {
        if (i == j) {
          continue;
        }
        int[] b = t.get(j);
        // Distinct sources (the index part of the range) do not merge.
        if (a == b) {
          a[0] = Math.min(a[0], b[0]);
          a[1] = Math.max(a[1], b[1]);
          t.remove(j);
          if (i > t.size() - 1) {
            i = t.size();
          }
        }
      }
    }
    return t;
  }

  @Test
  void dongtaiModelIsQuadraticWhileTheStoreIsLinear() {
    // Reference: count the range copies DongTai's clone-per-hop would materialize.
    long dongtaiCopies = 0;
    List<int[]> cur = new ArrayList<int[]>();
    int off = 0;
    for (int i = 0; i < PARTS; i++) {
      cur = dongtaiStep(cur, off, 11);
      off += 11;
      dongtaiCopies += cur.size();
    }
    assertTrue(dongtaiCopies > 15000L, "the old model's copies are quadratic: " + dongtaiCopies);

    // The store: build the same chain, count the real cells it keeps.
    Store.openScope();
    try {
      String acc = "";
      for (int i = 0; i < PARTS; i++) {
        String part = "x" + i;
        Store.tag(part, "p" + i);
        String next = acc + part;
        Store.append(acc, next, part, acc.length());
        acc = next;
      }
      long cells = Store.stats().cellsCreated() + Store.stats().cellsInterned();
      assertTrue(cells <= 1000L, "the store's cells are linear, not quadratic: " + cells);
      assertTrue(Store.isTainted(acc));
      // Length is the sum of the part lengths ("x0".."x199": 2 for x0..x9, 3 for x10..x99,
      // 4 for x100..x199).
      int expectedLen = 10 * 2 + 90 * 3 + 100 * 4;
      assertEquals(expectedLen, acc.length());
    } finally {
      Store.closeScope();
    }
  }
}
