package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** The compact identity table: identity semantics, deletion without holes, growth, iteration. */
class IdentityTableTest {

  @Test
  void identityNotEquals() {
    IdentityTable<String> table = new IdentityTable<String>();
    // Two equal strings are two keys: the store's contract.
    String a = new String("x");
    String b = new String("x");
    table.put(a, "A");
    table.put(b, "B");
    assertEquals(2, table.size());
    assertEquals("A", table.get(a));
    assertEquals("B", table.get(b));
    assertNull(table.get("x"));
  }

  @Test
  void growsPastTheInitialCapacityAndKeepsEveryKey() {
    IdentityTable<Integer> table = new IdentityTable<Integer>();
    Object[] keys = new Object[10_000];
    for (int i = 0; i < keys.length; i++) {
      keys[i] = new Object();
      table.put(keys[i], i);
    }
    assertEquals(keys.length, table.size());
    for (int i = 0; i < keys.length; i++) {
      assertEquals(Integer.valueOf(i), table.get(keys[i]));
    }
  }

  @Test
  void removalKeepsTheProbeChainIntact() {
    IdentityTable<String> table = new IdentityTable<String>();
    Object[] keys = new Object[2_000];
    for (int i = 0; i < keys.length; i++) {
      keys[i] = new Object();
      table.put(keys[i], "v" + i);
    }
    // Remove every other key: a lookup of the remaining one must not stop at a hole.
    for (int i = 0; i < keys.length; i += 2) {
      assertEquals("v" + i, table.remove(keys[i]));
    }
    for (int i = 1; i < keys.length; i += 2) {
      assertEquals("v" + i, table.get(keys[i]), "key " + i + " survived its neighbour's removal");
    }
    assertEquals(keys.length / 2, table.size());
  }

  /**
   * A weak sweep must not lose a live entry: with a cleared reference sitting in a probe run, a
   * survivor's reinsert lands on the first empty slot only by coincidence — on CI it did not,
   * and 1171 entries vanished ("weak sweep lost entries: 53508 -> 52337").
   */
  @Test
  void aWeakSweepKeepsEveryLiveEntry() {
    IdentityTable<Object> table = new IdentityTable<Object>(true);
    Object[] keys = new Object[5_000];
    for (int i = 0; i < keys.length; i++) {
      keys[i] = new Object();
      table.put(keys[i], "v" + i);
    }
    // Leave the references to the first quarter to be collected.
    for (int i = 0; i < keys.length; i += 4) {
      keys[i] = null;
    }
    for (int i = 0; i < 3; i++) {
      System.gc();
      Thread.yield();
    }
    int live = table.sweepClearedWeakKeys();
    assertEquals(true, live > 0, "the dropped keys are cleared: " + live);
    // Every key whose reference still stands must still resolve: a reinsert that writes the home
    // slot without probing overwrites a colliding neighbour, and size alone does not notice.
    int kept = 0;
    int[] survived = {0};
    for (int i = 0; i < keys.length; i++) {
      if (keys[i] == null) {
        continue;
      }
      kept++;
      if (table.get(keys[i]) != null) {
        survived[0]++;
      }
    }
    assertEquals(kept, table.size(), "every live entry survives the sweep");
    assertEquals(kept, survived[0], "every live entry is still reachable by key");
  }

  @Test
  void forEachVisitsEveryPairOnce() {
    IdentityTable<Object> table = new IdentityTable<Object>();
    Object[] keys = new Object[500];
    for (int i = 0; i < keys.length; i++) {
      keys[i] = new Object();
      table.put(keys[i], keys[i]);
    }
    final int[] seen = {0};
    table.forEach((k, v) -> {
      seen[0]++;
      assertSame(k, v);
    });
    assertEquals(keys.length, seen[0]);
    table.clear();
    assertEquals(0, table.size());
    assertTrue(table.get(keys[0]) == null);
  }
}
