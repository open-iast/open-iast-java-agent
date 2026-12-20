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
