package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;

import org.junit.jupiter.api.Test;

/** The primitive-keyed leaf index: no boxing, no per-entry object, correct across growth and clear. */
class LongKeyTableTest {

  /** A pack with length in the high word and a source id in the low word, as the store builds it. */
  private static long pack(int length, int sourceId) {
    return ((long) length << 32) | (sourceId & 0xFFFFFFFFL);
  }

  @Test
  void putGetAndGrowthKeepEveryEntry() {
    LongKeyTable<String> table = new LongKeyTable<String>();
    int n = 5000;
    for (int i = 0; i < n; i++) {
      assertNull(table.put(pack(i + 1, i % 7), "v" + i), "fresh key must answer null");
    }
    for (int i = 0; i < n; i++) {
      assertEquals("v" + i, table.get(pack(i + 1, i % 7)), "entry lost at i=" + i);
    }
    assertEquals(n, table.size());
  }

  @Test
  void aPresentKeyAnswersItsValueAndAnAbsentOneNull() {
    LongKeyTable<Object> table = new LongKeyTable<Object>();
    Object v = new Object();
    table.put(pack(64, 3), v);
    assertSame(v, table.get(pack(64, 3)));
    assertNull(table.get(pack(65, 3)), "a different length is a different key");
    assertNull(table.get(pack(64, 4)), "a different source is a different key");
  }

  @Test
  void overwritingAKeyReportsThePreviousValue() {
    LongKeyTable<String> table = new LongKeyTable<String>();
    assertNull(table.put(pack(10, 1), "old"));
    assertEquals("old", table.put(pack(10, 1), "new"));
    assertEquals("new", table.get(pack(10, 1)));
    assertEquals(1, table.size(), "an overwrite must not grow the table");
  }

  @Test
  void clearEmptiesTheTable() {
    LongKeyTable<String> table = new LongKeyTable<String>();
    table.put(pack(1, 1), "a");
    table.put(pack(2, 1), "b");
    table.clear();
    assertEquals(0, table.size());
    assertNull(table.get(pack(1, 1)));
    assertNull(table.get(pack(2, 1)));
  }

  @Test
  void theZeroKeyIsNeverStored() {
    // 0 is the empty-slot sentinel; a pack never produces it (length is non-zero), and a caller
    // passing it must not corrupt the table.
    LongKeyTable<String> table = new LongKeyTable<String>();
    assertNull(table.put(0L, "x"));
    assertNull(table.get(0L));
    assertEquals(0, table.size());
  }
}
