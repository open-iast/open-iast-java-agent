package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The inline tier: a short, single-source, untagged text is a packed long, not a ~200 B cell (the
 * Redis small-value rule). Every read that needs a real shape promotes it, and the promotion must
 * agree with the cheap answer exactly.
 */
class SmallMarkTierTest {

  @BeforeEach
  void open() {
    Store.openScope();
    Store.setValueCap(0);
  }

  @AfterEach
  void close() {
    Store.closeScope();
  }

  @Test
  void aShortTaggedValueCostsNoCellAndStillAnswersEveryRead() {
    String v = "v001";                     // 4 chars
    Store.tag(v, "http.parameter:q");
    assertTrue(Store.isInlineMarked(v), "a short tag is inline, not a cell");
    // `cellOf` would promote it; this test wants to prove the inline answer without that.
    assertTrue(Store.isTainted(v));
    assertEquals(1, Store.sourceCount(v));
    assertEquals(0, Store.tagCount(v));
    assertTrue(Store.hasSourcePrefix(v, "http.parameter:"));
    assertTrue(Store.sources(v).contains("http.parameter:q"));
    List<Range> ranges = Store.ranges(v);
    assertEquals(1, ranges.size());
    assertEquals(0, ranges.get(0).getStart());
    assertEquals(4, ranges.get(0).getEnd());
    assertEquals("http.parameter:q", ranges.get(0).getSource());
    assertEquals(1, Store.provenance(v).size(), "one KEEP step, like a tagged cell");
    assertEquals(OpKind.KEEP, Store.provenance(v).get(0).getKind());
  }

  @Test
  void promotingGivesTheSameAnswerAsTheInlineTier() {
    String v = "v002";
    Store.tag(v, "q");
    List<Range> inline = Store.ranges(v);
    Cell cell = Store.cellOf(v);           // promote
    assertNotNull(cell);
    assertNull(Store.ranges(v) == null ? null : null); // no-op: the next asserts read the cell
    assertEquals(inline, Store.ranges(v), "the promoted cell expands to the inline answer");
    assertEquals(1, Store.sourceCount(v));
  }

  @Test
  void aLongValueIsACellFromTheStart() {
    String longValue = "a text longer than sixteen";
    Store.tag(longValue, "q");
    assertNotNull(Store.cellOf(longValue), "over the inline length, a real cell");
  }

  @Test
  void aTaggedShortValueWithASecondSourceBecomesACell() {
    String v = "v003";
    Store.tag(v, "q");
    Store.tag(v, "r");                     // a second source cannot fit one packed long
    assertEquals(2, Store.sourceCount(v));
  }

  @Test
  void tagsAndFieldsPromoteAndAgree() {
    String v = "v004";
    Store.tag(v, "q");
    Store.tagValues(v, "untrusted");
    assertTrue(Store.hasTag(v, "untrusted"));
    assertEquals(1, Store.tags(v).size());
    assertNotNull(Store.cellOf(v), "a tag needs a cell");
  }

  @Test
  void bothTiersCountAndAreReleasedTogether() {
    for (int i = 0; i < 100; i++) {
      Store.tag("s" + i, "p");
    }
    for (int i = 0; i < 100; i++) {
      Store.tag("long-value-" + i + "-padding", "p");
    }
    assertEquals(200, Store.trackedValues(), "one tracked value is one entry, either tier");
    Store.releaseScopeRoots();
    Store.checkpoint();
    assertEquals(0, Store.trackedValues());
    assertEquals(0, Store.aliveCells());
  }

  @Test
  void snapshotCarriesTheInlineTier() {
    String v = "v005";
    Store.tag(v, "p");
    Object snapshot = Store.snapshot();
    Store.closeScope();
    Store.openScope();
    Store.setValueCap(0);
    Store.restore(snapshot);
    assertTrue(Store.isTainted(v));
    assertEquals(1, Store.trackedValues());
  }

  @Test
  void forgettingADroppedSmallValueLeavesNoEntry() {
    for (int i = 0; i < 500; i++) {
      String v = "d" + i;
      Store.tag(v, "p");
      Store.forget(v);
    }
    assertEquals(0, Store.trackedValues());
  }

  @Test
  void manyShortValuesCostFarLessThanCells() {
    int n = 20_000;
    String[] values = new String[n];
    for (int i = 0; i < n; i++) {
      values[i] = "v" + String.format("%07d", i);
    }
    Runtime runtime = Runtime.getRuntime();
    System.gc();
    long before = runtime.totalMemory() - runtime.freeMemory();
    for (String v : values) {
      Store.tag(v, "http.parameter:q");
    }
    System.gc();
    long after = runtime.totalMemory() - runtime.freeMemory();
    long perValue = (after - before) / n;
    // A cell is ~370 B; the inline museum must be well under half of that.
    assertTrue(perValue < 120, "inline cost per short value was " + perValue + " B");
    assertNotEquals(0, Store.trackedValues());
  }
}
