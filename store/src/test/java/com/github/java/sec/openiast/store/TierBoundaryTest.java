package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The three tiers (inline ≤16, mid leaf ≤64K, graph) must be indistinguishable to a caller:
 * every boundary length answers the same slices, and a second source unions on every tier. This
 * is the test that would catch one tier's promotion path drifting from another's.
 */
class TierBoundaryTest {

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
  void everyTierBoundaryAnswersTheSameWholeValueAndUnionsASecondSource() {
    int[] lengths = {1, 15, 16, 17, 64, 1_024, 65_535, 65_536, 65_537};
    for (int len : lengths) {
      Store.openScope();
      Store.setValueCap(0);
      String v = repeat(len);
      Store.tag(v, "http.parameter:q");
      List<Range> ranges = Store.ranges(v);
      assertEquals(1, ranges.size(), "one whole-value slice at len=" + len + ": " + ranges);
      assertEquals(0, ranges.get(0).getStart(), "slice starts at 0 at len=" + len);
      assertEquals(len, ranges.get(0).getEnd(), "slice ends at the length at len=" + len);
      assertEquals("http.parameter:q", ranges.get(0).getSource(), "source at len=" + len);
      assertTrue(Store.isTainted(v), "tainted at len=" + len);

      Store.tag(v, "http.header:z");
      assertEquals(2, Store.sources(v).size(), "the second source unions at len=" + len);
      assertEquals(2, Store.ranges(v).size(), "two slices after the union at len=" + len);
      Store.closeScope();
    }
  }

  /** An empty text has no character to point a slice at; it stays tainted (the mark is real). */
  @Test
  void anEmptyTextKeepsItsTaintButHasNoSlice() {
    String empty = "";
    Store.tag(empty, "q");
    assertTrue(Store.isTainted(empty), "an empty tagged value is still tainted");
    assertEquals(0, Store.ranges(empty).size(), "no characters, no slice");
    assertEquals(1, Store.sourceCount(empty));
  }

  @Test
  void anInlineValuePromotesToTheSameAnswerAsItReportedInline() {
    String v = repeat(12);
    Store.tag(v, "q");
    List<Range> before = Store.ranges(v);        // answered inline, no cell
    assertEquals(1, before.size());
    Store.cellOf(v);                             // promote
    assertEquals(before, Store.ranges(v), "promotion must not change the answer");
    assertEquals(1, Store.sourceCount(v));
  }

  private static String repeat(int len) {
    StringBuilder b = new StringBuilder(len);
    for (int i = 0; i < len; i++) {
      b.append('x');
    }
    return b.toString();
  }
}
