package com.github.java.sec.openiast.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** The slice algebra: coalescing, the budget cap, and the coverage lower bound. */
class SlicesTest {

  private static Slices.Slice slice(int start, int end, String source) {
    return new Slices.Slice(start, end, source);
  }

  @Test
  void adjacentSlicesOfOneSourceCoalesceIntoOne() {
    java.util.List<Slices.Slice> out =
        Slices.coalesce(
            java.util.Arrays.asList(
                slice(0, 3, "a"), slice(3, 6, "a"), slice(6, 9, "a")), 16);
    assertEquals(1, out.size());
    assertEquals(0, out.get(0).getStart());
    assertEquals(9, out.get(0).getEnd());
  }

  @Test
  void differentSourcesDoNotMerge() {
    java.util.List<Slices.Slice> out =
        Slices.coalesce(
            java.util.Arrays.asList(slice(0, 3, "a"), slice(3, 6, "b")), 16);
    assertEquals(2, out.size());
  }

  @Test
  void touchingSlicesOfOneSourceMerge() {
    java.util.List<Slices.Slice> out =
        Slices.coalesce(
            java.util.Arrays.asList(slice(0, 5, "a"), slice(5, 15, "a")), 16);
    assertEquals(1, out.size());
    assertEquals(15, out.get(0).getEnd());
  }

  @Test
  void theBudgetKeepsTheWidestSlices() {
    java.util.List<Slices.Slice> many = new java.util.ArrayList<Slices.Slice>();
    for (int i = 0; i < 40; i++) {
      // one wide slice and many thin ones
      many.add(slice(i * 10, i * 10 + 1, "thin" + i));
    }
    many.add(slice(0, 40, "wide"));
    java.util.List<Slices.Slice> out = Slices.coalesce(many, 4);
    assertEquals(4, out.size());
    boolean keptWide = false;
    for (Slices.Slice s : out) {
      if ("wide".equals(s.getSource())) {
        keptWide = true;
      }
    }
    assertTrue(keptWide, "the widest slice must survive the budget");
  }

  @Test
  void coverageCountsTheUnionOfSlices() {
    java.util.List<Slices.Slice> out =
        java.util.Arrays.asList(slice(0, 4, "a"), slice(3, 10, "b"));
    assertEquals(10, Slices.coveredLength(out, 20));
    assertEquals(0.5, Slices.coverageFraction(out, 20), 0.0001);
  }

  @Test
  void coverageIsClampedToTheValueLength() {
    java.util.List<Slices.Slice> out =
        java.util.Arrays.asList(slice(5, 50, "a"));
    assertEquals(15, Slices.coveredLength(out, 20));
  }
}
