package com.github.java.sec.openiast.store;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * {@code TaintGraph.mergeSameSource} fast-paths a single ascending source (the shape the expander
 * emits for a linear chain). That path must produce exactly what the general sort-based path
 * produces, for touching, overlapping and gapped spans.
 */
class SingleSourceMergeTest {

  private static List<Range> merge(List<Range> in) {
    List<Range> out = new ArrayList<Range>();
    for (Range r : TaintGraph.mergeSameSource(in)) {
      out.add(new Range(r.getStart(), r.getEnd(), r.getSource()));
    }
    return out;
  }

  /** The general path's answer, computed by forcing the sort: reverse the input so the fast
   *  ascending check fails, then merge. */
  private static List<Range> mergeGeneralPath(List<Range> ascending) {
    List<Range> reversed = new ArrayList<Range>(ascending);
    java.util.Collections.reverse(reversed);
    return merge(reversed);
  }

  @Test
  void touchingSpansCollapseToOne() {
    List<Range> in = new ArrayList<Range>();
    in.add(new Range(0, 2, "q"));
    in.add(new Range(2, 5, "q"));
    in.add(new Range(5, 9, "q"));
    List<Range> fast = merge(in);
    assertEquals(1, fast.size(), "touching spans must merge: " + fast);
    assertEquals(0, fast.get(0).getStart());
    assertEquals(9, fast.get(0).getEnd());
    assertEquals("q", fast.get(0).getSource());
    assertEquals(mergeGeneralPath(in), fast, "fast path diverged from the general path");
  }

  @Test
  void aCleanGapKeepsTwoSlices() {
    List<Range> in = new ArrayList<Range>();
    in.add(new Range(0, 2, "q"));
    in.add(new Range(4, 6, "q"));   // gap [2,4)
    List<Range> fast = merge(in);
    assertEquals(2, fast.size(), "a gap must not merge: " + fast);
    assertEquals(mergeGeneralPath(in), fast);
  }

  @Test
  void overlappingSpansTakeTheUnion() {
    List<Range> in = new ArrayList<Range>();
    in.add(new Range(0, 5, "q"));
    in.add(new Range(3, 8, "q"));
    List<Range> fast = merge(in);
    assertEquals(1, fast.size());
    assertEquals(0, fast.get(0).getStart());
    assertEquals(8, fast.get(0).getEnd(), "overlap widens the span to the farthest end");
    assertEquals(mergeGeneralPath(in), fast);
  }

  @Test
  void differentSourcesAreNeverMerged() {
    List<Range> in = new ArrayList<Range>();
    in.add(new Range(0, 3, "a"));
    in.add(new Range(3, 6, "b"));   // different source: the fast path declines
    List<Range> out = merge(in);
    assertEquals(2, out.size(), "different sources stay apart: " + out);
  }
}
