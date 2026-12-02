package com.github.java.sec.openiast.store;

import java.util.ArrayList;
import java.util.List;

/** Stateless graph algorithms over expanded slices: merge, cap, coverage, whole-value report. */
public final class TaintGraph {

  /** Slices kept per value by default after merging, matching the engine's bounded shadow. */
  public static final int MAX_SLICES = 64;

  private TaintGraph() {
  }

  /**
   * Merge touching or overlapping slices of one source into one span, never across a clean gap.
   * Slices of different sources are never merged.
   */
  public static List<Range> mergeSameSource(List<Range> ranges) {
    if (ranges == null || ranges.isEmpty()) {
      return new ArrayList<Range>();
    }
    List<Range> sorted = new ArrayList<Range>(ranges);
    sorted.sort(
        (x, y) -> {
          int s = compareLabel(x.getSource(), y.getSource());
          if (s != 0) {
            return s;
          }
          if (x.getStart() != y.getStart()) {
            return x.getStart() - y.getStart();
          }
          return x.getEnd() - y.getEnd();
        });
    List<Range> out = new ArrayList<Range>(sorted.size());
    String current = null;
    int runStart = 0;
    int runEnd = 0;
    boolean open = false;
    for (Range r : sorted) {
      if (open && r.getSource() != null && r.getSource().equals(current) && r.getStart() <= runEnd) {
        if (r.getEnd() > runEnd) {
          runEnd = r.getEnd();
        }
        continue;
      }
      if (open) {
        out.add(new Range(runStart, runEnd, current));
      }
      current = r.getSource();
      runStart = r.getStart();
      runEnd = r.getEnd();
      open = true;
    }
    if (open) {
      out.add(new Range(runStart, runEnd, current));
    }
    return out;
  }

  /** Keep at most {@code cap} slices, preferring the widest, in start order. */
  public static List<Range> cap(List<Range> ranges, int cap) {
    if (ranges == null || ranges.isEmpty()) {
      return new ArrayList<Range>();
    }
    int limit = cap > 0 ? cap : MAX_SLICES;
    if (ranges.size() <= limit) {
      return new ArrayList<Range>(ranges);
    }
    List<Range> widest = new ArrayList<Range>(ranges);
    widest.sort(
        (x, y) -> {
          int wx = x.getEnd() - x.getStart();
          int wy = y.getEnd() - y.getStart();
          if (wx != wy) {
            return wy - wx;
          }
          return x.getStart() - y.getStart();
        });
    List<Range> kept = new ArrayList<Range>(widest.subList(0, limit));
    kept.sort(
        (x, y) ->
            x.getStart() != y.getStart() ? x.getStart() - y.getStart() : x.getEnd() - y.getEnd());
    return kept;
  }

  /** Merge then cap: the shape the expander returns. */
  public static List<Range> normalize(List<Range> ranges, int cap) {
    return cap(mergeSameSource(ranges), cap);
  }

  /** Characters of a value covered by at least one slice. */
  public static int coveredLength(List<Range> ranges, int valueLength) {
    if (ranges == null || ranges.isEmpty() || valueLength <= 0) {
      return 0;
    }
    List<int[]> spans = new ArrayList<int[]>(ranges.size());
    for (Range r : ranges) {
      int s = Math.max(0, Math.min(r.getStart(), valueLength));
      int e = Math.max(0, Math.min(r.getEnd(), valueLength));
      if (s < e) {
        spans.add(new int[] {s, e});
      }
    }
    if (spans.isEmpty()) {
      return 0;
    }
    spans.sort((x, y) -> x[0] != y[0] ? x[0] - y[0] : x[1] - y[1]);
    int covered = 0;
    int runStart = spans.get(0)[0];
    int runEnd = spans.get(0)[1];
    for (int i = 1; i < spans.size(); i++) {
      int[] span = spans.get(i);
      if (span[0] <= runEnd) {
        if (span[1] > runEnd) {
          runEnd = span[1];
        }
      } else {
        covered += runEnd - runStart;
        runStart = span[0];
        runEnd = span[1];
      }
    }
    return covered + (runEnd - runStart);
  }

  /** Coverage as a fraction of the value length, in [0,1]. */
  public static double coverageFraction(List<Range> ranges, int valueLength) {
    if (valueLength <= 0) {
      return 0.0;
    }
    return (double) coveredLength(ranges, valueLength) / (double) valueLength;
  }

  private static int compareLabel(String a, String b) {
    if (a == null && b == null) {
      return 0;
    }
    if (a == null) {
      return -1;
    }
    if (b == null) {
      return 1;
    }
    return a.compareTo(b);
  }
}
