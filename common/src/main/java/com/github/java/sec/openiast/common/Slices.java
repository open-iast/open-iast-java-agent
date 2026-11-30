package com.github.java.sec.openiast.common;

import java.util.ArrayList;
import java.util.List;

/**
 * Slice algebra over a product-side, framework-neutral interval type.
 *
 * <p>It lives beside the rule model so it can be used and tested without the agent, and it mirrors
 * the base's literal-range storage: the engine copies an interval per concat/append, so a request
 * that assembles a long string out of many small parts accumulates thousands of near-duplicate
 * slices. Coalescing is the ASan-style answer to that growth — keep the shadow bounded by folding
 * overlapping provenance of one source into a single span, and cap how many spans survive.
 */
public final class Slices {

  /** The cap on slices kept per value after coalescing (the ASan-style bounded shadow). */
  public static final int MAX_SLICES = 16;

  private Slices() {}

  /** A half-open {@code [start,end)} span tied to one source label. */
  public static final class Slice {
    private final int start;
    private final int end;
    private final String source;

    public Slice(int start, int end, String source) {
      this.start = start;
      this.end = end;
      this.source = source;
    }

    public int getStart() {
      return start;
    }

    public int getEnd() {
      return end;
    }

    public String getSource() {
      return source;
    }

    @Override
    public String toString() {
      return "[" + start + "," + end + ")=" + source;
    }
  }

  /**
   * Coalesce slices so no two with the same source overlap or touch, then keep at most
   * {@code maxSlices} by preferring the widest.
   *
   * <p>Merging adjacent same-source slices is not lossy for "is this tainted": it is the same fact
   * written twice. It only changes where a report says the slice starts and ends, and it turns
   * concat-amplified range lists back into the handful the attacker actually controls.
   */
  public static List<Slice> coalesce(List<Slice> ranges, int maxSlices) {
    if (ranges == null || ranges.isEmpty()) {
      return new ArrayList<Slice>();
    }
    int cap = maxSlices > 0 ? maxSlices : MAX_SLICES;
    List<Slice> sorted = new ArrayList<Slice>(ranges);
    sorted.sort(
        (a, b) -> {
          int s = compareNullSafe(a.getSource(), b.getSource());
          if (s != 0) {
            return s;
          }
          if (a.getStart() != b.getStart()) {
            return a.getStart() - b.getStart();
          }
          return a.getEnd() - b.getEnd();
        });

    List<Slice> out = new ArrayList<Slice>(sorted.size());
    String currentSource = null;
    int runStart = 0;
    int runEnd = 0;
    boolean open = false;
    for (Slice range : sorted) {
      if (open
          && range.getSource() != null
          && range.getSource().equals(currentSource)
          && range.getStart() <= runEnd) {
        if (range.getEnd() > runEnd) {
          runEnd = range.getEnd();
        }
        continue;
      }
      if (open) {
        out.add(new Slice(runStart, runEnd, currentSource));
      }
      currentSource = range.getSource();
      runStart = range.getStart();
      runEnd = range.getEnd();
      open = true;
    }
    if (open) {
      out.add(new Slice(runStart, runEnd, currentSource));
    }
    return cap(out, cap);
  }

  /** Characters of a value covered by at least one slice (the "shadow covers this byte" bound). */
  public static int coveredLength(List<Slice> ranges, int valueLength) {
    if (ranges == null || ranges.isEmpty() || valueLength <= 0) {
      return 0;
    }
    List<int[]> spans = new ArrayList<int[]>(ranges.size());
    for (Slice range : ranges) {
      int s = Math.max(0, Math.min(range.getStart(), valueLength));
      int e = Math.max(0, Math.min(range.getEnd(), valueLength));
      if (s < e) {
        spans.add(new int[] {s, e});
      }
    }
    if (spans.isEmpty()) {
      return 0;
    }
    spans.sort((a, b) -> a[0] != b[0] ? a[0] - b[0] : a[1] - b[1]);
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

  /** Coverage as a fraction of the value length, in [0,1]; 0 for an empty value. */
  public static double coverageFraction(List<Slice> ranges, int valueLength) {
    if (valueLength <= 0) {
      return 0.0;
    }
    return (double) coveredLength(ranges, valueLength) / (double) valueLength;
  }

  private static List<Slice> cap(List<Slice> ranges, int cap) {
    if (ranges.size() <= cap) {
      return new ArrayList<Slice>(ranges);
    }
    List<Slice> widest = new ArrayList<Slice>(ranges);
    widest.sort(
        (a, b) -> {
          int sa = a.getEnd() - a.getStart();
          int sb = b.getEnd() - b.getStart();
          if (sa != sb) {
            return sb - sa; // widest first
          }
          return a.getStart() - b.getStart();
        });
    List<Slice> kept = new ArrayList<Slice>(widest.subList(0, cap));
    kept.sort(
        (a, b) ->
            a.getStart() != b.getStart() ? a.getStart() - b.getStart() : a.getEnd() - b.getEnd());
    return kept;
  }

  private static int compareNullSafe(String a, String b) {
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
