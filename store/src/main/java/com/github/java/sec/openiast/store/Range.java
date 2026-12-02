package com.github.java.sec.openiast.store;

/**
 * A tainted slice of a value: half-open {@code [start,end)} tied to one source label.
 *
 * <p>This is the store's output type — the shape the rest of the engine already speaks. The store
 * never keeps these; it computes them on demand from a {@link Cell} graph.
 */
public final class Range {

  private final int start;
  private final int end;
  private final String source;

  public Range(int start, int end, String source) {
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
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof Range)) {
      return false;
    }
    Range r = (Range) other;
    return start == r.start && end == r.end
        && (source == null ? r.source == null : source.equals(r.source));
  }

  @Override
  public int hashCode() {
    int h = start * 31 + end;
    return 31 * h + (source == null ? 0 : source.hashCode());
  }

  @Override
  public String toString() {
    return "[" + start + "," + end + ")=" + source;
  }
}
