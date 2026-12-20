package com.github.java.sec.openiast.store;

import java.util.Arrays;
import java.util.Map;
import java.util.TreeMap;

/**
 * An immutable set of source ids, stored as a chain of 64-bit segments ordered high-to-low, each
 * segment tagged with its base id. A union copies no member list — when the other set adds nothing
 * (the dominant case, appending the same request value repeatedly) the result is this set itself,
 * by reference; otherwise only the segments that differ are materialised.
 *
 * <p>Source ids are interned per request scope by {@link SourceTable}; a segment covers
 * {@code [base, base+64)} and bit {@code id-base} means "id present".
 */
public final class SourceSet {

  /** The empty set: no source. */
  public static final SourceSet EMPTY = new SourceSet(0L, 0, null, 0);

  private final long bits;
  private final int base;
  private final SourceSet parent; // next lower segment; null ends the chain
  private final int size;         // total member count

  private SourceSet(long bits, int base, SourceSet parent, int size) {
    this.bits = bits;
    this.base = base;
    this.parent = parent;
    this.size = size;
  }

  /** A single-source set for an interned id. */
  public static SourceSet of(int id) {
    if (id < 0) {
      return EMPTY;
    }
    int segment = id >>> 6;
    long bit = 1L << (id & 63);
    return new SourceSet(bit, segment << 6, EMPTY, 1);
  }

  /** Whether every id of {@code other} is already present here. */
  public boolean containsAll(SourceSet other) {
    if (other == null || other.isEmpty()) {
      return true;
    }
    for (int id : other.ids()) {
      if (!contains(id)) {
        return false;
      }
    }
    return true;
  }

  /**
   * Union with reference sharing: if this already covers {@code other}, return this unchanged
   * (no allocation); if {@code other} already covers this, return {@code other}; otherwise merge
   * segments, reusing identical segment words.
   */
  public SourceSet union(SourceSet other) {
    if (other == null || other.isEmpty()) {
      return this;
    }
    if (this.isEmpty()) {
      return other;
    }
    if (containsAll(other)) {
      return this;
    }
    if (other.containsAll(this)) {
      return other;
    }
    // Single-segment sets (the dominant shape: one source, or one source plus a few tags): a
    // 4-instruction field test decides the merge, where the TreeMap path below would allocate two
    // trees and a chain of nodes per union. A concatenation of a clean literal and one request
    // value is exactly this case.
    if (isSingleSegment() && other.isSingleSegment()) {
      int sb = segmentOf(this);
      int ob = segmentOf(other);
      if (sb == ob) {
        return new SourceSet(bits | other.bits, sb << 6, EMPTY, Long.bitCount(bits | other.bits));
      }
      // Different segments: the chain's HEAD is the lowest base and its parents go upward
      // (matches build(), whose descending walk leaves the lowest segment at the head).
      SourceSet high = sb > ob ? this : other;
      SourceSet low = sb > ob ? other : this;
      return new SourceSet(low.bits, low.segmentBase(), high, high.size + low.size);
    }
    TreeMap<Integer, Long> segments = new TreeMap<Integer, Long>();
    collectSegments(this, segments);
    SourceSet merged = build(segments);
    // Merge in other only where it adds bits, reusing merged segments when unchanged.
    TreeMap<Integer, Long> otherSegments = new TreeMap<Integer, Long>();
    collectSegments(other, otherSegments);
    for (Map.Entry<Integer, Long> e : otherSegments.entrySet()) {
      Long existing = segments.get(e.getKey());
      segments.put(e.getKey(), existing == null ? e.getValue() : (existing | e.getValue()));
    }
    return build(segments);
  }

  private static void collectSegments(SourceSet set, TreeMap<Integer, Long> into) {
    for (SourceSet s = set; s != null; s = s.parent) {
      if (s.bits == 0L) {
        continue;
      }
      Long existing = into.get(s.base);
      into.put(s.base, existing == null ? s.bits : (existing | s.bits));
    }
  }

  /** Build a chain from highest segment to lowest. */
  private static SourceSet build(TreeMap<Integer, Long> segments) {
    SourceSet chain = EMPTY;
    for (Map.Entry<Integer, Long> e : segments.descendingMap().entrySet()) {
      long bits = e.getValue();
      if (bits == 0L) {
        continue;
      }
      chain = new SourceSet(bits, e.getKey(), chain, chain.size + Long.bitCount(bits));
    }
    return chain;
  }

  /** Whether this set has a single 64-bit segment (the common case). */
  private boolean isSingleSegment() {
    return parent == null || parent.isEmpty();
  }

  /** The segment number of a single-segment set. */
  private int segmentOf(SourceSet set) {
    return set.base >>> 6;
  }

  /** The segment's bit base ({@code segment << 6}). */
  private int segmentBase() {
    return base;
  }

  /** Whether {@code id} is present. */
  public boolean contains(int id) {
    int segment = id >>> 6;
    long bit = 1L << (id & 63);
    // The chain head is the lowest segment; parents move upward. Skip segments below the wanted
    // one; the first segment above it means the id is absent (the chain never goes back down).
    for (SourceSet s = this; s != null; s = s.parent) {
      int seg = s.base >>> 6;
      if (seg == segment) {
        return (s.bits & bit) != 0L;
      }
      if (seg > segment) {
        return false;
      }
    }
    return false;
  }

  public int size() {
    return size;
  }

  public boolean isEmpty() {
    return size == 0;
  }

  /** All ids ascending. Used by the expander and label rendering; size is the member count. */
  public int[] ids() {
    int[] out = new int[size];
    int at = 0;
    for (SourceSet s = this; s != null; s = s.parent) {
      long bits = s.bits;
      while (bits != 0L) {
        int bit = Long.numberOfTrailingZeros(bits);
        out[at++] = s.base + bit;
        bits &= bits - 1L;
      }
    }
    Arrays.sort(out);
    return out;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof SourceSet)) {
      return false;
    }
    SourceSet o = (SourceSet) other;
    return size == o.size && Arrays.equals(ids(), o.ids());
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(ids());
  }

  @Override
  public String toString() {
    return "SourceSet" + Arrays.toString(ids());
  }
}
