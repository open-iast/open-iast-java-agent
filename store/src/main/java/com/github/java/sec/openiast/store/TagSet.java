package com.github.java.sec.openiast.store;

import java.util.Arrays;
import java.util.Map;
import java.util.TreeMap;

/**
 * An immutable set of tag ids (encoded / validated / …), stored as a bitset chain that shares its
 * unchanged prefix on union. Tags travel with a shape, so "this slice was HTML-encoded" is recorded
 * where the data is, not in a second per-object table, and it survives propagation.
 *
 * <p>The production vocabulary is {@code common.TaintTag}; the store only sees interned ids, so it
 * stays free of product types.
 */
public final class TagSet {

  public static final TagSet EMPTY = new TagSet(0L, 0, null, 0);

  private final long bits;
  private final int base;
  private final TagSet parent;
  private final int size;

  private TagSet(long bits, int base, TagSet parent, int size) {
    this.bits = bits;
    this.base = base;
    this.parent = parent;
    this.size = size;
  }

  public static TagSet of(int id) {
    if (id < 0) {
      return EMPTY;
    }
    int segment = id >>> 6;
    long bit = 1L << (id & 63);
    return new TagSet(bit, segment << 6, EMPTY, 1);
  }

  /** Union: this unchanged when it already covers {@code other}; other when it covers this. */
  public TagSet union(TagSet other) {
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
    TreeMap<Integer, Long> segments = new TreeMap<Integer, Long>();
    collect(this, segments);
    collect(other, segments);
    return build(segments);
  }

  /** Remove all of {@code other}'s tags from this set. */
  public TagSet without(TagSet other) {
    if (other == null || other.isEmpty() || this.isEmpty()) {
      return this;
    }
    TreeMap<Integer, Long> segments = new TreeMap<Integer, Long>();
    collect(this, segments);
    for (Map.Entry<Integer, Long> e : otherSegments(other).entrySet()) {
      Long existing = segments.get(e.getKey());
      if (existing != null) {
        long bits = existing & ~e.getValue();
        if (bits == 0L) {
          segments.remove(e.getKey());
        } else {
          segments.put(e.getKey(), bits);
        }
      }
    }
    return build(segments);
  }

  public boolean contains(int id) {
    int segment = id >>> 6;
    long bit = 1L << (id & 63);
    // The chain head is the lowest segment; parents go upward.
    for (TagSet s = this; s != null; s = s.parent) {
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

  public boolean containsAll(TagSet other) {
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

  public int size() {
    return size;
  }

  public boolean isEmpty() {
    return size == 0;
  }

  public int[] ids() {
    int[] out = new int[size];
    int at = 0;
    for (TagSet s = this; s != null; s = s.parent) {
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

  private static void collect(TagSet set, TreeMap<Integer, Long> into) {
    for (TagSet s = set; s != null; s = s.parent) {
      if (s.bits == 0L) {
        continue;
      }
      Long existing = into.get(s.base);
      into.put(s.base, existing == null ? s.bits : (existing | s.bits));
    }
  }

  private static TreeMap<Integer, Long> otherSegments(TagSet set) {
    TreeMap<Integer, Long> into = new TreeMap<Integer, Long>();
    collect(set, into);
    return into;
  }

  private static TagSet build(TreeMap<Integer, Long> segments) {
    TagSet chain = EMPTY;
    for (Map.Entry<Integer, Long> e : segments.descendingMap().entrySet()) {
      long bits = e.getValue();
      if (bits == 0L) {
        continue;
      }
      chain = new TagSet(bits, e.getKey(), chain, chain.size + Long.bitCount(bits));
    }
    return chain;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof TagSet)) {
      return false;
    }
    TagSet o = (TagSet) other;
    return size == o.size && Arrays.equals(ids(), o.ids());
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(ids());
  }

  @Override
  public String toString() {
    return "TagSet" + Arrays.toString(ids());
  }
}
