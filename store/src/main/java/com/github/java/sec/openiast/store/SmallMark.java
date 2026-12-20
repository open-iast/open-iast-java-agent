package com.github.java.sec.openiast.store;

/**
 * The inline tier: a value's whole taint state in one packed {@code long}, no {@link Cell}.
 *
 * <p>Redis' rule — "a small value gets a cheap representation, a big one gets a real structure" —
 * applied to taint. A {@code Cell} costs ~200 bytes (id, length, source set, tags, value, op, two
 * children, two name tables, a name-table pointer, three GC counters); a one- or two-character
 * string that was merely tagged carries the same information a 40-byte {@code String} would: one
 * source over the whole text. Measured: 60,000 short tagged values cost 380–410 B each as cells.
 *
 * <p>A small mark is therefore {@code [single source id][length]} in a {@code long}, stored in
 * its own per-scope table. It is upgraded to a real {@link Cell} on demand — the first time the
 * value participates in a deformation or a sink expands it — so a request that tags short values
 * and never morphs them never pays for a cell graph at all.
 *
 * <p>Eligibility is deliberately narrow: exactly one source, no tags, no children, no structure,
 * length below {@link #MAX_LENGTH}. Anything else is a normal cell.
 */
final class SmallMark {

  /** Values up to this length may stay inline; beyond it a cell's fixed cost is amortised. */
  static final int MAX_LENGTH = 16;

  private SmallMark() {
  }

  /** Whether a cell-shaped value qualifies for the inline tier. */
  static boolean qualifies(
      int length, boolean objectLevel, SourceSet sources, TagSet tags,
      Cell a, Cell b, NameTable fields, NameTable elements, TaintValue value) {
    return !objectLevel
        && length >= 0
        && length <= MAX_LENGTH
        && a == null && b == null
        && (fields == null || fields.isEmpty())
        && (elements == null || elements.isEmpty())
        && (tags == null || tags.isEmpty())
        && value == null
        && sources != null
        && sources.size() == 1;
  }

  /** Packs {@code (sourceId, length)}: bits 32..63 the source id, bits 0..31 the length. */
  static long pack(int sourceId, int length) {
    return ((long) sourceId << 32) | (length & 0xFFFFFFFFL);
  }

  static int sourceId(long mark) {
    return (int) (mark >>> 32);
  }

  static int length(long mark) {
    return (int) (mark & 0xFFFFFFFFL);
  }
}
