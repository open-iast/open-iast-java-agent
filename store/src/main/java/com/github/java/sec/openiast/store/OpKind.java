package com.github.java.sec.openiast.store;

/**
 * The kind of deformation an {@link Op} applies to its parent cell.
 *
 * <p>Each kind owns a fixed parameter layout (see {@link Op} and the table in
 * {@code docs/taint-problems/03-storage-engine.md} §3) and an expansion rule in {@link Expander}.
 * Kinds are deliberately data, not logic: adding a new one is a switch arm in the expander plus a
 * test, which is how the deformation set grows case by case instead of per call site.
 */
public enum OpKind {
  /** {@code StringBuilder.append} / {@code String.concat}: parent ranges shift right by the offset. */
  APPEND,
  /** {@code substring}: keep only the {@code [p1,p2)} window and rebase to zero. */
  SUBSET,
  /** {@code StringBuilder.insert(pos, len)}: ranges after the insert shift right. */
  INSERT,
  /** {@code StringBuilder.delete(from,to)}: ranges inside vanish, ranges after shift left. */
  DELETE,
  /** {@code StringBuilder.replace(from,to,newLen)}: old sides kept, new value placed in the hole. */
  REPLACE,
  /** {@code trim}/{@code strip*}: p1 chars cut on the left, p2 on the right. */
  TRIM,
  /** {@code toUpperCase}/{@code toLowerCase}: same length, ranges unchanged. */
  CASE,
  /** {@code String.format}/{@code MessageFormat}: offsets unrecoverable, whole value tainted. */
  FORMAT,
  /** Concatenation of two values: equivalent to an APPEND with the first value's length. */
  CONCAT,
  /** {@code setCharAt}/{@code setLength} style overwrite of a fixed span. */
  OVERWRITE,
  /** A decode (Base64/URL/byte[] round trip): the result is attacker data again, whole value. */
  DECODE,
  /** {@code String.split}: one parent produces several pieces, each whole-inheriting the parent. */
  SPLIT,
  /** An encode: the result keeps the child's flow and gains an encoding tag on top. */
  ENCODE,
  /** Merge two shapes: the result carries both children's flow. */
  UNION,
  /** No change: a plain reference (a copy, a hand-off). */
  KEEP,
  /**
   * The same part appended {@code p2} times onto the same prefix (p1 = the period length, the
   * part's own length). Collapses an append loop — {@code sb.append(param)} repeated — into ONE
   * node instead of one per iteration: a 1000-iteration builder held 1001 cells (254 KB) and now
   * holds a handful, while expansion emits exactly the same slice.
   *
   * <p>Added LAST on purpose: {@link GraphCodec} writes {@code OpKind.ordinal()}, so a value in
   * the middle would renumber every kind after it and misread persisted graphs.
   */
  REPEAT,
}
