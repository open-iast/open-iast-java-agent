package com.github.java.sec.openiast.store;

/**
 * An immutable deformation descriptor: what changed, not the changed value.
 *
 * <p>Parameters {@code p1..p3} are interpreted per {@link OpKind}; {@link #equals} and
 * {@link #hashCode} cover the kind and all parameters so the cell pool can structurally de-duplicate
 * two cells that describe the same deformation.
 */
public final class Op {

  /** The no-op: the cell is a source itself, or a plain reference to {@link Cell#a}. */
  public static final Op NONE = new Op(OpKind.KEEP, 0, 0, 0);

  public final OpKind kind;
  public final int p1;
  public final int p2;
  public final int p3;

  public Op(OpKind kind, int p1, int p2, int p3) {
    this.kind = kind == null ? OpKind.KEEP : kind;
    this.p1 = p1;
    this.p2 = p2;
    this.p3 = p3;
  }

  /**
   * {@code p1} = the repeated part's length, {@code p2} = how many times it repeats, {@code p3} =
   * how many characters preceded the first repetition (the clean prefix's length).
   */
  public static Op repeat(int partLength, int count, int prefixLength) {
    return new Op(OpKind.REPEAT, partLength, count, prefixLength);
  }

  public static Op append(int offset) {
    return new Op(OpKind.APPEND, offset, 0, 0);
  }

  public static Op subset(int from, int to) {
    return new Op(OpKind.SUBSET, from, to, 0);
  }

  public static Op insert(int position, int length) {
    return new Op(OpKind.INSERT, position, length, 0);
  }

  public static Op delete(int from, int to) {
    return new Op(OpKind.DELETE, from, to, 0);
  }

  public static Op replace(int from, int to, int newLength) {
    return new Op(OpKind.REPLACE, from, to, newLength);
  }

  public static Op trim(int left, int right) {
    return new Op(OpKind.TRIM, left, right, 0);
  }

  public static Op caseChange() {
    return new Op(OpKind.CASE, 0, 0, 0);
  }

  public static Op format() {
    return new Op(OpKind.FORMAT, 0, 0, 0);
  }

  public static Op concat(int oldLength) {
    return new Op(OpKind.CONCAT, oldLength, 0, 0);
  }

  public static Op overwrite(int position, int length) {
    return new Op(OpKind.OVERWRITE, position, length, 0);
  }

  public static Op decode() {
    return new Op(OpKind.DECODE, 0, 0, 0);
  }

  public static Op split() {
    return new Op(OpKind.SPLIT, 0, 0, 0);
  }

  public static Op keep() {
    return new Op(OpKind.KEEP, 0, 0, 0);
  }

  /** An encoder step: the result inherits the child's sources/tags plus an encoding tag. */
  public static Op encode() {
    return new Op(OpKind.ENCODE, 0, 0, 0);
  }

  /** Merge two shapes: expansion emits both children's slices. */
  public static Op union() {
    return new Op(OpKind.UNION, 0, 0, 0);
  }

  /** One element written into a container slot: the child is the element, not the container. */
  public static Op containerWrite() {
    return new Op(OpKind.CONTAINER_WRITE, 0, 0, 0);
  }

  /** The value read back out of a container slot: the child is the container. */
  public static Op containerRead() {
    return new Op(OpKind.CONTAINER_READ, 0, 0, 0);
  }

  /** Whether this op makes the result inherit every parent source as a whole-value mark. */
  public boolean isWholeValue() {
    return kind == OpKind.FORMAT
        || kind == OpKind.DECODE
        || kind == OpKind.SPLIT
        || kind == OpKind.CONTAINER_WRITE
        || kind == OpKind.CONTAINER_READ;
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof Op)) {
      return false;
    }
    Op o = (Op) other;
    return kind == o.kind && p1 == o.p1 && p2 == o.p2 && p3 == o.p3;
  }

  @Override
  public int hashCode() {
    int h = kind.ordinal();
    h = 31 * h + p1;
    h = 31 * h + p2;
    return 31 * h + p3;
  }

  @Override
  public String toString() {
    return kind + (kind == OpKind.KEEP ? "" : "(" + p1 + "," + p2 + "," + p3 + ")");
  }
}
