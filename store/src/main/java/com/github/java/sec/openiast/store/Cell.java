package com.github.java.sec.openiast.store;

import java.util.ArrayList;
import java.util.List;

/**
 * The engine's immutable node. A value does not own a list of slices; it owns a pointer to one
 * {@code Cell}, and that cell says how the value's text was built: its length, the set of sources
 * that contributed, the {@link Op} that produced it and the child cells it came from.
 *
 * <p>Propagation creates a new cell (O(1)); slices are reconstructed only when a sink asks
 * ({@link Expander}). Cells are structurally de-duplicated by {@link CellPool}, so the same data
 * seen in many places is stored once and merely referenced many times — the JVM heap's sharing
 * idea applied to taint.
 */
public final class Cell {

  /** Pool-assigned identity, stable within a request scope. */
  public final int id;
  /** Character length of this shape (0 for an object-level mark). */
  public final int length;
  /** True when the value is not a CharSequence: it is marked whole, not per character. */
  public final boolean objectLevel;
  public final SourceSet sources;
  /** Tags carried by this shape (encoded/validated/...). Travels with the data. */
  public final TagSet tags;
  /** The logical data this shape carries, if any; several shapes may share one value. */
  public final TaintValue value;
  public final Op op;
  public final Cell a;
  public final Cell b;
  /** For an object shape: named fields ({@code F:name}) and their shapes. */
  public final java.util.Map<String, Cell> fields;
  /** For a container shape: element shapes by index (a list/array) or by key text (a map). */
  public final java.util.Map<String, Cell> elements;

  /**
   * Logical reference count: roots pointing here plus parent edges. Mutable on purpose — it is the
   * GC's bookkeeping, not part of the immutable data. Reads/writes are guarded by {@link CellPool}.
   */
  volatile int refCount;
  /** The generation (epoch) at which this cell was created; the checkpoint uses it to age out. */
  volatile int epoch;
  /** Whether the pool has already counted this cell's outgoing edges (true after first intern). */
  boolean edgesCounted;

  Cell(
      int id, int length, boolean objectLevel, SourceSet sources, TagSet tags, TaintValue value,
      Op op, Cell a, Cell b,
      java.util.Map<String, Cell> fields, java.util.Map<String, Cell> elements) {
    this.id = id;
    this.length = Math.max(0, length);
    this.objectLevel = objectLevel;
    this.sources = sources == null ? SourceSet.EMPTY : sources;
    this.tags = tags == null ? TagSet.EMPTY : tags;
    this.value = value;
    this.op = op == null ? Op.NONE : op;
    this.a = a;
    this.b = b;
    this.fields = fields == null ? java.util.Collections.<String, Cell>emptyMap() : fields;
    this.elements = elements == null ? java.util.Collections.<String, Cell>emptyMap() : elements;
  }

  /** The pre-upgrade constructor: no tags, no logical value, no structure. */
  Cell(int id, int length, boolean objectLevel, SourceSet sources, Op op, Cell a, Cell b) {
    this(id, length, objectLevel, sources, null, null, op, a, b, null, null);
  }

  /** A cell's structural key: identical keys mean the same data, and share one instance. */
  static final class Key {
    final Op op;
    final int aId;
    final int bId;
    final int length;
    final boolean objectLevel;
    final SourceSet sources;
    final TagSet tags;
    final int fieldsHash;
    final int elementsHash;

    Key(
        Op op, Cell a, Cell b, int length, boolean objectLevel, SourceSet sources, TagSet tags,
        java.util.Map<String, Cell> fields, java.util.Map<String, Cell> elements) {
      this.op = op;
      this.aId = a == null ? 0 : a.id + 1;
      this.bId = b == null ? 0 : b.id + 1;
      this.length = length;
      this.objectLevel = objectLevel;
      this.sources = sources;
      this.tags = tags == null ? TagSet.EMPTY : tags;
      this.fieldsHash = fields == null ? 0 : fields.keySet().hashCode() * 31 + fields.size();
      this.elementsHash = elements == null ? 0 : elements.keySet().hashCode() * 31 + elements.size();
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof Key)) {
        return false;
      }
      Key k = (Key) other;
      return length == k.length && objectLevel == k.objectLevel && aId == k.aId && bId == k.bId
          && fieldsHash == k.fieldsHash && elementsHash == k.elementsHash
          && op.equals(k.op) && sources.equals(k.sources) && tags.equals(k.tags);
    }

    @Override
    public int hashCode() {
      int h = op.hashCode();
      h = 31 * h + aId;
      h = 31 * h + bId;
      h = 31 * h + length;
      h = 31 * h + (objectLevel ? 1 : 0);
      h = 31 * h + fieldsHash;
      h = 31 * h + elementsHash;
      h = 31 * h + tags.hashCode();
      return 31 * h + sources.hashCode();
    }
  }

  /** Builder for constructing candidate cells (they are then interned by the pool). */
  static final class Builder {
    private final Store.Scope scope;
    private int length;
    private boolean objectLevel;
    private SourceSet sources = SourceSet.EMPTY;
    private TagSet tags = TagSet.EMPTY;
    private TaintValue value;
    private Op op = Op.NONE;
    private Cell a;
    private Cell b;
    private java.util.Map<String, Cell> fields;
    private java.util.Map<String, Cell> elements;

    Builder(Store.Scope scope) {
      this.scope = scope;
    }

    Builder length(int length) {
      this.length = length;
      return this;
    }

    Builder lengthOf(Object value) {
      this.length = Store.lengthOf(value);
      this.objectLevel = !(value instanceof CharSequence);
      return this;
    }

    Builder source(SourceSet sources) {
      this.sources = sources;
      return this;
    }

    Builder op(Op op) {
      this.op = op;
      return this;
    }

    Builder child(Cell a) {
      this.a = a;
      return this;
    }

    Builder b(Cell b) {
      this.b = b;
      return this;
    }

    Builder tags(TagSet tags) {
      this.tags = tags;
      return this;
    }

    Builder value(TaintValue value) {
      this.value = value;
      return this;
    }

    Builder fields(java.util.Map<String, Cell> fields) {
      this.fields = fields;
      return this;
    }

    Builder elements(java.util.Map<String, Cell> elements) {
      this.elements = elements;
      return this;
    }

    Cell build() {
      return scope.pool.create(length, objectLevel, sources, tags, value, op, a, b, fields, elements);
    }
  }

  /** True when this cell has no source. */
  public boolean isTainted() {
    return !sources.isEmpty();
  }

  /** Source labels for reporting, given the scope's intern table. */
  public List<String> labels(SourceTable table) {
    List<String> out = new ArrayList<String>(sources.size());
    for (int id : sources.ids()) {
      String label = table.label(id);
      if (label != null) {
        out.add(label);
      }
    }
    return out;
  }

  @Override
  public String toString() {
    return "Cell#" + id + "{len=" + length + ", " + op + ", src=" + sources.size() + "}";
  }
}
