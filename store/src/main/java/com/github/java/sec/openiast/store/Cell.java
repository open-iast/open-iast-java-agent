package com.github.java.sec.openiast.store;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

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
  /**
   * For an object shape: named fields ({@code F:name}) and their shapes, as a dense name table
   * (see {@link NameTable}). Kept as the compact {@link NameTable} rather than a Map; readers that
   * walk names use {@link #fields()} / {@link #elements()}, which hand out a Map view.
   */
  final NameTable fieldTable;
  /** For a container shape: element shapes by index (a list/array) or by key text (a map). */
  final NameTable elementTable;
  /** The scope's name intern table, needed to render the dense ids (set by the pool at creation). */
  NameTable.NameInterner nameTable;

  /**
   * Logical reference count: roots pointing here plus parent edges. Mutable on purpose — it is the
   * GC's bookkeeping, not part of the immutable data. Reads/writes are guarded by {@link CellPool}.
   */
  volatile int refCount;
  /**
   * Whether this cell is a value's root shape (its own value index entry points at it). One bit of
   * the reference count's owner set, kept here instead of a per-request root map: a root map cost
   * an identity-table entry per tracked value, which was the difference between ~120 B and ~64 B
   * per value.
   */
  volatile boolean rooted;
  /** The logical datum this shape carries, if {@code Store.valueOf} was called (rare). */
  TaintValue logicalValue;
  /** The generation (epoch) at which this cell was created; the checkpoint uses it to age out. */
  volatile int epoch;
  /** Whether the pool has already counted this cell's outgoing edges (true after first intern). */
  boolean edgesCounted;

  Cell(
      int id, int length, boolean objectLevel, SourceSet sources, TagSet tags, TaintValue value,
      Op op, Cell a, Cell b,
      NameTable fields, NameTable elements) {
    this.id = id;
    this.length = Math.max(0, length);
    this.objectLevel = objectLevel;
    this.sources = sources == null ? SourceSet.EMPTY : sources;
    this.tags = tags == null ? TagSet.EMPTY : tags;
    this.value = value;
    this.op = op == null ? Op.NONE : op;
    this.a = a;
    this.b = b;
    // Shared empty tables: a character-shaped cell (the overwhelming majority: a tagged or
    // appended String) must not pay for two Collections wrappers of its own.
    this.fieldTable = fields == null ? NameTable.EMPTY_FIELDS : fields;
    this.elementTable = elements == null ? NameTable.EMPTY_ELEMENTS : elements;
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
    /**
     * The tables themselves, not only their hashes.
     *
     * <p>{@link #equals} used to compare the two hashes alone, so two shapes with different
     * content but a hash collision compared equal and the pool handed the wrong cell back — a
     * silent cross-wiring of two values' slices, not a performance matter. Keeping the immutable
     * table references and comparing their contents is what makes equality exact; the hash stays
     * only as the bucket selector.
     */
    final NameTable fields;
    final NameTable elements;

    Key(
        Op op, Cell a, Cell b, int length, boolean objectLevel, SourceSet sources, TagSet tags,
        NameTable fields, NameTable elements) {
      this.op = op;
      this.aId = a == null ? 0 : a.id + 1;
      this.bId = b == null ? 0 : b.id + 1;
      this.length = length;
      this.objectLevel = objectLevel;
      this.sources = sources;
      this.tags = tags == null ? TagSet.EMPTY : tags;
      this.fieldsHash = tableHash(fields);
      this.elementsHash = tableHash(elements);
      // The LIVE tables (not the raw arrays they may share): the equality below compares them,
      // which keeps equals consistent with the hash above.
      this.fields = fields;
      this.elements = elements;
    }

    /**
     * Whether two name tables map the same names to the same (interned) children.
     *
     * <p>Compared by content, entry by entry: the hash above only selects a bucket, and two
     * different mappings can collide on it. Child identity is enough because the pool hands out
     * one cell per (op, children, sources, tags), so a shared child is literally the same object.
     */
    private static boolean sameStructure(NameTable x, NameTable y) {
      if (x == y) {
        return true;
      }
      // Reads of a table's live prefix never copy (see NameTable): the walk is plain array reads.
      int n = x == null ? 0 : x.size();
      if (n != (y == null ? 0 : y.size())) {
        return false;
      }
      for (int i = 0; i < n; i++) {
        if (x.nameIdAt(i) != y.nameIdAt(i) || x.childAt(i) != y.childAt(i)) {
          return false;
        }
      }
      return true;
    }

    /**
     * A structural hash of a name table: the name ids and each child's pool id.
     *
     * <p>Two shapes with the same name -> child mapping produce the same hash; the pool's index
     * then compares the {@link Key}s, and the cell identity of the children is what makes the
     * shapes equal (a name table's entry is a cell pointer, and the pool hands out one instance
     * per (op, children, sources, tags)).
     */
    private static int tableHash(NameTable table) {
      if (table == null || table.isEmpty()) {
        return 0;
      }
      return (int) table.structuralHash();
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
      // The table hashes are true content hashes (NameTable.structuralHash), so two equal shapes
      // always share them and two different ones almost never do. Compare them BEFORE walking the
      // tables: a field-by-field bean made the walk O(n) per write (measured 19–30 µs/field at
      // 4k fields, O(n^2) overall).
      if (fieldsHash != k.fieldsHash || elementsHash != k.elementsHash) {
        return false;
      }
      return length == k.length && objectLevel == k.objectLevel && aId == k.aId && bId == k.bId
          && op.equals(k.op) && sources.equals(k.sources) && tags.equals(k.tags)
          && sameStructure(fields, k.fields) && sameStructure(elements, k.elements);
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
    private NameTable fields;
    private NameTable elements;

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

    Builder fields(NameTable fields) {
      this.fields = fields;
      return this;
    }

    Builder elements(NameTable elements) {
      this.elements = elements;
      return this;
    }

    Cell build() {
      return scope.pool.create(length, objectLevel, sources, tags, value, op, a, b, fields, elements);
    }
  }


  /**
   * Field shapes as a {@code Map} view (names rendered through the scope's intern table). Reads
   * dominate; the view allocates only itself, never per-entry nodes.
   */
  public Map<String, Cell> fields() {
    return fieldTable.asMap(namesOrEmpty());
  }

  /** Element shapes as a {@code Map} view. */
  public Map<String, Cell> elements() {
    return elementTable.asMap(namesOrEmpty());
  }

  /**
   * The interner this cell's dense ids belong to. Every cell the pool builds gets the scope's
   * table; a cell decoded before that was impossible (structural cheapness), so a missing table
   * here means a cell built outside a scope, and its names render as empty rather than wrong.
   */
  private NameTable.NameInterner namesOrEmpty() {
    return nameTable == null ? EMPTY_NAMES : nameTable;
  }

  /** Stand-in for a cell that was never given a scope's name table. */
  private static final NameTable.NameInterner EMPTY_NAMES = new NameTable.NameInterner();

  /** The name intern table this cell's dense ids belong to. */
  NameTable.NameInterner names() {
    return nameTable;
  }

  /** The child under field {@code name}, or null (test- and walker-facing). */
  Cell getField(String name) {
    NameTable.NameInterner table = namesOrEmpty();
    return fieldTable.get(table.intern(name));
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
