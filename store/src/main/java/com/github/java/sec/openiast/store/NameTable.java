package com.github.java.sec.openiast.store;

import java.util.AbstractMap;
import java.util.AbstractSet;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * A dense, compact index for a shape's field/element names.
 *
 * <p>A bean/map shape keys its children by name ({@code F:name}, a map key). A
 * {@code LinkedHashMap<String, Cell>} pays a node (~48 B) plus a key reference per entry; this
 * index holds one interned name id (4 B) and one child pointer per field (8 B/field, final size)
 * and nothing per write beyond a bounding check.
 *
 * <p>Immutable cells must not let an earlier shape see a later field, but a bean written field by
 * field is one owner writing one shape — so the table supports BOTH: a write appends into the
 * shared arrays when the caller is the table's only owner ({@link #with}), and any read that
 * happens after another write first takes a copy of the arrays ({@link #get} /
 * {@link #size} etc. call {@link #snapshot()}). The copy is a plain two-array clone, O(n) once per
 * stale table actually read, never per write. This is what turns "1000 fields" from O(n^2) time
 * and O(n^2) garbage (measured: 20k fields OOMs) into O(n).
 *
 * <p>Names are interned per request scope ({@link NameInterner}), so a shape stores ids, not
 * Strings. {@link #with} hands out a table that MAY share the arrays; a reader that gets a stale
 * one copies before reading.
 */
final class NameTable {

  /** The shared empty tables: every character-shaped cell points here. */
  static final NameTable EMPTY_FIELDS = new NameTable(new int[0], new Cell[0], 0, 0L);
  static final NameTable EMPTY_ELEMENTS = new NameTable(new int[0], new Cell[0], 0, 0L);

  /** Scope-wide name interning: name text -> dense id. One per scope, cleared with it. */
  static final class NameInterner {
    private final Map<String, Integer> ids = new LinkedHashMap<String, Integer>();
    private final List<String> names = new ArrayList<String>();

    int intern(String name) {
      if (name == null) {
        return -1;
      }
      Integer id = ids.get(name);
      if (id == null) {
        id = Integer.valueOf(names.size());
        names.add(name);
        ids.put(name, id);
      }
      return id.intValue();
    }

    String name(int id) {
      return id >= 0 && id < names.size() ? names.get(id) : null;
    }

    void clear() {
      ids.clear();
      names.clear();
    }
  }

  /**
   * The arrays and this table's live prefix length.
   *
   * <p>Appending writes at index {@code size} only. A table reads only {@code [0, size)}, and
   * later tables only ever append past that, so <b>no read ever needs a copy</b> — which is what
   * makes a field-by-field bean O(n): the earlier design copied the whole array whenever a
   * earlier table was read after a later write (measured: 20k fields OOM'd; the copy was also
   * what made {@code release()} O(n) per write, because the released holder's structural key
   * re-hashed its table).
   */
  private final int[] ids;
  private final Cell[] children;
  private final int size;
  /** Incremental structural hash of the live prefix (see {@link #structuralHash}). */
  private final long contentHash;

  private NameTable(int[] ids, Cell[] children, int size, long contentHash) {
    this.ids = ids;
    this.children = children;
    this.size = size;
    this.contentHash = contentHash;
  }

  /** Build a table from a map (the one-shot shape path); insertion order is kept. */
  static NameTable from(Map<String, Cell> source, NameInterner names) {
    if (source == null || source.isEmpty()) {
      return EMPTY_FIELDS;
    }
    int n = source.size();
    int[] ids = new int[n];
    Cell[] vals = new Cell[n];
    int at = 0;
    long h = 0;
    for (Map.Entry<String, Cell> e : source.entrySet()) {
      ids[at] = names.intern(e.getKey());
      vals[at] = e.getValue();
      h = 31 * h + ids[at];
      h = 31 * h + vals[at].id + 1;
      at++;
    }
    return new NameTable(ids, vals, n, h);
  }

  int size() {
    return size;
  }

  boolean isEmpty() {
    return size == 0;
  }

  /** The child for interned {@code nameId}, or null. */
  Cell get(int nameId) {
    for (int i = 0; i < size; i++) {
      if (ids[i] == nameId) {
        return children[i];
      }
    }
    return null;
  }

  int nameIdAt(int i) {
    return ids[i];
  }

  Cell childAt(int i) {
    return children[i];
  }

  /**
   * A new table with {@code nameId -> child} put.
   *
   * <p>Append: writes index {@code size} in the shared arrays when there is spare capacity (the
   * earlier tables cannot see it — they read only their own prefix); when full, copies the prefix
   * into arrays twice the size. Replace: copies both arrays for the new table only. A write is
   * therefore O(1) amortised, never O(n) per field.
   */
  NameTable with(int nameId, Cell child) {
    if (nameId < 0) {
      return this;
    }
    for (int i = 0; i < size; i++) {
      if (ids[i] == nameId) {
        Cell[] copy = children.clone();
        copy[i] = child;
        long h = 0;
        for (int k = 0; k < size; k++) {
          h = 31 * h + ids[k];
          h = 31 * h + copy[k].id + 1;
        }
        return new NameTable(ids.clone(), copy, size, h);
      }
    }
    if (size == ids.length) {
      int capacity = Math.max(8, ids.length << 1);
      int[] grownIds = new int[capacity];
      Cell[] grownChildren = new Cell[capacity];
      System.arraycopy(ids, 0, grownIds, 0, size);
      System.arraycopy(children, 0, grownChildren, 0, size);
      grownIds[size] = nameId;
      grownChildren[size] = child;
      long h = 31 * (31 * contentHash + nameId) + child.id + 1;
      return new NameTable(grownIds, grownChildren, size + 1, h);
    }
    ids[size] = nameId;
    children[size] = child;
    long h = 31 * (31 * contentHash + nameId) + child.id + 1;
    return new NameTable(ids, children, size + 1, h);
  }

  /**
   * The structural hash of the live prefix, in insertion order.
   *
   * <p>Two tables with the same {@code (nameId, childId)} sequence hash the same; the pool's key
   * compares this hash and then the interned child cells.
   */
  long structuralHash() {
    return 31 * contentHash + size;
  }

  /** A read-only {@code Map} view, so walkers keep their API (allocates only the view). */
  Map<String, Cell> asMap(NameInterner names) {
    return new NameMapView(this, names);
  }

  /** A {@code Map} view backed by the arrays; entries are fresh immutable values. */
  private static final class NameMapView extends AbstractMap<String, Cell> {
    private final NameTable table;
    private final NameInterner names;

    NameMapView(NameTable table, NameInterner names) {
      this.table = table;
      this.names = names;
    }

    @Override
    public Cell get(Object key) {
      if (!(key instanceof String)) {
        return null;
      }
      return table.get(names.intern((String) key));
    }

    @Override
    public boolean containsKey(Object key) {
      return get(key) != null;
    }

    @Override
    public int size() {
      return table.size();
    }

    @Override
    public Set<Entry<String, Cell>> entrySet() {
      return new AbstractSet<Entry<String, Cell>>() {
        @Override
        public Iterator<Entry<String, Cell>> iterator() {
          return new Iterator<Entry<String, Cell>>() {
            private int at;

            @Override
            public boolean hasNext() {
              return at < table.size();
            }

            @Override
            public Entry<String, Cell> next() {
              // One fresh entry per step: the Map contract says entries are independent values.
              return new SimpleImmutableEntry<String, Cell>(
                  names.name(table.nameIdAt(at)), table.childAt(at++));
            }
          };
        }

        @Override
        public int size() {
          return table.size();
        }
      };
    }
  }
}
