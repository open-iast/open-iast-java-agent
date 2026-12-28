package com.github.java.sec.openiast.store;

/**
 * A compact identity-keyed map: open addressing over two parallel arrays.
 *
 * <p>Two key modes. STRONG (the default) compares the key object itself. WEAK compares through a
 * {@link java.lang.ref.WeakReference} so the table never keeps a request value's text alive: the
 * store's cells may outlive the application's use of the string (a sink expands a slice it
 * already recorded), but a value the application dropped must be collectable. A cleared
 * reference is a dead entry: lookups miss it, iteration skips it, and a sweep can drop it.
 *
 * <p>{@code IdentityHashMap} is the semantics the store needs (identity, not {@code equals}: two
 * equal strings from two parameters are different data), but it costs a table entry plus two slots
 * of slack per key. A taint store keeps one entry per tracked value, so the difference is the
 * whole memory question: this table is a power-of-two {@code Object[]} of alternating key/value
 * pairs — about 16 bytes of table per entry at a 0.5 load, with no per-entry objects, no iterator,
 * and no views.
 *
 * <p>Keys are compared with {@code ==}. A key may be null-sentinel-free: {@code clear()} is the
 * only bulk operation; iteration goes through {@link #forEach(EntryVisitor)} so walking a scope
 * allocates nothing.
 *
 * @since 0.2.0
 */
final class IdentityTable<V> {

  /** A visitor over every live key/value pair; the values handed out are the stored ones. */
  interface EntryVisitor<V> {
    void visit(Object key, V value);
  }

  private Object[] table; // [k0, v0, k1, v1, ...] — an empty slot has key == null
  private int size;
  /**
   * Whether keys are held strongly. WEAK tables store a {@code WeakReference} in the key slot and
   * compare referents, so a request's text is collectable while its cell graph stays indexed.
   */
  private final boolean weakKeys;

  IdentityTable() {
    this(false);
  }

  IdentityTable(boolean weakKeys) {
    this.weakKeys = weakKeys;
    this.table = new Object[32];
  }

  /**
   * Wraps a key as the key slot stores it: the key itself (strong) or a weak reference (weak).
   * A weak slot for a null key is null, so the empty-slot sentinel stays null.
   */
  private Object keySlot(Object key) {
    return key == null ? null : (weakKeys ? new java.lang.ref.WeakReference<Object>(key) : key);
  }

  /** The referent of a key slot, or null when the slot is empty or its reference was cleared. */
  private Object keyOf(Object slot) {
    if (slot == null) {
      return null;
    }
    if (!weakKeys) {
      return slot;
    }
    return ((java.lang.ref.WeakReference<?>) slot).get();
  }

  /** Whether two key slots name the same identity (a cleared weak slot names nothing). */
  private boolean sameKey(Object slot, Object key) {
    return keyOf(slot) == key && key != null;
  }

  private static int index(Object key, int slots) {
    int h = System.identityHashCode(key);
    h ^= h >>> 16; // spread: String identity hashes cluster in the low bits
    return h & (slots - 1);
  }

  /**
   * The slot (byte array index) of {@code key}: its home pair, then linear probe. The mask
   * {@code pairs*2 - 2} wraps the PAIR index (not the slot index), so a step always lands on a
   * key slot. The table is never full (it grows at 50% load), so the walk terminates.
   */
  /**
   * The slot (byte array index) of {@code key}: its home pair, then linear probe. The mask
   * {@code pairs*2 - 2} wraps the PAIR index (not the slot index), so a step always lands on a
   * key slot. The table is never full (it grows at 50% load), so the walk terminates.
   */
  private int slotOf(Object key) {
    int pairs = table.length >> 1;
    int at = index(key, pairs) << 1;
    int wrap = (pairs * 2) - 2;
    while (true) {
      Object slot = table[at];
      if (slot == null || sameKey(slot, key)) {
        return at;
      }
      at = (at + 2) & wrap;
    }
  }

  int size() {
    return size;
  }

  V get(Object key) {
    if (key == null) {
      return null;
    }
    int at = slotOf(key);
    return sameKey(table[at], key) ? cast(table[at + 1]) : null;
  }

  /** Put and return the previous value (null when the key was new). */
  V put(Object key, V value) {
    if (key == null) {
      return null;
    }
    int at = slotOf(key);
    if (sameKey(table[at], key)) {
      @SuppressWarnings("unchecked")
      V previous = (V) table[at + 1];
      table[at + 1] = value;
      return previous;
    }
    table[at] = keySlot(key);
    table[at + 1] = value;
    size++;
    if (size * 2 > (table.length >> 1)) {
      grow();
    }
    return null;
  }

  /** Remove and return the value, or null when the key was absent. */
  V remove(Object key) {
    if (key == null) {
      return null;
    }
    int at = slotOf(key);
    if (!sameKey(table[at], key)) {
      return null;
    }
    V removed = cast(table[at + 1]);
    table[at] = null;
    table[at + 1] = null;
    size--;
    rehashRun(at);
    return removed;
  }

  /** Clear a dead weak slot wholesale (used by iteration when a reference was collected). */
  void dropSlot(Object rawSlot, Object value) {
    for (int at = 0; at < table.length; at += 2) {
      if (table[at] == rawSlot && table[at + 1] == value) {
        table[at] = null;
        table[at + 1] = null;
        size--;
        rehashRun(at);
        return;
      }
    }
  }

  /** Clear a slot without a backward shift: only correct for a bulk clear. */
  void removeWithoutShift(Object key) {
    int at = slotOf(key);
    if (sameKey(table[at], key)) {
      table[at] = null;
      table[at + 1] = null;
      size--;
    }
  }

  private void rehashRun(int hole) {
    int pairs = table.length >> 1;
    int steps = pairs;
    int at = (hole + 2) & (pairs * 2 - 2);
    while (steps-- > 0 && table[at] != null) {
      Object slot = table[at];
      Object v = table[at + 1];
      Object live = keyOf(slot);
      table[at] = null;
      table[at + 1] = null;
      size--;
      if (live != null) {
        int home = slotOf(live);
        table[home] = slot;
        table[home + 1] = v;
        size++;
      }
      at = (at + 2) & (pairs * 2 - 2);
    }
  }

  void forEach(EntryVisitor<V> visitor) {
    for (int at = 0; at < table.length; at += 2) {
      Object slot = table[at];
      if (slot == null) {
        continue;
      }
      Object key = keyOf(slot);
      if (key == null) {
        // A weak slot whose referent was collected: the entry is dead, not a visitor's key.
        continue;
      }
      visitor.visit(key, cast(table[at + 1]));
    }
  }

  /** Copy every live key/value into a fresh table (a cheap {@code putAll} for a snapshot). */
  void copyInto(IdentityTable<V> target) {
    for (int at = 0; at < table.length; at += 2) {
      Object slot = table[at];
      if (slot == null) {
        continue;
      }
      Object key = keyOf(slot);
      if (key != null) {
        target.put(key, cast(table[at + 1]));
      }
    }
  }

  /**
   * Drop every entry whose weak reference was cleared, and answer how many were dropped. Called
   * by a checkpoint so a dead entry does not hold its cell forever through the value slot.
   */
  int sweepClearedWeakKeys() {
    if (!weakKeys) {
      return 0;
    }
    int dropped = 0;
    for (int at = 0; at < table.length; at += 2) {
      Object slot = table[at];
      if (slot != null && keyOf(slot) == null) {
        table[at] = null;
        table[at + 1] = null;
        size--;
        dropped++;
      }
    }
    if (dropped > 0) {
      // Reinsert every surviving run so no lookup stops at a hole.
      Object[] snapshot = table.clone();
      java.util.Arrays.fill(table, null);
      size = 0;
      for (int at = 0; at < snapshot.length; at += 2) {
        Object slot = snapshot[at];
        Object key = keyOf(slot);
        // The referent may be collected between the drop scan and this reinsert: the entry is
        // then dead, not lost. Comparing this count against the pre-sweep size made a legal
        // collection race fail the request's checkpoint (CI: "weak sweep lost entries:
        // 53508 -> 52337"), so the sweep only promises its own arithmetic, not the GC's timing.
        if (key != null) {
          int home = slotOf(key);
          table[home] = slot;
          table[home + 1] = snapshot[at + 1];
          size++;
        }
      }
    }
    return dropped;
  }

  void clear() {
    java.util.Arrays.fill(table, null);
    size = 0;
  }

  @SuppressWarnings("unchecked")
  private static <V> V cast(Object o) {
    return (V) o;
  }

  private void grow() {
    Object[] old = table;
    Object[] grown = new Object[old.length << 1];
    table = grown;
    for (int at = 0; at < old.length; at += 2) {
      Object slot = old[at];
      if (slot == null) {
        continue;
      }
      // Reinsert by the KEY's identity, not the slot's: in weak mode the slot is a WeakReference
      // whose own hash is unrelated to the referent (a wrong home slot here silently lost entries
      // after the first resize — measured 65/101).
      Object key = keyOf(slot);
      if (key == null) {
        continue;
      }
      int home = slotOf(key);
      grown[home] = slot;
      grown[home + 1] = old[at + 1];
    }
  }
}
