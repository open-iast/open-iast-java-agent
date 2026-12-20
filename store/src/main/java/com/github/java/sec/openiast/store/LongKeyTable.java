package com.github.java.sec.openiast.store;

/**
 * An open-addressed map from a packed {@code long} key to a value: the mid/long leaf index's
 * storage.
 *
 * <p>{@code HashMap<Long, V>} boxes a {@code Long} per lookup and keeps one map entry per
 * mapping. The leaf index is read on every tag of a same-shaped text, so the boxing showed up:
 * measured 27–30 ns for a long leaf lookup against 20 ns when the same lookup went through a
 * primitive-keyed table. Keys are {@code (length, sourceId)} packs and values are cells, so two
 * parallel arrays — {@code long[] keys}, {@code Object[] values} — replace every object.
 *
 * <p>Empty slot is key {@code EMPTY}, a sentinel no packed pair can produce (a pack has a non-zero
 * length). Load factor stays under 0.5 by doubling at half full, so linear probing is short.
 *
 * @since 0.3.0
 */
final class LongKeyTable<V> {

  /** The empty-slot sentinel: a real key always has a non-zero length in its high word. */
  private static final long EMPTY = 0L;

  private long[] keys;
  private Object[] values;
  private int size;

  LongKeyTable() {
    this.keys = new long[16];
    this.values = new Object[16];
  }

  /** The value for {@code key}, or {@code null} when absent. */
  V get(long key) {
    if (key == EMPTY) {
      return null; // never a real key
    }
    int mask = keys.length - 1;
    int i = slot(key, mask);
    while (true) {
      long k = keys[i];
      if (k == EMPTY) {
        return null;
      }
      if (k == key) {
        @SuppressWarnings("unchecked")
        V v = (V) values[i];
        return v;
      }
      i = (i + 1) & mask;
    }
  }

  /** Put {@code key -> value}; returns the previous value or null. Grows at half full. */
  V put(long key, V value) {
    if (key == EMPTY) {
      return null;
    }
    if ((size + 1) * 2 > keys.length) {
      grow();
    }
    int mask = keys.length - 1;
    int i = slot(key, mask);
    while (true) {
      long k = keys[i];
      if (k == EMPTY) {
        keys[i] = key;
        values[i] = value;
        size++;
        return null;
      }
      if (k == key) {
        @SuppressWarnings("unchecked")
        V previous = (V) values[i];
        values[i] = value;
        return previous;
      }
      i = (i + 1) & mask;
    }
  }

  int size() {
    return size;
  }

  void clear() {
    java.util.Arrays.fill(keys, EMPTY);
    java.util.Arrays.fill(values, null);
    size = 0;
  }

  private static int slot(long key, int mask) {
    long h = key;
    h ^= h >>> 33;
    h *= 0x9E3779B97F4A7C15L;
    h ^= h >>> 29;
    return (int) h & mask;
  }

  @SuppressWarnings("unchecked")
  private void grow() {
    long[] oldKeys = keys;
    Object[] oldValues = values;
    keys = new long[oldKeys.length << 1];
    values = new Object[oldValues.length << 1];
    size = 0;
    for (int i = 0; i < oldKeys.length; i++) {
      if (oldKeys[i] != EMPTY) {
        put(oldKeys[i], (V) oldValues[i]);
      }
    }
  }
}
