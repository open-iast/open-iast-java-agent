package com.github.java.sec.openiast.persistence;

/**
 * Where one value's persisted graph lives.
 *
 * <p>Keyed by the value's identity hash (the store's identity model: two equal strings from two
 * parameters are different data). A hash is not unique, so the row also keeps a weak reference to
 * the value: a read-back verifies it and treats a mismatch as a miss, never as another value's
 * graph.
 *
 * @since 0.1.0
 */
final class PersistedValue {

  final int valueHash;
  /** Weak so holding this index never keeps a request's values alive. */
  final java.lang.ref.WeakReference<Object> weakValue;
  /** The file this graph was written to. */
  final long fileId;
  /** Byte offset and length inside that file. */
  final long offset;
  final long length;
  /** When the bytes were written: the read-back TTL and eviction both read it. */
  final long writtenAtMs;

  PersistedValue(Object value, long fileId, long offset, long length, long writtenAtMs) {
    this.valueHash = System.identityHashCode(value);
    this.weakValue = new java.lang.ref.WeakReference<Object>(value);
    this.fileId = fileId;
    this.offset = offset;
    this.length = length;
    this.writtenAtMs = writtenAtMs;
  }

  /** Whether this row was written for {@code value} (identity, not equals). */
  boolean matches(Object value) {
    Object held = weakValue.get();
    return held != null && held == value;
  }

  @Override
  public String toString() {
    return "PersistedValue{file=" + fileId + ", off=" + offset + ", len=" + length + '}';
  }
}
