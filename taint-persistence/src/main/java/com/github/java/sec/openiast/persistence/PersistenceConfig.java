package com.github.java.sec.openiast.persistence;

/**
 * Where taint data is persisted and how much disk it may use.
 *
 * <p>Disk is an operator's resource, so every bound is explicit and none is infinite. The defaults
 * are sized for a single application's agent on a shared container: a bounded area under one
 * directory, 64 MB segments, at most 512 MB total, and a 15-minute read-back window.
 *
 * @since 0.1.0
 */
public final class PersistenceConfig {

  /** Values one request tracks before persistence starts moving its oldest shapes to disk. */
  public static final int DEFAULT_HIGH_WATER_VALUES = 400_000;
  /** Persistence stops once the request is down to this many tracked values. */
  public static final int DEFAULT_LOW_WATER_VALUES = 100_000;
  /** One persisted file closes at this size; the next file opens beside it. */
  public static final long DEFAULT_SEGMENT_BYTES = 64L * 1024 * 1024;
  /** All persisted files together may occupy this much disk; the oldest is deleted past it. */
  public static final long DEFAULT_TOTAL_BYTES = 512L * 1024 * 1024;
  /** A persisted value is read back only within this age; older entries are dropped, not decoded. */
  public static final long DEFAULT_READ_BACK_TTL_MS = 15L * 60 * 1000;

  private final java.io.File directory;
  private final int highWaterValues;
  private final int lowWaterValues;
  private final long segmentBytes;
  private final long totalBytes;
  private final long readBackTtlMs;

  /**
   * Creates the configuration.
   *
   * @param directory the persistence area (created on first write); must be writable local storage
   * @param highWaterValues start persisting once a request tracks this many values
   * @param lowWaterValues stop once the request is down to this many values
   * @param segmentBytes close one persisted file at this size
   * @param totalBytes delete the oldest files past this total
   * @param readBackTtlMs drop a persisted value older than this instead of decoding it
   */
  public PersistenceConfig(
      java.io.File directory,
      int highWaterValues,
      int lowWaterValues,
      long segmentBytes,
      long totalBytes,
      long readBackTtlMs) {
    this.directory = directory;
    this.highWaterValues = highWaterValues > 0 ? highWaterValues : DEFAULT_HIGH_WATER_VALUES;
    this.lowWaterValues =
        lowWaterValues > 0 && lowWaterValues < this.highWaterValues
            ? lowWaterValues
            : DEFAULT_LOW_WATER_VALUES;
    this.segmentBytes = segmentBytes > 0 ? segmentBytes : DEFAULT_SEGMENT_BYTES;
    this.totalBytes = totalBytes >= this.segmentBytes ? totalBytes : DEFAULT_TOTAL_BYTES;
    this.readBackTtlMs = readBackTtlMs > 0 ? readBackTtlMs : DEFAULT_READ_BACK_TTL_MS;
  }

  /** The defaults in the given directory. */
  public static PersistenceConfig of(java.io.File directory) {
    return new PersistenceConfig(directory, 0, 0, 0, 0, 0);
  }

  public java.io.File directory() {
    return directory;
  }

  public int highWaterValues() {
    return highWaterValues;
  }

  public int lowWaterValues() {
    return lowWaterValues;
  }

  public long segmentBytes() {
    return segmentBytes;
  }

  public long totalBytes() {
    return totalBytes;
  }

  public long readBackTtlMs() {
    return readBackTtlMs;
  }

  @Override
  public String toString() {
    return "PersistenceConfig{dir=" + directory + ", high=" + highWaterValues
        + ", low=" + lowWaterValues + ", segment=" + segmentBytes + "B, total=" + totalBytes
        + "B, readBackTtl=" + readBackTtlMs + "ms}";
  }
}
