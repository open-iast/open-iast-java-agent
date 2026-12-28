package com.github.java.sec.openiast.persistence;

import com.github.java.sec.openiast.store.Cell;
import com.github.java.sec.openiast.store.GraphCodec;
import com.github.java.sec.openiast.store.SourceTable;
import com.github.java.sec.openiast.store.Store;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Persists a request's taint data to disk so the in-memory store can stay small.
 *
 * <p>The in-memory store is the primary copy; this layer is its disk-backed extension for long
 * requests. When a request tracks more values than {@link PersistenceConfig#highWaterValues()},
 * it encodes the oldest values' cell graphs with {@link GraphCodec} into a file under one
 * directory and releases them from the store. A value whose graph is still needed later (a
 * finding reported after the response, a console batch that re-renders slices) is decoded back and
 * re-attached, and the same slices expand as before.
 *
 * <p><b>Disk management belongs to this module</b>, so every rule lives here and nowhere else:
 *
 * <ul>
 *   <li><b>Bounded area</b>: every file is a child of {@link PersistenceConfig#directory()}.
 *   <li><b>Rotation</b>: a file closes at {@link PersistenceConfig#segmentBytes()}.
 *   <li><b>Total budget</b>: once all files pass {@link PersistenceConfig#totalBytes()}, the OLDEST
 *       file is deleted with its index rows — oldest-first, like a log rotation.
 *   <li><b>Read-back TTL</b>: a value older than {@link PersistenceConfig#readBackTtlMs()} is
 *       dropped on read-back, not decoded: a stale slice is not worth disk traffic.
 *   <li><b>Cleanup</b>: {@link #close()} deletes the area; {@link #sweepOrphans(File)} removes
 *       files a previous process left behind.
 * </ul>
 *
 * <p><b>Two release modes.</b> {@link #persist(Object)} keeps a read-back row (weak identity
 * handle + offset), so the value can come back. {@link #persistAndRelease(Object)} writes the bytes
 * and drops the store's last reference with no read-back row — the mode that actually frees a live
 * request's graph: the row itself can cost more than the cell it replaces for a small shape.
 *
 * <p>Threading: one instance per request thread, driven from boundary-safe points
 * ({@link #tick()}). The read-back rows and file handles are not shared between threads.
 *
 * @since 0.1.0
 */
public final class TaintPersistence {

  private final PersistenceConfig config;
  private final Map<Integer, PersistedValue> index = new HashMap<Integer, PersistedValue>();
  private final List<SegmentFile> files = new ArrayList<SegmentFile>();
  /** Picks which values leave memory first; defaults to a deterministic identity-hash order. */
  private final ValueOrder order;

  private long persistedValues;
  private long readBackValues;
  private long discardedValues;
  private long releasedValues;
  private long corruptedEntries;
  private long writtenBytes;
  private boolean closed;

  /**
   * Orders values for persistence: higher score = move to disk sooner.
   *
   * @since 0.1.0
   */
  public interface ValueOrder {
    int score(Object value);
  }

  private static final ValueOrder IDENTITY_HASH_ORDER =
      new ValueOrder() {
        @Override
        public int score(Object value) {
          // Deterministic across two ticks on one thread, so a value's fate does not flip-flop.
          int h = System.identityHashCode(value);
          h ^= h >>> 16;
          return h & 0x7fff;
        }
      };

  /**
   * Opens a persistence area.
   *
   * @param config the area, water marks and disk budget
   */
  public TaintPersistence(PersistenceConfig config) {
    this(config, IDENTITY_HASH_ORDER);
  }

  public TaintPersistence(PersistenceConfig config, ValueOrder order) {
    this.config = config;
    this.order = order == null ? IDENTITY_HASH_ORDER : order;
  }

  /**
   * One maintenance tick on the request thread: past the high-water mark, move enough values to
   * disk to reach the low-water mark.
   *
   * <p>Called by the product engine at a boundary-safe point (a sink decision), never from a woven
   * JDK hook.
   *
   * @return how many values were persisted this tick
   */
  public int tick() {
    if (closed) {
      return 0;
    }
    int tracked = Store.trackedValues();
    if (tracked < config.highWaterValues()) {
      return 0;
    }
    int needed = tracked - config.lowWaterValues();
    if (needed <= 0) {
      return 0;
    }
    // Loop until the low-water mark is reached: `entries` is a snapshot, and a value whose
    // `persist` failed (cap, no cell) must not silently leave the request above the mark. The
    // pass bound stops a pathological scope from looping forever.
    int moved = 0;
    int passes = 0;
    while (moved < needed && passes++ < 4) {
      List<Object[]> entries = Store.entries();
      entries.sort((a, b) -> Integer.compare(order.score(b[0]), order.score(a[0])));
      boolean progress = false;
      for (int i = 0; i < entries.size() && moved < needed; i++) {
        if (persist(entries.get(i)[0])) {
          moved++;
          progress = true;
        }
      }
      if (!progress) {
        break;
      }
    }
    return moved;
  }

  /**
   * Persist one value with a read-back row. The graph is encoded first and released second, so a
   * failed write leaves the value in memory rather than losing its shape.
   *
   * @param value a value the current scope tracks
   * @return true when the value reached disk
   */
  public boolean persist(Object value) {
    return persist(value, false);
  }

  /**
   * Persist one value and drop the store's last reference: no read-back row, the memory is the
   * point.
   *
   * @param value a value the current scope tracks
   * @return true when the value reached disk
   */
  public boolean persistAndRelease(Object value) {
    return persist(value, true);
  }

  private boolean persist(Object value, boolean releaseOnly) {
    if (closed || value == null) {
      return false;
    }
    // cellOf promotes an inline short mark, which is exactly what persistence needs to encode:
    // every tier is representable as a cell graph, so the spill covers both (the tiny values
    // pay one cell at spill time, which is cheaper than keeping them in the weak tables forever).
    Cell cell = Store.cellOf(value);
    if (cell == null) {
      return false;
    }
    SourceTable sources = Store.currentSources();
    if (sources == null) {
      return false;
    }
    byte[] bytes = GraphCodec.encode(cell, sources);
    if (bytes == null || bytes.length == 0) {
      return false;
    }
    try {
      SegmentFile file = fileFor(bytes.length);
      long at = file.append(bytes);
      if (releaseOnly) {
        Store.forget(value);
        releasedValues++;
      } else {
        Store.detach(value);
        index.put(System.identityHashCode(value),
            new PersistedValue(value, file.id, at, bytes.length, System.currentTimeMillis()));
      }
      writtenBytes += bytes.length;
      persistedValues++;
      return true;
    } catch (IOException writeFailed) {
      return false;
    }
  }

  /**
   * Read a persisted value's graph back and attach it to this thread's scope.
   *
   * @param value a value whose graph was persisted with {@link #persist(Object)}
   * @return the attached cell, or null when nothing is persisted for it (or the entry expired)
   */
  public Cell readBack(Object value) {
    if (closed || value == null) {
      return null;
    }
    PersistedValue row = index.get(System.identityHashCode(value));
    if (row == null || !row.matches(value)) {
      return null;
    }
    if (System.currentTimeMillis() - row.writtenAtMs > config.readBackTtlMs()) {
      index.remove(System.identityHashCode(value));
      discardedValues++;
      return null;
    }
    SegmentFile file = fileById(row.fileId);
    if (file == null) {
      // The file was evicted to make room: the row dies with it.
      index.remove(System.identityHashCode(value));
      discardedValues++;
      return null;
    }
    try {
      byte[] bytes = file.read(row.offset, row.length);
      GraphCodec.Graph graph = GraphCodec.decode(bytes);
      if (graph == null || graph.root == null) {
        corruptedEntries++;
        discardedValues++;
        index.remove(System.identityHashCode(value));
        return null;
      }
      Cell attached = Store.attachRoot(value, graph.root);
      index.remove(System.identityHashCode(value));
      readBackValues++;
      return attached;
    } catch (IOException | RuntimeException unreadable) {
      corruptedEntries++;
      discardedValues++;
      index.remove(System.identityHashCode(value));
      return null;
    }
  }

  /** Whether {@code value}'s graph currently lives on disk with a read-back row. */
  public boolean isPersisted(Object value) {
    PersistedValue row = index.get(System.identityHashCode(value));
    return row != null && row.matches(value);
  }

  // ---- the persisted area's lifecycle ----

  private SegmentFile fileFor(int bytes) throws IOException {
    SegmentFile last = files.isEmpty() ? null : files.get(files.size() - 1);
    if (last == null || last.length() + bytes > config.segmentBytes()) {
      last = openFile();
    }
    return last;
  }

  private SegmentFile openFile() throws IOException {
    Files.createDirectories(config.directory().toPath());
    long id = System.currentTimeMillis() * 1000L + files.size();
    Path path = new File(config.directory(), "taint-" + id + ".dat").toPath();
    SegmentFile file = new SegmentFile(id, path);
    files.add(file);
    enforceTotalBudget();
    return file;
  }

  /**
   * The total-disk budget: delete the oldest files (and every index row pointing at them) until
   * all files fit. Runs on every new file, so it is O(#files), not per value.
   */
  private void enforceTotalBudget() {
    long total = 0;
    for (SegmentFile f : files) {
      total += f.length();
    }
    while (total > config.totalBytes() && files.size() > 1) {
      SegmentFile oldest = files.get(0);
      total -= oldest.length();
      files.remove(0);
      dropRowsFor(oldest.id);
      oldest.delete();
    }
  }

  private void dropRowsFor(long fileId) {
    java.util.Iterator<Map.Entry<Integer, PersistedValue>> it = index.entrySet().iterator();
    while (it.hasNext()) {
      if (it.next().getValue().fileId == fileId) {
        it.remove();
        discardedValues++;
      }
    }
  }

  private SegmentFile fileById(long id) {
    for (SegmentFile f : files) {
      if (f.id == id) {
        return f;
      }
    }
    return null;
  }

  /** Delete the whole area: every file and the index. Called at shutdown. */
  public void close() {
    if (closed) {
      return;
    }
    closed = true;
    for (SegmentFile f : files) {
      f.delete();
    }
    files.clear();
    index.clear();
  }

  /** Names of files a previous process left in this directory. */
  public static String[] orphanedFiles(File directory) {
    String[] names = directory.list();
    if (names == null) {
      return new String[0];
    }
    List<String> out = new ArrayList<String>();
    for (String n : names) {
      if (n.startsWith("taint-") && n.endsWith(".dat")) {
        out.add(n);
      }
    }
    return out.toArray(new String[0]);
  }

  /** Delete files a previous process left behind in this directory. */
  public static int sweepOrphans(File directory) {
    int removed = 0;
    for (String n : orphanedFiles(directory)) {
      if (new File(directory, n).delete()) {
        removed++;
      }
    }
    return removed;
  }

  // ---- operator numbers ----

  public long persistedValues() {
    return persistedValues;
  }

  public long readBackValues() {
    return readBackValues;
  }

  public long discardedValues() {
    return discardedValues;
  }

  /** Values persisted in release-only mode (written, no read-back row). */
  public long releasedValues() {
    return releasedValues;
  }

  public long corruptedEntries() {
    return corruptedEntries;
  }

  public long writtenBytes() {
    return writtenBytes;
  }

  public int fileCount() {
    return files.size();
  }

  public int indexedValues() {
    return index.size();
  }

  public PersistenceConfig config() {
    return config;
  }

  @Override
  public String toString() {
    return "TaintPersistence{files=" + files.size() + ", rows=" + index.size()
        + ", persisted=" + persistedValues + ", readBack=" + readBackValues
        + ", released=" + releasedValues + ", discarded=" + discardedValues
        + ", bytes=" + writtenBytes + '}';
  }

  /** One rotation unit: an append-only data file plus its open handle. */
  private static final class SegmentFile {
    final long id;
    final Path path;
    private RandomAccessFile file;
    private long length;

    SegmentFile(long id, Path path) throws IOException {
      this.id = id;
      this.path = path;
      this.file = new RandomAccessFile(path.toFile(), "rw");
    }

    long length() {
      return length;
    }

    /** Append {@code bytes} and answer the offset it starts at. */
    long append(byte[] bytes) throws IOException {
      long at = length;
      file.write(bytes);
      length += bytes.length;
      return at;
    }

    byte[] read(long offset, long count) throws IOException {
      file.seek(offset);
      byte[] out = new byte[(int) count];
      file.readFully(out);
      return out;
    }

    void delete() {
      if (file != null) {
        try {
          file.close();
        } catch (IOException ignored) {
          // A handle that failed to close still leaves a deletable file.
        }
        file = null;
      }
      try {
        Files.deleteIfExists(path);
      } catch (IOException ignored) {
        // A file the OS will not release is swept at next startup (sweepOrphans).
      }
    }
  }
}
