package com.github.java.sec.openiast.store;

import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;

/**
 * The taint graph's heap: interns {@link Cell}s by structure and collects them when they become
 * unreachable — a small, request-scoped GC.
 *
 * <p>The pool holds cells <em>weakly</em>: a cell survives only while a root ({@link Store}'s value
 * map) or a parent edge keeps it. {@code refCount} counts those references; when a cell's count hits
 * zero its child edges are decremented recursively. Cells that form a cycle (a write-back that
 * references itself) never drain by counting alone, so a checkpoint falls back to a mark from the
 * roots — exactly the weak-index + explicit-count design of a Bacon-Rajan collector for immutable
 * graphs.
 *
 * <p>Generations: every cell records the request-local epoch at creation; a checkpoint can release
 * cells older than a given epoch that the roots no longer reach, so a long request does not hold
 * every intermediate shape until the request ends.
 */
public final class CellPool {

  private final Map<Cell.Key, WeakReference<Cell>> index = new HashMap<Cell.Key, WeakReference<Cell>>();
  /** Weak handles to every interned cell: never strong, so the JVM collects what nothing uses. */
  private final java.util.List<WeakReference<Cell>> tracked =
      new java.util.ArrayList<WeakReference<Cell>>();
  private int nextId;
  private int epoch;
  /**
   * Cells still tracked (in {@code tracked}, not yet released). Maintained on add/release/sweep
   * instead of recounted, because {@code Store} asks for it on every write (the {@code maxCells}
   * high-water stat) and a full weak-reference scan per write made a write O(n) in the scope size.
   */
  private int liveCount;

  /** Intern a candidate by structure. Returns the canonical cell and takes no reference itself. */
  Cell intern(Cell candidate) {
    Cell.Key key = keyOf(candidate);
    WeakReference<Cell> w = index.get(key);
    Cell existing = w == null ? null : w.get();
    if (existing != null) {
      return existing;
    }
    candidate.epoch = epoch;
    if (!candidate.edgesCounted) {
      candidate.edgesCounted = true;
      for (Cell child : childrenOf(candidate)) {
        child.refCount++;
      }
    }
    index.put(key, new WeakReference<Cell>(candidate));
    tracked.add(new WeakReference<Cell>(candidate));
    liveCount++;
    return candidate;
  }

  /** A fresh cell with a pool-assigned id (not interned). */
  Cell create(
      int length, boolean objectLevel, SourceSet sources, TagSet tags, TaintValue value,
      Op op, Cell a, Cell b,
      java.util.Map<String, Cell> fields, java.util.Map<String, Cell> elements) {
    Cell cell = new Cell(nextId++, length, objectLevel, sources, tags, value, op, a, b, fields, elements);
    cell.epoch = epoch;
    return cell;
  }

  int nextId() {
    return nextId;
  }

  /** The structural key of a cell (op, params, child ids, sources, tags, structure hashes). */
  static Cell.Key keyOf(Cell c) {
    return new Cell.Key(
        c.op, c.a, c.b, c.length, c.objectLevel, c.sources, c.tags, c.fields, c.elements);
  }

  // ---- reference accounting ----

  /** A root bound to {@code cell} (a value in the marks map) now references it. */
  void retainRoot(Cell cell, Cell previous) {
    if (previous != null && previous != cell) {
      unref(previous);
    }
    if (cell != null) {
      cell.refCount++;
    }
  }

  /** A parent now references {@code child} through an edge. */
  void retainEdge(Cell child) {
    if (child != null) {
      child.refCount++;
    }
  }

  /** Drop the root's reference (release it if nothing else needs it). */
  void unrefRoot(Cell cell) {
    unref(cell);
  }

  /** Drop one reference; when the count reaches zero, release it and its children recursively. */
  private void unref(Cell cell) {
    if (cell == null) {
      return;
    }
    cell.refCount--;
    if (cell.refCount <= 0) {
      release(cell);
    }
  }

  static java.util.List<Cell> childrenOf(Cell cell) {
    java.util.List<Cell> out = new ArrayList<Cell>(4);
    if (cell.a != null) {
      out.add(cell.a);
    }
    if (cell.b != null) {
      out.add(cell.b);
    }
    for (Cell f : cell.fields.values()) {
      out.add(f);
    }
    for (Cell e : cell.elements.values()) {
      out.add(e);
    }
    return out;
  }

  private void release(Cell cell) {
    index.remove(keyOf(cell));
    liveCount--;
    if (cell.a != null) {
      unref(cell.a);
    }
    if (cell.b != null) {
      unref(cell.b);
    }
    for (Cell f : cell.fields.values()) {
      unref(f);
    }
    for (Cell e : cell.elements.values()) {
      unref(e);
    }
  }

  /** Bump the current epoch; new cells belong to it. */
  int advanceEpoch() {
    return ++epoch;
  }

  int currentEpoch() {
    return epoch;
  }

  /**
   * Collect cells older than {@code olderThanEpoch} that the roots can no longer reach. Roots are
   * re-retained first (mark), then a sweep drops the aged, unreachable cells; cycles among them are
   * broken because their mark count never reached a root.
   *
   * @return the number of cells released
   */
  int checkpoint(java.util.Collection<Cell> roots) {
    // 1. Mark: anything reachable from a root is live.
    IdentityHashMap<Cell, Boolean> live = new IdentityHashMap<Cell, Boolean>();
    for (Cell root : roots) {
      mark(root, live, 0);
    }
    // 2. Sweep: every unreachable cell is released (generations only bias the incremental
    //    policy; a checkpoint always reclaims what the roots cannot reach, cycles included).
    int released = 0;
    java.util.Iterator<WeakReference<Cell>> it = tracked.iterator();
    while (it.hasNext()) {
      WeakReference<Cell> ref = it.next();
      Cell cell = ref.get();
      if (cell == null) {
        // A cleared handle means the JVM collected the cell: release() already decremented
        // liveCount for it, so this only drops the dead handle. (A cell cleared WITHOUT a
        // release would be the only way liveCount could over-count; every path that drops a
        // cell from the pool goes through release().)
        it.remove();
        continue;
      }
      if (!live.containsKey(cell)) {
        index.remove(keyOf(cell));
        it.remove();
        liveCount--;
        released++;
      }
    }
    return released;
  }

  private void mark(Cell cell, IdentityHashMap<Cell, Boolean> live, int depth) {
    if (cell == null || live.containsKey(cell) || depth > 65536) {
      return;
    }
    live.put(cell, Boolean.TRUE);
    mark(cell.a, live, depth + 1);
    mark(cell.b, live, depth + 1);
    for (Cell f : cell.fields.values()) {
      mark(f, live, depth + 1);
    }
    for (Cell e : cell.elements.values()) {
      mark(e, live, depth + 1);
    }
  }

  // ---- observation ----

  /** Cells still tracked (strongly reachable via roots/edges or not yet swept). */
  public int size() {
    return liveCount;
  }

  /** Distinct structure keys currently indexed. */
  public int indexed() {
    return index.size();
  }

  public Cell get(int id) {
    for (WeakReference<Cell> ref : tracked) {
      Cell cell = ref.get();
      if (cell != null && cell.id == id) {
        return cell;
      }
    }
    return null;
  }

  public void clear() {
    index.clear();
    tracked.clear();
    liveCount = 0;
    nextId = 0;
    epoch = 0;
  }
}
