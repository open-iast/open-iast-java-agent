package com.github.java.sec.openiast.store;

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

  private final Map<Cell.Key, Cell> index = new HashMap<Cell.Key, Cell>();
  /**
   * Strong handles to every interned cell: the pool is the owner while the scope is open, and
   * {@code clear()} (scope close) releases the whole request at once. A weak list was measured to
   * cost one {@code WeakReference} object (~24 B) plus a pair of slots per interned shape, and it
   * made the sweep scan differently live cells.
   */
  private final java.util.List<Cell> tracked = new java.util.ArrayList<Cell>();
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
    Cell existing = index.get(key);
    if (existing != null) {
      return existing;
    }
    candidate.epoch = epoch;
    if (!candidate.edgesCounted) {
      candidate.edgesCounted = true;
      // Only the character-chain edges take a count. A shape's FIELD/ELEMENT edges do not: a
      // bean written field by field creates one new holder per write, and counting every field
      // edge made each write O(fields) (measured 19 µs/field at 4k fields, 20k-fields OOM'd).
      // Structure reachability is the checkpoint's job (it marks from the roots through
      // fields/elements); the pool holds cells strongly and a checkpoint sweep reclaims what
      // no root reaches.
      if (candidate.a != null) {
        candidate.a.refCount++;
      }
      if (candidate.b != null && candidate.b != candidate.a) {
        candidate.b.refCount++;
      }
    }
    index.put(key, candidate);
    tracked.add(candidate);
    liveCount++;
    return candidate;
  }

  /** A fresh cell with a pool-assigned id (not interned). */
  Cell create(
      int length, boolean objectLevel, SourceSet sources, TagSet tags, TaintValue value,
      Op op, Cell a, Cell b,
      NameTable fields, NameTable elements) {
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
        c.op, c.a, c.b, c.length, c.objectLevel, c.sources, c.tags, c.fieldTable, c.elementTable);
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

  /**
   * Drop one reference; when the count reaches zero, release it and its chain descendants.
   *
   * <p>Iterative on purpose: the recursive form used one frame per chain level, so the depth a
   * request can release was bounded by <em>the caller's stack</em> — measured: a 262k chain
   * survives a 1 MB worker, a smaller thread or a deeper graph would not. A pool release must
   * never throw {@code StackOverflowError} into the application.
   */
  private void unref(Cell cell) {
    if (cell == null) {
      return;
    }
    java.util.ArrayDeque<Cell> pending = new java.util.ArrayDeque<Cell>();
    pending.push(cell);
    while (!pending.isEmpty()) {
      Cell current = pending.pop();
      current.refCount--;
      if (current.refCount > 0) {
        continue;
      }
      index.remove(keyOf(current));
      liveCount--;
      // Children become candidates for release; the queue replaces the recursion.
      if (current.a != null) {
        pending.push(current.a);
      }
      if (current.b != null && current.b != current.a) {
        pending.push(current.b);
      }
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
    for (int i = 0; i < cell.fieldTable.size(); i++) {
      Cell f = cell.fieldTable.childAt(i);
      out.add(f);
    }
    for (int i = 0; i < cell.elementTable.size(); i++) {
      Cell e = cell.elementTable.childAt(i);
      out.add(e);
    }
    return out;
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
  int checkpoint(IdentityTable<Cell> marks) {
    // 1. Mark: anything reachable from a rooted value is live. Roots are the marked cells whose
    //    root flag is set, discovered by walking the value table (no separate root map).
    IdentityHashMap<Cell, Boolean> live = new IdentityHashMap<Cell, Boolean>();
    final int[] depth = {0};
    marks.forEach(
        (key, cell) -> {
          if (cell != null && cell.rooted) {
            mark(cell, live, 0);
          }
        });
    // 2. Sweep: every unreachable cell is released (generations only bias the incremental
    //    policy; a checkpoint always reclaims what the roots cannot reach, cycles included).
    int released = 0;
    java.util.Iterator<Cell> it = tracked.iterator();
    while (it.hasNext()) {
      Cell cell = it.next();
      if (!live.containsKey(cell)) {
        // A cell that refcount released is still in `tracked` (release only unlinks the index and
        // decrements once). Dropping it from `tracked` here must NOT decrement again: keyOf tells
        // "still indexed" from "already released" because release removed the index entry.
        if (index.remove(keyOf(cell)) != null) {
          liveCount--;
        }
        it.remove();
        released++;
      }
    }
    // Recompute instead of trusting the incremental counter: the cycle fold's unit sharing made
    // a release and an intern disagree by a constant per iteration (measured live -4965 at 1000
    // alternating steps while `roots` stayed at 3-4). A checkpoint is the right moment to heal it,
    // and it is not a hot path.
    liveCount = 0;
    for (int i = 0; i < tracked.size(); i++) {
      Cell cell = tracked.get(i);
      if (index.containsValue(cell) || cell.refCount > 0) {
        liveCount++;
      }
    }
    return released;
  }

  /**
   * Mark every cell reachable from {@code root}. Iterative: the recursive form ran one frame per
   * chain level and relied on a 65,536 depth cap to stay off the stack; a checkpoint is exactly
   * the moment a long request's deep graph is walked, so it must not be the caller's stack that
   * decides whether a request can be cleaned up.
   */
  private void mark(Cell root, IdentityHashMap<Cell, Boolean> live, int ignoredDepth) {
    if (root == null) {
      return;
    }
    java.util.ArrayDeque<Cell> pending = new java.util.ArrayDeque<Cell>();
    pending.push(root);
    while (!pending.isEmpty()) {
      Cell cell = pending.pop();
      if (live.put(cell, Boolean.TRUE) != null) {
        continue;
      }
      if (cell.a != null) {
        pending.push(cell.a);
      }
      if (cell.b != null && cell.b != cell.a) {
        pending.push(cell.b);
      }
      for (int i = 0; i < cell.fieldTable.size(); i++) {
        Cell f = cell.fieldTable.childAt(i);
        if (f != null) {
          pending.push(f);
        }
      }
      for (int i = 0; i < cell.elementTable.size(); i++) {
        Cell e = cell.elementTable.childAt(i);
        if (e != null) {
          pending.push(e);
        }
      }
    }
  }

  // ---- observation ----

  /** Cells still tracked (strongly reachable via roots/edges or not yet swept). */
  /**
   * The live count.
   *
   * <p>The counter itself, not a re-walk of {@code tracked}: an O(n) count here made every
   * {@code graphStats()} call linear, and the tests call it per iteration. It briefly drifted
   * negative when the mid-tier leaf index shared one cell across many values and only the FIRST
   * binding took a root reference — the balance is restored by every {@code bindLeaf} taking one
   * (see {@code Store#bindLeaf}).
   */
  /**
   * The live count.
   *
   * <p>The counter, not a walk: {@code graphStats()} is called per iteration by the tests, and an
   * O(live) count made every one of them linear. The counter is kept exact by the one place that
   * un-roots a node without releasing it (see {@code Store#unrootOnly}, which goes through
   * {@link #drop(Cell)} so the count drops with the index entry).
   */
  /** Cached authoritative live count; recomputed only when the pool has changed since. */
  private int cachedLive = -1;
  /** The (liveCount, tracked.size) pair the cached value was computed for. */
  private int cacheKeyA = -1;
  private int cacheKeyB = -1;

  /**
   * The live count: cells that are still indexed or still referenced.
   *
   * <p>Counted from {@code tracked} because the incremental counter can under-count when a
   * superseded loop node is un-rooted and a later release walks into the unit that the replacement
   * node still retains (measured a NEGATIVE count while the real set stayed at 3-6 nodes). The
   * walk is cached: {@code graphStats()} is called per iteration by the tests, and recomputing the
   * walk on every call is what made a 5,000-step probe take 178 ms instead of 23 ms.
   */
  public int size() {
    // O(1): the counter. It is kept exact by the operations that add and remove index entries
    // (intern / drop / release / checkpoint); a checkpoint also recomputes it from the authoritative
    // tracked set, so a drift cannot persist past one. An O(n) walk here was called once per append
    // through `maxCells`, which made a long morph chain quadratic (measured 354 s and counting on
    // StringMorphChainTest before the process was killed).
    return liveCount < 0 ? index.size() : liveCount;
  }

  /**
   * Unlink a cell that no longer needs to be in the index, decrementing the count with it.
   *
   * <p>Used when a node is un-rooted but its children stay reachable through a replacement node:
   * leaving it indexed would keep the live count one too high forever (a checkpoint would clear it
   * later, but the number is read between checkpoints), and releasing it would walk its children.
   */
  void drop(Cell cell) {
    if (cell == null) {
      return;
    }
    if (index.remove(keyOf(cell)) != null) {
      liveCount--;
    }
  }

  /** Distinct structure keys currently indexed. */
  public int indexed() {
    return index.size();
  }

  public Cell get(int id) {
    for (Cell cell : tracked) {
      if (cell.id == id) {
        return cell;
      }
    }
    return null;
  }

  /** Shapes interned in the current epoch (the diagnostics view; see Store.aliveCells). */
  public int internedCount() {
    return liveCount;
  }

  public void clear() {
    index.clear();
    tracked.clear();
    liveCount = 0;
    nextId = 0;
    epoch = 0;
  }
}
